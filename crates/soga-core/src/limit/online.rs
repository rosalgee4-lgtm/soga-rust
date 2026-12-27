use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::{Arc, Weak};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use hashbrown::HashMap as HbHashMap;
use ipnet::{Ipv4Net, Ipv6Net};
use parking_lot::Mutex;
use soga_panel::AliveIpRecord;
use soga_proxy::canonical_ip;

use super::LimitRejectReason;
use super::redis_ip::RedisIpLimiter;

/// Normalizes IPv4-mapped IPv6 (`::ffff:a.b.c.d` -> `a.b.c.d`) first and then applies
/// the configured IPv4 (`0..=32`) or IPv6 (`0..=128`) CIDR network mask.
#[inline]
pub fn normalize_and_mask_subnet(ip: IpAddr, v4_prefix: u8, v6_prefix: u8) -> IpAddr {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let prefix = v4_prefix.min(32);
            Ipv4Net::new(v4, prefix)
                .map(|n| IpAddr::V4(n.network()))
                .unwrap_or(IpAddr::V4(v4))
        }
        IpAddr::V6(v6) => {
            let prefix = v6_prefix.min(128);
            Ipv6Net::new(v6, prefix)
                .map(|n| IpAddr::V6(n.network()))
                .unwrap_or(IpAddr::V6(v6))
        }
    }
}

/// Device enforcement key: either CIDR-masked client subnet IP or SSR OBFS `client_id` (`ssr_cid_limit`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeviceKey {
    Ip(IpAddr),
    Cid(u32),
}

#[derive(Clone, Copy, Debug)]
struct SubnetSlot {
    active_conns: u32,
    last_seen: Instant,
}

#[derive(Clone, Copy, Debug)]
struct ReportIpSlot {
    active_conns: u32,
    seen_in_window: bool,
}

#[derive(Clone, Copy, Debug)]
struct ActiveCidHint {
    cid: u32,
    last_seen: Instant,
}

#[derive(Debug, Default)]
struct UserOnlineTables {
    /// Enforcement view: CIDR-masked client subnet (or SSR CID) -> `(active_conns, last_seen)`.
    limit_devices: HbHashMap<DeviceKey, SubnetSlot>,
    /// Panel reporting view: canonicalized client `real_ip` -> `(active_conns, seen_in_window)` ().
    report_ips: HbHashMap<IpAddr, ReportIpSlot>,
    /// Recent authenticated SSR OBFS `client_id` indexed by canonical client `real_ip` (and masked subnet),
    /// allowing native SSR UDP packets (which carry no OBFS `cid`) from the same client device to share its
    /// existing `DeviceKey::Cid(cid)` device slot.
    ip_ssr_cids: HbHashMap<IpAddr, ActiveCidHint>,
}

impl UserOnlineTables {
    fn sweep_expired_devices(&mut self, now: Instant, idle_expiry: Duration) {
        self.limit_devices.retain(|_, slot| {
            slot.active_conns > 0 || now.saturating_duration_since(slot.last_seen) < idle_expiry
        });
        let limit_devices = &self.limit_devices;
        self.ip_ssr_cids.retain(|_, hint| {
            limit_devices.contains_key(&DeviceKey::Cid(hint.cid))
                || now.saturating_duration_since(hint.last_seen) < idle_expiry
        });
    }

    fn is_completely_idle(&self) -> bool {
        self.limit_devices.is_empty()
            && self.report_ips.is_empty()
            && self.ip_ssr_cids.is_empty()
    }
}

#[inline]
fn redis_member_for_device_key(target: &RedisIpLimiter, key: DeviceKey) -> String {
    match key {
        DeviceKey::Cid(cid) => cid.to_string(),
        DeviceKey::Ip(ip) => target.mask_subnet_str(ip),
    }
}

/// Dual-view active device/IP tracker ():
/// 1. **Input IP**: Always operates on the client's effective real IP (`real_ip` after Proxy Protocol /
///    `X-Real-IP` / `X-Forwarded-For`), never a relay/reverse-proxy `peer_ip` (`127.0.0.1`).
/// 2. **Enforcement view**: Applies `user_ip_limit_cidr_prefix_v4` (`/32` default) and
///    `user_ip_limit_cidr_prefix_v6` (`/128` default) subnet masking (or `DeviceKey::Cid(u32)` when
///    `ssr_cid` is provided) before counting distinct active devices against `device_limit`, retaining
///    disconnected slots for `idle_expiry`.
/// 3. **Panel reporting view**: Tracks canonicalized client `real_ip`s so `drain_alive_ips(submit_real_ip)`
///    or the unmasked client `real_ip` when `submit_real_ip == true` ( lines 5788-5809).
#[derive(Debug)]
pub struct OnlineTracker {
    v4_prefix: AtomicU8,
    v6_prefix: AtomicU8,
    idle_expiry_ms: AtomicU64,
    users: DashMap<u32, UserOnlineTables>,
    epoch: AtomicU64,
    carryover_ip_limiters: Mutex<Vec<(u64, Weak<RedisIpLimiter>)>>,
}

impl OnlineTracker {
    pub fn new(v4_prefix: u8, v6_prefix: u8, idle_expiry: Duration) -> Arc<Self> {
        Arc::new(Self {
            v4_prefix: AtomicU8::new(v4_prefix.min(32)),
            v6_prefix: AtomicU8::new(v6_prefix.min(128)),
            idle_expiry_ms: AtomicU64::new(idle_expiry.as_millis().min(u64::MAX as u128) as u64),
            users: DashMap::new(),
            epoch: AtomicU64::new(0),
            carryover_ip_limiters: Mutex::new(Vec::new()),
        })
    }

    pub fn update_cidr_and_expiry(&self, v4_prefix: u8, v6_prefix: u8, idle_expiry: Duration) {
        self.v4_prefix.store(v4_prefix.min(32), Ordering::Relaxed);
        self.v6_prefix.store(v6_prefix.min(128), Ordering::Relaxed);
        self.idle_expiry_ms.store(
            idle_expiry.as_millis().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
    }

    #[inline]
    pub fn mask_client_ip(&self, ip: IpAddr) -> IpAddr {
        normalize_and_mask_subnet(
            ip,
            self.v4_prefix.load(Ordering::Relaxed),
            self.v6_prefix.load(Ordering::Relaxed),
        )
    }

    #[inline]
    fn device_key_for(&self, canon_real: IpAddr, ssr_cid: Option<u32>) -> DeviceKey {
        match ssr_cid {
            Some(cid) => DeviceKey::Cid(cid),
            None => DeviceKey::Ip(self.mask_client_ip(canon_real)),
        }
    }

    #[inline]
    fn idle_expiry(&self) -> Duration {
        Duration::from_millis(self.idle_expiry_ms.load(Ordering::Relaxed))
    }

    /// Atomically snapshots currently online devices/IPs into a newly built [`RedisIpLimiter`]
    /// during `SIGUSR1` hot reload so active local devices are pre-warmed and synced to Redis.
    pub(crate) fn register_redis_ip_carryover(&self, target: &Arc<RedisIpLimiter>) {
        let mut cg = self.carryover_ip_limiters.lock();
        cg.retain(|(_, w)| w.strong_count() > 0);
        let cutoff_epoch = self.epoch.fetch_add(1, Ordering::Relaxed) + 1;
        let now = Instant::now();
        let expiry = self.idle_expiry();

        for mut entry in self.users.iter_mut() {
            let uid = *entry.key();
            if uid == 0 {
                continue;
            }
            entry.sweep_expired_devices(now, expiry);
            for (&dev_key, slot) in &entry.limit_devices {
                let member = redis_member_for_device_key(target, dev_key);
                if slot.active_conns > 0 {
                    target.seed_active_member(uid, member, slot.active_conns);
                } else {
                    let elapsed = now.saturating_duration_since(slot.last_seen);
                    if elapsed < expiry {
                        target.seed_ephemeral_member(uid, member, now + (expiry - elapsed));
                    }
                }
            }
        }

        cg.push((cutoff_epoch, Arc::downgrade(target)));
    }

    /// Looks up the most recently authenticated active SSR OBFS `client_id` associated with
    /// `(user_id, real_ip)` (checking canonical `real_ip` first and CIDR-masked subnet second),
    /// returning `None` once the associated `DeviceKey::Cid` slot expires.
    pub fn lookup_active_ssr_cid_for_ip(&self, user_id: u32, real_ip: IpAddr) -> Option<u32> {
        if user_id == 0 {
            return None;
        }
        let canon_real = canonical_ip(real_ip);
        let now = Instant::now();
        let expiry = self.idle_expiry();
        let entry = self.users.get(&user_id)?;

        let check_hint = |hint: &ActiveCidHint| -> Option<u32> {
            if let Some(slot) = entry.limit_devices.get(&DeviceKey::Cid(hint.cid))
                && (slot.active_conns > 0
                    || now.saturating_duration_since(slot.last_seen) < expiry)
            {
                return Some(hint.cid);
            }
            if now.saturating_duration_since(hint.last_seen) < expiry {
                return Some(hint.cid);
            }
            None
        };

        if let Some(hint) = entry.ip_ssr_cids.get(&canon_real)
            && let Some(cid) = check_hint(hint)
        {
            return Some(cid);
        }

        let masked = self.mask_client_ip(canon_real);
        if masked != canon_real
            && let Some(hint) = entry.ip_ssr_cids.get(&masked)
            && let Some(cid) = check_hint(hint)
        {
            return Some(cid);
        }

        None
    }

    /// Acquires an online device slot for `user_id` using client `real_ip` (`_peer_ip` is ignored so
    /// relay/proxy socket addresses never pollute device limits or panel alive-IP reports).
    pub fn try_acquire(
        self: &Arc<Self>,
        user_id: u32,
        peer_ip: IpAddr,
        real_ip: IpAddr,
        device_limit: u32,
        enforce_local_device_limit: bool,
    ) -> Result<OnlinePermit, LimitRejectReason> {
        self.try_acquire_with_cid(
            user_id,
            peer_ip,
            real_ip,
            device_limit,
            enforce_local_device_limit,
            None,
        )
    }

    /// Acquires an online device slot for `user_id` directly from effective client `real_ip` ().
    pub fn try_acquire_real_ip(
        self: &Arc<Self>,
        user_id: u32,
        real_ip: IpAddr,
        device_limit: u32,
        enforce_local_device_limit: bool,
        ssr_cid: Option<u32>,
    ) -> Result<OnlinePermit, LimitRejectReason> {
        if user_id == 0 {
            return Ok(OnlinePermit {
                tracker: None,
                user_id: 0,
                device_key: DeviceKey::Ip(IpAddr::from([0, 0, 0, 0])),
                report_ip: IpAddr::from([0, 0, 0, 0]),
                acquire_epoch: 0,
            });
        }

        let cg_guard = self.carryover_ip_limiters.lock();
        let acquire_epoch = self.epoch.load(Ordering::Relaxed);
        let canon_real = canonical_ip(real_ip);
        let device_key = self.device_key_for(canon_real, ssr_cid);
        let now = Instant::now();
        let expiry = self.idle_expiry();

        let mut entry = self.users.entry(user_id).or_default();
        entry.sweep_expired_devices(now, expiry);

        let masked = self.mask_client_ip(canon_real);
        let covered_ip_slots = entry
            .limit_devices
            .keys()
            .filter(|k| match k {
                DeviceKey::Ip(subnet) => entry
                    .ip_ssr_cids
                    .get(subnet)
                    .or_else(|| entry.ip_ssr_cids.get(&canon_real).filter(|_| *subnet == masked))
                    .is_some_and(|h| entry.limit_devices.contains_key(&DeviceKey::Cid(h.cid))),
                DeviceKey::Cid(_) => false,
            })
            .count();
        let effective_devices = entry.limit_devices.len().saturating_sub(covered_ip_slots);
        let shares_unpaired_ip_slot = ssr_cid.is_some()
            && entry.limit_devices.contains_key(&DeviceKey::Ip(masked))
            && !entry
                .ip_ssr_cids
                .get(&masked)
                .or_else(|| entry.ip_ssr_cids.get(&canon_real))
                .is_some_and(|h| entry.limit_devices.contains_key(&DeviceKey::Cid(h.cid)));

        if enforce_local_device_limit
            && device_limit > 0
            && !entry.limit_devices.contains_key(&device_key)
            && !shares_unpaired_ip_slot
            && effective_devices >= device_limit as usize
        {
            return Err(LimitRejectReason::LocalDeviceLimit);
        }

        let slot = entry
            .limit_devices
            .entry(device_key)
            .or_insert(SubnetSlot {
                active_conns: 0,
                last_seen: now,
            });
        slot.active_conns = slot.active_conns.saturating_add(1);
        slot.last_seen = now;

        let rep = entry
            .report_ips
            .entry(canon_real)
            .or_insert(ReportIpSlot {
                active_conns: 0,
                seen_in_window: true,
            });
        rep.active_conns = rep.active_conns.saturating_add(1);
        rep.seen_in_window = true;

        if let Some(cid) = ssr_cid {
            let hint = ActiveCidHint {
                cid,
                last_seen: now,
            };
            entry.ip_ssr_cids.insert(canon_real, hint);
            let masked = self.mask_client_ip(canon_real);
            if masked != canon_real {
                entry.ip_ssr_cids.insert(masked, hint);
            }
        }
        drop(entry);
        drop(cg_guard);

        Ok(OnlinePermit {
            tracker: Some(Arc::clone(self)),
            user_id,
            device_key,
            report_ip: canon_real,
            acquire_epoch,
        })
    }

    /// Acquires an online device slot for `user_id` keyed by `DeviceKey::Cid(cid)` when `ssr_cid` is `Some`,
    /// or `DeviceKey::Ip(masked_real_subnet)` when `None`, always tracking canonical client `real_ip`.
    pub fn try_acquire_with_cid(
        self: &Arc<Self>,
        user_id: u32,
        _peer_ip: IpAddr,
        real_ip: IpAddr,
        device_limit: u32,
        enforce_local_device_limit: bool,
        ssr_cid: Option<u32>,
    ) -> Result<OnlinePermit, LimitRejectReason> {
        self.try_acquire_real_ip(
            user_id,
            real_ip,
            device_limit,
            enforce_local_device_limit,
            ssr_cid,
        )
    }

    /// Marks `(user_id, real_ip)` active on data transfer (`record_user_traffic`).
    pub fn touch_activity(&self, user_id: u32, _peer_ip: IpAddr, real_ip: IpAddr) {
        self.touch_real_ip(user_id, real_ip, None);
    }

    /// Marks `(user_id, real_ip, ssr_cid)` active on data transfer.
    pub fn touch_activity_with_cid(
        &self,
        user_id: u32,
        _peer_ip: IpAddr,
        real_ip: IpAddr,
        ssr_cid: Option<u32>,
    ) {
        self.touch_real_ip(user_id, real_ip, ssr_cid);
    }

    /// Marks `(user_id, real_ip, ssr_cid)` active directly from effective client `real_ip`.
    pub fn touch_real_ip(&self, user_id: u32, real_ip: IpAddr, ssr_cid: Option<u32>) {
        if user_id == 0 {
            return;
        }
        let canon_real = canonical_ip(real_ip);
        let device_key = self.device_key_for(canon_real, ssr_cid);
        let now = Instant::now();

        let mut entry = self.users.entry(user_id).or_default();
        if let Some(slot) = entry.limit_devices.get_mut(&device_key) {
            slot.last_seen = now;
        } else {
            entry.limit_devices.insert(
                device_key,
                SubnetSlot {
                    active_conns: 0,
                    last_seen: now,
                },
            );
        }

        let rep = entry
            .report_ips
            .entry(canon_real)
            .or_insert(ReportIpSlot {
                active_conns: 0,
                seen_in_window: true,
            });
        rep.seen_in_window = true;

        if let Some(cid) = ssr_cid {
            let hint = ActiveCidHint {
                cid,
                last_seen: now,
            };
            entry.ip_ssr_cids.insert(canon_real, hint);
            let masked = self.mask_client_ip(canon_real);
            if masked != canon_real {
                entry.ip_ssr_cids.insert(masked, hint);
            }
        }
    }

    /// Drains distinct alive client IPs per user ():
    /// - When `submit_real_ip == false` (default): reports CIDR-masked client subnet representative IP
    ///   (e.g. `192.168.1.55` under `/24` -> `"192.168.1.0"`; under default `/32` -> `"192.168.1.55"`).
    /// - When `submit_real_ip == true`: reports the unmasked client `real_ip` (`"192.168.1.55"`
    ///   even when `/24` CIDR limiting is configured).
    /// Entries with open connections (`active_conns > 0`) are retained for subsequent reporting cycles.
    pub fn drain_alive_ips(&self, submit_real_ip: bool) -> Vec<AliveIpRecord> {
        let now = Instant::now();
        let expiry = self.idle_expiry();
        let mut out = Vec::new();
        let mut empty_users = Vec::new();

        for mut entry in self.users.iter_mut() {
            let uid = *entry.key();
            entry.sweep_expired_devices(now, expiry);

            let mut ip_set = BTreeSet::new();
            entry.report_ips.retain(|&real_ip, slot| {
                if slot.active_conns > 0 || slot.seen_in_window {
                    let reported = if submit_real_ip {
                        real_ip
                    } else {
                        self.mask_client_ip(real_ip)
                    };
                    ip_set.insert(reported.to_string());
                }
                if slot.active_conns > 0 {
                    slot.seen_in_window = true;
                    true
                } else {
                    false
                }
            });

            if !ip_set.is_empty() {
                out.push(AliveIpRecord {
                    user_id: uid,
                    ips: ip_set.into_iter().collect(),
                });
            }

            if entry.is_completely_idle() {
                empty_users.push(uid);
            }
        }

        for uid in empty_users {
            self.users
                .remove_if(&uid, |_, tables| tables.is_completely_idle());
        }

        out.sort_by_key(|r| r.user_id);
        out
    }

    /// Count of users currently holding at least one active or within-expiry device slot.
    pub fn online_user_count(&self) -> usize {
        let now = Instant::now();
        let expiry = self.idle_expiry();
        self.users
            .iter()
            .filter(|entry| {
                entry.limit_devices.values().any(|slot| {
                    slot.active_conns > 0
                        || now.saturating_duration_since(slot.last_seen) < expiry
                })
            })
            .count()
    }
}

/// RAII device permit decrementing active device & reporting counters on connection close.
#[derive(Debug)]
pub struct OnlinePermit {
    tracker: Option<Arc<OnlineTracker>>,
    user_id: u32,
    device_key: DeviceKey,
    report_ip: IpAddr,
    acquire_epoch: u64,
}

impl Drop for OnlinePermit {
    fn drop(&mut self) {
        let Some(ref tracker) = self.tracker else {
            return;
        };
        let mut cg = tracker.carryover_ip_limiters.lock();
        let now = Instant::now();
        let expiry = tracker.idle_expiry();
        let mut maybe_empty = false;

        if let Some(mut entry) = tracker.users.get_mut(&self.user_id) {
            if let Some(slot) = entry.limit_devices.get_mut(&self.device_key) {
                slot.active_conns = slot.active_conns.saturating_sub(1);
                slot.last_seen = now;
                if slot.active_conns == 0 && expiry.is_zero() {
                    let removed_key = self.device_key;
                    entry.limit_devices.remove(&removed_key);
                    if let DeviceKey::Cid(cid) = removed_key {
                        entry.ip_ssr_cids.retain(|_, h| h.cid != cid);
                    }
                }
            }
            if let Some(rep) = entry.report_ips.get_mut(&self.report_ip) {
                rep.active_conns = rep.active_conns.saturating_sub(1);
            }
            maybe_empty = entry.is_completely_idle();
        }

        if maybe_empty {
            tracker
                .users
                .remove_if(&self.user_id, |_, tables| tables.is_completely_idle());
        }

        if !cg.is_empty() && self.user_id != 0 {
            let uid = self.user_id;
            let dev_key = self.device_key;
            let acq_epoch = self.acquire_epoch;
            cg.retain(|(cutoff_epoch, weak_lim)| {
                if let Some(lim) = weak_lim.upgrade() {
                    if acq_epoch < *cutoff_epoch {
                        let member = redis_member_for_device_key(&lim, dev_key);
                        lim.decrement_subnet(uid, member);
                    }
                    true
                } else {
                    false
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_online_tracker_cidr_v4_24_and_v6_64_masked_vs_submit_real_ip() {
        let tracker = OnlineTracker::new(24, 64, Duration::from_millis(50));

        // Relay / reverse-proxy socket peer_addr (e.g. 127.0.0.1) MUST NEVER be reported!
        let proxy_peer: IpAddr = "127.0.0.1".parse().unwrap();
        let real_a1: IpAddr = "192.168.1.55".parse().unwrap();
        let real_a2: IpAddr = "192.168.1.220".parse().unwrap(); // Same /24 subnet as real_a1!
        let real_v6_1: IpAddr = "2001:db8:abcd:12::1".parse().unwrap();
        let real_v6_2: IpAddr = "2001:db8:abcd:12::9999".parse().unwrap(); // Same /64 subnet as real_v6_1!
        let real_third_subnet: IpAddr = "198.51.100.7".parse().unwrap(); // 3rd distinct subnet!

        // Device limit = 2 subnets
        let p1 = tracker
            .try_acquire(7, proxy_peer, real_a1, 2, true)
            .expect("1st /24 admitted");
        let p2 = tracker
            .try_acquire(7, proxy_peer, real_a2, 2, true)
            .expect("same /24 must share 1st device slot");
        let p3 = tracker
            .try_acquire(7, proxy_peer, real_v6_1, 2, true)
            .expect("2nd distinct subnet (/64) admitted");
        let p4 = tracker
            .try_acquire(7, proxy_peer, real_v6_2, 2, true)
            .expect("same /64 must share 2nd device slot");

        // 3rd distinct subnet must be rejected with LocalDeviceLimit!
        let err = tracker
            .try_acquire(7, proxy_peer, real_third_subnet, 2, true)
            .unwrap_err();
        assert_eq!(err, LimitRejectReason::LocalDeviceLimit);
        assert_eq!(tracker.online_user_count(), 1);

        // 1. When submit_real_ip == false (default) -> reports CIDR-masked client subnet representative IPs
        //    ("192.168.1.0" and "2001:db8:abcd:12::"), NEVER relay peer_ip ("127.0.0.1")!
        let alive_masked = tracker.drain_alive_ips(false);
        assert_eq!(alive_masked.len(), 1);
        assert_eq!(alive_masked[0].user_id, 7);
        assert_eq!(
            alive_masked[0].ips,
            vec!["192.168.1.0", "2001:db8:abcd:12::"]
        );

        // 2. Because p1..p4 are still open, draining with submit_real_ip == true reports ALL 4 unmasked client real IPs!
        let alive_real = tracker.drain_alive_ips(true);
        assert_eq!(alive_real.len(), 1);
        assert_eq!(alive_real[0].user_id, 7);
        assert_eq!(
            alive_real[0].ips,
            vec![
                "192.168.1.220",
                "192.168.1.55",
                "2001:db8:abcd:12::1",
                "2001:db8:abcd:12::9999",
            ]
        );

        // Drop all permits -> within 50ms idle expiry, 3rd subnet is STILL blocked; after 65ms, admitted!
        drop((p1, p2, p3, p4));
        assert_eq!(
            tracker
                .try_acquire(7, proxy_peer, real_third_subnet, 2, true)
                .unwrap_err(),
            LimitRejectReason::LocalDeviceLimit
        );
        std::thread::sleep(Duration::from_millis(65));
        let _p5 = tracker
            .try_acquire(7, proxy_peer, real_third_subnet, 2, true)
            .expect("admitted after idle expiry");
    }

    #[test]
    fn test_online_tracker_default_32_128_reports_real_ip_even_when_submit_real_ip_false() {
        let tracker = OnlineTracker::new(32, 128, Duration::from_millis(50));
        let relay_peer: IpAddr = "127.0.0.1".parse().unwrap();
        let client_v4: IpAddr = "::ffff:203.0.113.88".parse().unwrap();
        let client_v6: IpAddr = "2001:db8::abcd".parse().unwrap();

        let p1 = tracker
            .try_acquire(42, relay_peer, client_v4, 5, true)
            .unwrap();
        let p2 = tracker
            .try_acquire(42, relay_peer, client_v6, 5, true)
            .unwrap();

        // Under /32 and /128, submit_real_ip == false reports canonicalized client real IPs, never 127.0.0.1!
        let alive = tracker.drain_alive_ips(false);
        assert_eq!(alive.len(), 1);
        assert_eq!(alive[0].ips, vec!["2001:db8::abcd", "203.0.113.88"]);

        drop((p1, p2));
    }

    #[test]
    fn test_online_tracker_ssr_cid_device_keying_and_real_ip_reporting() {
        let tracker = OnlineTracker::new(24, 64, Duration::from_millis(50));
        let peer: IpAddr = "10.0.0.1".parse().unwrap();
        let ip_cell: IpAddr = "198.51.100.10".parse().unwrap();
        let ip_wifi: IpAddr = "203.0.113.20".parse().unwrap();

        // Device 1 (`cid = 0x1001`) roams across two distinct /24 IPs -> counts as 1 device!
        let p1 = tracker
            .try_acquire_with_cid(55, peer, ip_cell, 2, true, Some(0x1001))
            .expect("cid 0x1001 on cell ok");
        let p2 = tracker
            .try_acquire_with_cid(55, peer, ip_wifi, 2, true, Some(0x1001))
            .expect("same cid 0x1001 on wifi shares 1st device slot");

        // Device 2 (`cid = 0x2002`) behind the SAME NAT IP `ip_wifi` -> 2nd device admitted
        let p3 = tracker
            .try_acquire_with_cid(55, peer, ip_wifi, 2, true, Some(0x2002))
            .expect("cid 0x2002 admitted as 2nd device");

        // Device 3 (`cid = 0x3003`) behind the SAME NAT IP `ip_wifi` -> exceeds device_limit=2!
        assert_eq!(
            tracker
                .try_acquire_with_cid(55, peer, ip_wifi, 2, true, Some(0x3003))
                .unwrap_err(),
            LimitRejectReason::LocalDeviceLimit
        );

        // Panel reporting with submit_real_ip == false reports CIDR-masked /24 real IPs
        let alive_masked = tracker.drain_alive_ips(false);
        assert_eq!(alive_masked[0].ips, vec!["198.51.100.0", "203.0.113.0"]);

        // Panel reporting with submit_real_ip == true reports unmasked real IPs
        let alive_real = tracker.drain_alive_ips(true);
        assert_eq!(alive_real[0].ips, vec!["198.51.100.10", "203.0.113.20"]);

        drop((p1, p2, p3));
    }

    #[test]
    fn test_lookup_active_ssr_cid_for_ip_reuses_single_device_slot_and_expires() {
        let tracker = OnlineTracker::new(32, 64, Duration::from_millis(60));
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let client_ip: IpAddr = "203.0.113.77".parse().unwrap();
        let mapped_v6: IpAddr = "::ffff:203.0.113.77".parse().unwrap();

        assert_eq!(tracker.lookup_active_ssr_cid_for_ip(9, client_ip), None);

        // SSR TCP stream authenticates with OBFS cid = 7777 and device_limit = 1
        let tcp_permit = tracker
            .try_acquire_with_cid(9, peer, client_ip, 1, true, Some(7777))
            .expect("SSR TCP admitted");

        // Native SSR UDP from same IP (including IPv4-mapped IPv6 form) resolves cid = 7777
        // and shares the exact same `DeviceKey::Cid(7777)` slot under `device_limit = 1`!
        assert_eq!(
            tracker.lookup_active_ssr_cid_for_ip(9, client_ip),
            Some(7777)
        );
        assert_eq!(
            tracker.lookup_active_ssr_cid_for_ip(9, mapped_v6),
            Some(7777)
        );
        let udp_permit = tracker
            .try_acquire_with_cid(
                9,
                peer,
                client_ip,
                1,
                true,
                tracker.lookup_active_ssr_cid_for_ip(9, client_ip),
            )
            .expect("native SSR UDP must reuse DeviceKey::Cid(7777) without hitting device_limit=1");

        // Even if idle_expiry elapses while TCP permit is STILL open, lookup keeps returning Some(7777)
        drop(udp_permit);
        std::thread::sleep(Duration::from_millis(75));
        assert_eq!(
            tracker.lookup_active_ssr_cid_for_ip(9, client_ip),
            Some(7777)
        );

        // Once TCP permit closes and idle_expiry elapses, lookup returns None
        drop(tcp_permit);
        assert_eq!(
            tracker.lookup_active_ssr_cid_for_ip(9, client_ip),
            Some(7777),
            "still active within idle_expiry window immediately after close"
        );
        std::thread::sleep(Duration::from_millis(75));
        assert_eq!(tracker.lookup_active_ssr_cid_for_ip(9, client_ip), None);
    }
}
