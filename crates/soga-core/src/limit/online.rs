use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use hashbrown::HashMap as HbHashMap;
use ipnet::{Ipv4Net, Ipv6Net};
use soga_panel::AliveIpRecord;
use soga_proxy::canonical_ip;

use super::LimitRejectReason;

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

#[derive(Debug, Default)]
struct UserOnlineTables {
    /// Enforcement view: CIDR-masked client subnet (or SSR CID) -> `(active_conns, last_seen)`.
    limit_devices: HbHashMap<DeviceKey, SubnetSlot>,
    /// Panel reporting view: canonicalized client `real_ip` -> `(active_conns, seen_in_window)` ().
    report_ips: HbHashMap<IpAddr, ReportIpSlot>,
}

impl UserOnlineTables {
    fn sweep_expired_devices(&mut self, now: Instant, idle_expiry: Duration) {
        self.limit_devices.retain(|_, slot| {
            slot.active_conns > 0 || now.saturating_duration_since(slot.last_seen) < idle_expiry
        });
    }

    fn is_completely_idle(&self) -> bool {
        self.limit_devices.is_empty() && self.report_ips.is_empty()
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
}

impl OnlineTracker {
    pub fn new(v4_prefix: u8, v6_prefix: u8, idle_expiry: Duration) -> Arc<Self> {
        Arc::new(Self {
            v4_prefix: AtomicU8::new(v4_prefix.min(32)),
            v6_prefix: AtomicU8::new(v6_prefix.min(128)),
            idle_expiry_ms: AtomicU64::new(idle_expiry.as_millis().min(u64::MAX as u128) as u64),
            users: DashMap::new(),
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
            });
        }

        let canon_real = canonical_ip(real_ip);
        let device_key = self.device_key_for(canon_real, ssr_cid);
        let now = Instant::now();
        let expiry = self.idle_expiry();

        let mut entry = self.users.entry(user_id).or_default();
        entry.sweep_expired_devices(now, expiry);

        if enforce_local_device_limit
            && device_limit > 0
            && !entry.limit_devices.contains_key(&device_key)
            && entry.limit_devices.len() >= device_limit as usize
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

        Ok(OnlinePermit {
            tracker: Some(Arc::clone(self)),
            user_id,
            device_key,
            report_ip: canon_real,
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
}

impl Drop for OnlinePermit {
    fn drop(&mut self) {
        let Some(ref tracker) = self.tracker else {
            return;
        };
        let now = Instant::now();
        let expiry = tracker.idle_expiry();
        let mut maybe_empty = false;

        if let Some(mut entry) = tracker.users.get_mut(&self.user_id) {
            if let Some(slot) = entry.limit_devices.get_mut(&self.device_key) {
                slot.active_conns = slot.active_conns.saturating_sub(1);
                slot.last_seen = now;
                if slot.active_conns == 0 && expiry.is_zero() {
                    entry.limit_devices.remove(&self.device_key);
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
}
