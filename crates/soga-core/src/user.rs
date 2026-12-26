use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use soga_panel::TrafficRecord;
use soga_proxy::{ProxyUser, UserManager, UserSnapshot};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Default)]
struct UserTrafficCounters {
    up: AtomicU64,
    down: AtomicU64,
    cycle_up: AtomicU64,
    cycle_down: AtomicU64,
}

/// Summary of user additions, modifications, and removals returned by [`CoreUserStore::update_users`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserDiffStats {
    pub total: usize,
    pub added: usize,
    pub changed: usize,
    pub removed: usize,
}

impl UserDiffStats {
    #[inline]
    pub const fn has_changes(&self) -> bool {
        self.added > 0 || self.changed > 0 || self.removed > 0
    }
}

/// Lock-free node user registry, per-user session cancellation table, & sharded atomic per-user traffic store ().
///
/// Combines [`soga_proxy::UserManager`] (`ArcSwap<UserSnapshot>`) with:
/// - Per-user [`CancellationToken`]s enforcing immediate session teardown on user deletion or credential change
/// - Sharded per-user `(up_bytes, down_bytes)` atomic accumulators supporting zero-loss `drain_traffic()`
#[derive(Debug)]
pub struct CoreUserStore {
    users: Arc<UserManager>,
    traffic: DashMap<u32, Arc<UserTrafficCounters>>,
    user_tokens: DashMap<u32, CancellationToken>,
}

impl Default for CoreUserStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CoreUserStore {
    pub fn new() -> Self {
        Self {
            users: Arc::new(UserManager::new()),
            traffic: DashMap::new(),
            user_tokens: DashMap::new(),
        }
    }

    pub fn from_users(initial_users: &[ProxyUser]) -> Self {
        let user_tokens = DashMap::with_capacity(initial_users.len());
        for u in initial_users {
            user_tokens.insert(u.id, CancellationToken::new());
        }
        Self {
            users: Arc::new(UserManager::from_users(initial_users)),
            traffic: DashMap::with_capacity(initial_users.len()),
            user_tokens,
        }
    }

    #[inline]
    pub fn user_manager(&self) -> &Arc<UserManager> {
        &self.users
    }

    #[inline]
    pub fn snapshot(&self) -> Arc<UserSnapshot> {
        self.users.load_full()
    }

    pub fn get_user(&self, uid: u32) -> Option<Arc<ProxyUser>> {
        self.users.load().get_by_id(uid).cloned()
    }

    /// Clones and returns the active session [`CancellationToken`] for `uid`, or `None` if `uid` is absent/removed.
    pub fn user_cancel_token(&self, uid: u32) -> Option<CancellationToken> {
        self.user_tokens.get(&uid).map(|entry| entry.value().clone())
    }

    pub fn len(&self) -> usize {
        self.users.load().len()
    }

    pub fn is_empty(&self) -> bool {
        self.users.load().is_empty()
    }

    /// Atomically replaces the active user snapshot without disrupting in-flight traffic counters,
    /// while cancelling active [`CancellationToken`]s for removed users and users whose credentials changed ().
    pub fn update_users(&self, users: &[ProxyUser]) -> UserDiffStats {
        let prev_snap = self.users.load_full();

        // Pre-populate tokens for newly added UIDs before publishing snapshot so concurrent authentications always find a token.
        for u in users {
            if !prev_snap.by_id.contains_key(&u.id) {
                self.user_tokens
                    .entry(u.id)
                    .or_insert_with(CancellationToken::new);
            }
        }

        self.users.update(users);
        let next_snap = self.users.load_full();

        let removed = prev_snap
            .by_id
            .keys()
            .filter(|uid| !next_snap.by_id.contains_key(*uid))
            .count();

        // 1. Removed users: remove token and `.cancel()` active sessions immediately.
        let mut removed_uids: Vec<u32> = prev_snap
            .by_id
            .keys()
            .copied()
            .filter(|uid| !next_snap.by_id.contains_key(uid))
            .collect();
        for entry in self.user_tokens.iter() {
            let uid = *entry.key();
            if !next_snap.by_id.contains_key(&uid) && !removed_uids.contains(&uid) {
                removed_uids.push(uid);
            }
        }
        for uid in removed_uids {
            if let Some((_, old_tok)) = self.user_tokens.remove(&uid) {
                old_tok.cancel();
            }
        }

        let mut added = 0usize;
        let mut changed = 0usize;

        // 2. Credential-changed users: rotate to a fresh `CancellationToken` and `.cancel()` the old token.
        // 3. Ensure every retained/added user has an active uncancelled token.
        for (&uid, new_user) in &next_snap.by_id {
            match prev_snap.by_id.get(&uid) {
                Some(prev_user) => {
                    if prev_user != new_user {
                        changed += 1;
                    }
                    if prev_user.credential != new_user.credential {
                        if let Some(old_tok) =
                            self.user_tokens.insert(uid, CancellationToken::new())
                        {
                            old_tok.cancel();
                        }
                    } else {
                        let needs_fresh = self
                            .user_tokens
                            .get(&uid)
                            .is_none_or(|t| t.value().is_cancelled());
                        if needs_fresh {
                            self.user_tokens.insert(uid, CancellationToken::new());
                        }
                    }
                }
                None => {
                    added += 1;
                    let needs_fresh = self
                        .user_tokens
                        .get(&uid)
                        .is_none_or(|t| t.value().is_cancelled());
                    if needs_fresh {
                        self.user_tokens.insert(uid, CancellationToken::new());
                    }
                }
            }
        }

        UserDiffStats {
            total: next_snap.len(),
            added,
            changed,
            removed,
        }
    }

    fn counter_for(&self, uid: u32) -> Arc<UserTrafficCounters> {
        if let Some(existing) = self.traffic.get(&uid) {
            return Arc::clone(existing.value());
        }
        Arc::clone(self.traffic.entry(uid).or_default().value())
    }

    /// Records raw uplink (client -> proxy -> target) payload bytes for `uid`.
    #[inline]
    pub fn record_up(&self, uid: u32, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let counters = self.counter_for(uid);
        counters.up.fetch_add(bytes, Ordering::Relaxed);
        counters.cycle_up.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Records raw downlink (target -> proxy -> client) payload bytes for `uid`.
    #[inline]
    pub fn record_down(&self, uid: u32, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let counters = self.counter_for(uid);
        counters.down.fetch_add(bytes, Ordering::Relaxed);
        counters.cycle_down.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Records both uplink and downlink bytes for `uid` in a single shard lookup.
    #[inline]
    pub fn record_both(&self, uid: u32, up_bytes: u64, down_bytes: u64) {
        if up_bytes == 0 && down_bytes == 0 {
            return;
        }
        let counters = self.counter_for(uid);
        if up_bytes > 0 {
            counters.up.fetch_add(up_bytes, Ordering::Relaxed);
            counters.cycle_up.fetch_add(up_bytes, Ordering::Relaxed);
        }
        if down_bytes > 0 {
            counters.down.fetch_add(down_bytes, Ordering::Relaxed);
            counters.cycle_down.fetch_add(down_bytes, Ordering::Relaxed);
        }
    }

    /// Atomically drains all non-zero `(up, down)` per-user traffic counters for `panel.submit(...)`
    /// and garbage-collects zeroed counter slots belonging to removed users.
    pub fn drain_traffic(&self) -> Vec<TrafficRecord> {
        let active_snap = self.users.load_full();
        let mut drained = Vec::new();
        let mut stale_uids = Vec::new();

        for entry in self.traffic.iter() {
            let uid = *entry.key();
            let counters = entry.value();
            let up = counters.up.swap(0, Ordering::AcqRel);
            let down = counters.down.swap(0, Ordering::AcqRel);
            let _ = counters.cycle_up.swap(0, Ordering::AcqRel);
            let _ = counters.cycle_down.swap(0, Ordering::AcqRel);

            if up > 0 || down > 0 {
                drained.push(TrafficRecord {
                    user_id: uid,
                    up,
                    down,
                });
            } else if !active_snap.by_id.contains_key(&uid) {
                stale_uids.push(uid);
            }
        }

        for uid in stale_uids {
            self.traffic.remove_if(&uid, |_, c| {
                c.up.load(Ordering::Acquire) == 0
                    && c.down.load(Ordering::Acquire) == 0
                    && c.cycle_up.load(Ordering::Acquire) == 0
                    && c.cycle_down.load(Ordering::Acquire) == 0
            });
        }

        drained.sort_unstable_by_key(|r| r.user_id);
        drained
    }

    /// Atomically drains `(up, down)` counters only for users whose accumulated `up + down >= min_bytes`,
    /// preserving sub-threshold users' byte counters in-place across reporting intervals.
    pub fn drain_traffic_above_min(&self, min_bytes: u64) -> Vec<TrafficRecord> {
        self.drain_traffic_with_cycle_snapshot(min_bytes).0
    }

    /// Atomically drains `(up, down)` counters for users meeting `min_bytes` while simultaneously
    /// returning an unfiltered per-user traffic snapshot for the current reporting cycle so
    /// `submit_alive_ip_min_traffic` can be evaluated before `submit_traffic_min_traffic` filtering.
    pub fn drain_traffic_with_cycle_snapshot(
        &self,
        min_bytes: u64,
    ) -> (Vec<TrafficRecord>, Vec<TrafficRecord>) {
        if min_bytes == 0 {
            let drained = self.drain_traffic();
            return (drained.clone(), drained);
        }

        let active_snap = self.users.load_full();
        let mut drained = Vec::new();
        let mut cycle_records = Vec::new();
        let mut stale_uids = Vec::new();

        for entry in self.traffic.iter() {
            let uid = *entry.key();
            let counters = entry.value();
            let c_up = counters.cycle_up.swap(0, Ordering::AcqRel);
            let c_down = counters.cycle_down.swap(0, Ordering::AcqRel);
            let peek_up = counters.up.load(Ordering::Acquire);
            let peek_down = counters.down.load(Ordering::Acquire);

            if peek_up == 0 && peek_down == 0 {
                if c_up > 0 || c_down > 0 {
                    cycle_records.push(TrafficRecord {
                        user_id: uid,
                        up: c_up,
                        down: c_down,
                    });
                } else if !active_snap.by_id.contains_key(&uid) {
                    stale_uids.push(uid);
                }
                continue;
            }

            if peek_up.saturating_add(peek_down) < min_bytes {
                // Keep sub-threshold cumulative traffic intact while still exposing this cycle's bytes.
                if c_up > 0 || c_down > 0 {
                    cycle_records.push(TrafficRecord {
                        user_id: uid,
                        up: c_up,
                        down: c_down,
                    });
                }
                continue;
            }

            let up = counters.up.swap(0, Ordering::AcqRel);
            let down = counters.down.swap(0, Ordering::AcqRel);
            if up.saturating_add(down) < min_bytes {
                if up > 0 {
                    counters.up.fetch_add(up, Ordering::AcqRel);
                }
                if down > 0 {
                    counters.down.fetch_add(down, Ordering::AcqRel);
                }
                if c_up > 0 || c_down > 0 {
                    cycle_records.push(TrafficRecord {
                        user_id: uid,
                        up: c_up,
                        down: c_down,
                    });
                }
                continue;
            }

            drained.push(TrafficRecord {
                user_id: uid,
                up,
                down,
            });
            cycle_records.push(TrafficRecord {
                user_id: uid,
                up: c_up.max(up),
                down: c_down.max(down),
            });
        }

        for uid in stale_uids {
            self.traffic.remove_if(&uid, |_, c| {
                c.up.load(Ordering::Acquire) == 0
                    && c.down.load(Ordering::Acquire) == 0
                    && c.cycle_up.load(Ordering::Acquire) == 0
                    && c.cycle_down.load(Ordering::Acquire) == 0
            });
        }

        drained.sort_unstable_by_key(|r| r.user_id);
        cycle_records.sort_unstable_by_key(|r| r.user_id);
        (drained, cycle_records)
    }

    /// Restores unsubmitted traffic records back into the atomic counters when `panel.submit(...)` fails,
    /// guaranteeing zero data loss across transient panel/network outages.
    pub fn restore_traffic(&self, records: &[TrafficRecord]) {
        for rec in records {
            self.record_both(rec.user_id, rec.up, rec.down);
        }
    }
}

#[cfg(test)]
mod tests {
    use soga_proxy::PanelCredential;

    use super::*;

    fn dummy_user(id: u32) -> ProxyUser {
        ProxyUser {
            id,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password(format!("pw-{id}")),
        }
    }

    #[tokio::test]
    async fn test_core_user_store_concurrent_accounting_drain_and_restore() {
        let store = Arc::new(CoreUserStore::from_users(&[dummy_user(10), dummy_user(20)]));
        assert_eq!(store.len(), 2);

        let mut tasks = Vec::new();
        for _ in 0..16 {
            let st = Arc::clone(&store);
            tasks.push(tokio::spawn(async move {
                for _ in 0..100 {
                    st.record_up(10, 128);
                    st.record_down(10, 512);
                    st.record_up(99, 64); // user 99 removed/inactive later
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }

        let batch1 = store.drain_traffic();
        assert_eq!(
            batch1,
            vec![
                TrafficRecord {
                    user_id: 10,
                    up: 16 * 100 * 128,
                    down: 16 * 100 * 512,
                },
                TrafficRecord {
                    user_id: 99,
                    up: 16 * 100 * 64,
                    down: 0,
                },
            ]
        );

        // Next drain is empty (and prunes inactive user 99!)
        let batch_empty = store.drain_traffic();
        assert!(batch_empty.is_empty());
        assert!(!store.traffic.contains_key(&99));

        // Simulate panel.submit failure -> restore batch1 while concurrent live traffic arrives!
        store.record_up(10, 1000);
        store.restore_traffic(&batch1);
        let merged = store.drain_traffic();
        assert_eq!(
            merged,
            vec![
                TrafficRecord {
                    user_id: 10,
                    up: 16 * 100 * 128 + 1000,
                    down: 16 * 100 * 512,
                },
                TrafficRecord {
                    user_id: 99,
                    up: 16 * 100 * 64,
                    down: 0,
                },
            ]
        );
    }

    #[test]
    fn test_per_user_cancellation_token_on_delete_and_credential_rotation() {
        let u1 = dummy_user(1);
        let u2 = dummy_user(2);
        let store = CoreUserStore::from_users(&[u1.clone(), u2.clone()]);

        let tok1 = store.user_cancel_token(1).expect("uid 1 token");
        let tok2 = store.user_cancel_token(2).expect("uid 2 token");
        assert!(store.user_cancel_token(999).is_none());
        assert!(!tok1.is_cancelled());
        assert!(!tok2.is_cancelled());

        // Update: keep uid 1 with modified speed_limit (same credential), rotate uid 2 password, add uid 3
        let mut u1_same_cred = u1.clone();
        u1_same_cred.speed_limit_bps = 10_000_000;
        let mut u2_new_cred = u2.clone();
        u2_new_cred.credential = PanelCredential::Password("rotated-pw-2".to_owned());
        let u3 = dummy_user(3);

        let diff1 = store.update_users(&[u1_same_cred.clone(), u2_new_cred.clone(), u3.clone()]);
        assert_eq!(
            diff1,
            UserDiffStats {
                total: 3,
                added: 1,
                changed: 2,
                removed: 0,
            }
        );

        // uid 1 kept same credential -> NOT cancelled!
        assert!(!tok1.is_cancelled());
        // uid 2 changed credential -> old tok2 CANCELLED, new tok2 active!
        assert!(tok2.is_cancelled());
        let tok2_fresh = store.user_cancel_token(2).expect("fresh uid 2 token");
        assert!(!tok2_fresh.is_cancelled());
        let tok3 = store.user_cancel_token(3).expect("uid 3 token");
        assert!(!tok3.is_cancelled());

        // Remove uid 1 and uid 3 -> tok1 and tok3 cancelled and removed!
        let diff2 = store.update_users(&[u2_new_cred.clone()]);
        assert_eq!(
            diff2,
            UserDiffStats {
                total: 1,
                added: 0,
                changed: 0,
                removed: 2,
            }
        );
        // No-op poll returns has_changes() == false
        let diff3 = store.update_users(&[u2_new_cred]);
        assert!(!diff3.has_changes());
        assert!(tok1.is_cancelled());
        assert!(tok3.is_cancelled());
        assert!(store.user_cancel_token(1).is_none());
        assert!(store.user_cancel_token(3).is_none());
        assert!(!tok2_fresh.is_cancelled());
    }

    #[test]
    fn test_drain_traffic_above_min_preserves_sub_threshold_and_stale_nonzero_counters() {
        let store = CoreUserStore::from_users(&[dummy_user(1), dummy_user(2)]);

        // User 1: 400 + 300 = 700 (< 1000 threshold)
        // User 2: 600 + 500 = 1100 (>= 1000 threshold)
        // User 99 (inactive/removed): 500 (< 1000 threshold)
        store.record_both(1, 400, 300);
        store.record_both(2, 600, 500);
        store.record_up(99, 500);

        let d1 = store.drain_traffic_above_min(1_000);
        assert_eq!(
            d1,
            vec![TrafficRecord {
                user_id: 2,
                up: 600,
                down: 500,
            }]
        );

        // Neither User 1 nor inactive non-zero User 99 was wiped or pruned!
        assert!(store.traffic.contains_key(&1));
        assert!(store.traffic.contains_key(&99));

        // Next interval: User 1 adds 350 bytes (700 + 350 = 1050 >= 1000) -> now drains all 1050 bytes!
        store.record_down(1, 350);
        let d2 = store.drain_traffic_above_min(1_000);
        assert_eq!(
            d2,
            vec![TrafficRecord {
                user_id: 1,
                up: 400,
                down: 650,
            }]
        );
        assert!(store.traffic.contains_key(&99));

        // `min_bytes == 0` behaves identically to `drain_traffic()` and drains User 99's 500 bytes,
        // after which a subsequent drain prunes the now-zeroed stale User 99 entry.
        let d3 = store.drain_traffic_above_min(0);
        assert_eq!(
            d3,
            vec![TrafficRecord {
                user_id: 99,
                up: 500,
                down: 0,
            }]
        );
        assert!(store.drain_traffic_above_min(1_000).is_empty());
        assert!(!store.traffic.contains_key(&99));
    }
}
