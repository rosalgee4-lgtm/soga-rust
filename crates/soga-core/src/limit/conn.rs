use std::sync::{Arc, Weak};
use std::sync::atomic::{AtomicU32, Ordering};

use dashmap::DashMap;
use parking_lot::Mutex;

use super::LimitRejectReason;
use super::redis_tcp::RedisTcpLimiter;

/// Per-node atomic active TCP/UDP connection counters enforcing `user_tcp_limit` / `user.tcp_limit`
/// and `node_client_limit` ().
#[derive(Debug)]
pub struct LocalConnLimiter {
    node_client_limit: AtomicU32,
    active_tcp: AtomicU32,
    active_udp: AtomicU32,
    user_tcp_counts: DashMap<u32, u32>,
    carryover_targets: Mutex<Vec<(u64, Weak<RedisTcpLimiter>)>>,
}

impl LocalConnLimiter {
    pub fn new(node_client_limit: u32) -> Arc<Self> {
        Arc::new(Self {
            node_client_limit: AtomicU32::new(node_client_limit),
            active_tcp: AtomicU32::new(0),
            active_udp: AtomicU32::new(0),
            user_tcp_counts: DashMap::new(),
            carryover_targets: Mutex::new(Vec::new()),
        })
    }

    pub fn set_node_client_limit(&self, node_client_limit: u32) {
        self.node_client_limit
            .store(node_client_limit, Ordering::Relaxed);
    }

    pub fn active_tcp_conns(&self) -> u32 {
        self.active_tcp.load(Ordering::Relaxed)
    }

    pub fn active_udp_conns(&self) -> u32 {
        self.active_udp.load(Ordering::Relaxed)
    }

    pub fn user_active_tcp(&self, user_id: u32) -> u32 {
        self.user_tcp_counts
            .get(&user_id)
            .map(|v| *v.value())
            .unwrap_or(0)
    }

    /// Atomically snapshots currently open per-user TCP connection counts into a newly built
    /// [`RedisTcpLimiter`] and registers it so pre-existing connections decrement its count on close.
    pub(crate) fn register_redis_tcp_carryover(
        &self,
        instance_id: u64,
        target: &Arc<RedisTcpLimiter>,
    ) {
        let mut guard = self.carryover_targets.lock();
        guard.retain(|(_, w)| w.strong_count() > 0);
        for entry in self.user_tcp_counts.iter() {
            let uid = *entry.key();
            let count = *entry.value();
            if uid != 0 && count > 0 {
                target.increment_local_count(uid, count);
            }
        }
        guard.push((instance_id, Arc::downgrade(target)));
    }

    /// Attempts to acquire a local TCP or UDP connection slot.
    ///
    /// When `enforce_local_user_tcp` is `false` (because `RedisTcpLimiter` is enforcing the global
    /// TCP limit), node-wide `node_client_limit` and atomic `active_tcp` telemetry are still tracked!
    pub fn try_acquire(
        self: &Arc<Self>,
        user_id: u32,
        user_tcp_limit: u32,
        is_tcp: bool,
        enforce_local_user_tcp: bool,
    ) -> Result<LocalConnGuard, LimitRejectReason> {
        self.try_acquire_with_redis_id(
            user_id,
            user_tcp_limit,
            is_tcp,
            enforce_local_user_tcp,
            0,
        )
    }

    pub(crate) fn try_acquire_with_redis_id(
        self: &Arc<Self>,
        user_id: u32,
        user_tcp_limit: u32,
        is_tcp: bool,
        enforce_local_user_tcp: bool,
        redis_tcp_id: u64,
    ) -> Result<LocalConnGuard, LimitRejectReason> {
        // 1. Node-wide total concurrent connection check (`node_client_limit`)
        let node_limit = self.node_client_limit.load(Ordering::Relaxed);
        if node_limit > 0 {
            let cur_total = self
                .active_tcp
                .load(Ordering::Relaxed)
                .saturating_add(self.active_udp.load(Ordering::Relaxed));
            if cur_total >= node_limit {
                return Err(if is_tcp {
                    LimitRejectReason::LocalTcpLimit
                } else {
                    LimitRejectReason::LocalDeviceLimit
                });
            }
        }

        // 2. Per-user concurrent TCP check
        let mut tracked_user_tcp = false;
        if is_tcp && user_id != 0 {
            let mut cg = self.carryover_targets.lock();
            {
                let mut entry = self.user_tcp_counts.entry(user_id).or_insert(0);
                if enforce_local_user_tcp && user_tcp_limit > 0 && *entry >= user_tcp_limit {
                    return Err(LimitRejectReason::LocalTcpLimit);
                }
                *entry = entry.saturating_add(1);
                tracked_user_tcp = true;
            }
            if !cg.is_empty() {
                cg.retain(|(target_id, weak_rt)| {
                    if let Some(rt) = weak_rt.upgrade() {
                        if redis_tcp_id != *target_id {
                            rt.increment_local_count(user_id, 1);
                        }
                        true
                    } else {
                        false
                    }
                });
            }
        }

        if is_tcp {
            self.active_tcp.fetch_add(1, Ordering::Relaxed);
        } else {
            self.active_udp.fetch_add(1, Ordering::Relaxed);
        }

        Ok(LocalConnGuard {
            limiter: Arc::clone(self),
            user_id,
            is_tcp,
            tracked_user_tcp,
            redis_tcp_id,
        })
    }
}

/// RAII guard returned by [`LocalConnLimiter::try_acquire`].
#[derive(Debug)]
pub struct LocalConnGuard {
    limiter: Arc<LocalConnLimiter>,
    user_id: u32,
    is_tcp: bool,
    tracked_user_tcp: bool,
    redis_tcp_id: u64,
}

impl Drop for LocalConnGuard {
    fn drop(&mut self) {
        if self.is_tcp {
            self.limiter.active_tcp.fetch_sub(1, Ordering::Relaxed);
            if self.tracked_user_tcp {
                let mut cg = self.limiter.carryover_targets.lock();
                let mut remove_key = false;
                if let Some(mut entry) = self.limiter.user_tcp_counts.get_mut(&self.user_id) {
                    *entry = entry.saturating_sub(1);
                    if *entry == 0 {
                        remove_key = true;
                    }
                }
                if remove_key {
                    self.limiter
                        .user_tcp_counts
                        .remove_if(&self.user_id, |_, count| *count == 0);
                }
                if !cg.is_empty() {
                    let uid = self.user_id;
                    let own_id = self.redis_tcp_id;
                    cg.retain(|(target_id, weak_rt)| {
                        if let Some(rt) = weak_rt.upgrade() {
                            if own_id != *target_id {
                                rt.decrement_local_count(uid);
                            }
                            true
                        } else {
                            false
                        }
                    });
                }
            }
        } else {
            self.limiter.active_udp.fetch_sub(1, Ordering::Relaxed);
        }
    }
}
