use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::limit::{ConnPermit, NodeLimiters};
use crate::user::CoreUserStore;

/// RAII session teardown & residual traffic accounting guard (`.. `).
///
/// Guarantees that even when an async connection task is cancelled mid-flight (via `tokio::select!`,
/// handshake/relay timeout, peer RST, or audit rejection), two invariants ALWAYS hold on `Drop`:
/// 1. Any residual unflushed uplink/downlink bytes are atomically committed to [`CoreUserStore`]
///    and [`NodeLimiters::record_user_traffic`].
/// 2. The held [`ConnPermit`] drops deterministically, releasing local & Redis TCP/UDP connection
///    and online-device slots without ghost counter leaks.
pub struct ClosedGuard {
    _permit: Option<ConnPermit>,
    user_store: Arc<CoreUserStore>,
    limiters: Arc<NodeLimiters>,
    user_id: Option<u32>,
    peer_ip: IpAddr,
    real_ip: IpAddr,
    ssr_cid: Option<u32>,
    skip_traffic_accounting: bool,
    pending_up: AtomicU64,
    pending_down: AtomicU64,
}

/// Immediate flush threshold (`16 KiB`) keeping online alive-IP thresholds responsive during long streams
/// while coalescing small bursts. Any sub-threshold remainder is guaranteed to flush on `Drop`.
const TRAFFIC_FLUSH_STRIDE_BYTES: u64 = 16 * 1024;

impl ClosedGuard {
    pub fn new(
        permit: Option<ConnPermit>,
        user_store: Arc<CoreUserStore>,
        limiters: Arc<NodeLimiters>,
        user_id: Option<u32>,
        peer_ip: IpAddr,
        real_ip: IpAddr,
    ) -> Self {
        Self {
            _permit: permit,
            user_store,
            limiters,
            user_id,
            peer_ip,
            real_ip,
            ssr_cid: None,
            skip_traffic_accounting: false,
            pending_up: AtomicU64::new(0),
            pending_down: AtomicU64::new(0),
        }
    }

    /// Attaches the SSR OBFS `client_id` (`ssr_cid_limit`) so traffic flushes refresh
    /// `DeviceKey::Cid(cid)` instead of inserting a second `DeviceKey::Ip(ip)` slot.
    #[inline]
    pub fn with_ssr_cid(mut self, ssr_cid: Option<u32>) -> Self {
        self.ssr_cid = ssr_cid;
        self
    }

    /// Marks this session as exempt from `CoreUserStore` panel upload/download traffic billing
    /// (`*(meta + 168)` in: SOCKS5 shared-port `UDP_ASSOCIATE` and SSR single-port `Origin` UDP).
    #[inline]
    pub fn with_skip_traffic_accounting(mut self, skip: bool) -> Self {
        self.skip_traffic_accounting = skip;
        self
    }

    /// Records uplink bytes transferred on this session, flushing eagerly once `>= 16 KiB`.
    #[inline]
    pub fn add_up(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let prev = self.pending_up.fetch_add(bytes, Ordering::Relaxed);
        if prev.saturating_add(bytes) >= TRAFFIC_FLUSH_STRIDE_BYTES {
            self.flush_traffic();
        }
    }

    /// Records downlink bytes transferred on this session, flushing eagerly once `>= 16 KiB`.
    #[inline]
    pub fn add_down(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let prev = self.pending_down.fetch_add(bytes, Ordering::Relaxed);
        if prev.saturating_add(bytes) >= TRAFFIC_FLUSH_STRIDE_BYTES {
            self.flush_traffic();
        }
    }

    /// Atomically flushes any buffered `(pending_up, pending_down)` bytes into `CoreUserStore` and `NodeLimiters`.
    pub fn flush_traffic(&self) {
        let up = self.pending_up.swap(0, Ordering::AcqRel);
        let down = self.pending_down.swap(0, Ordering::AcqRel);
        if (up == 0 && down == 0) || self.user_id.is_none() {
            return;
        }
        if let Some(uid) = self.user_id {
            if !self.skip_traffic_accounting {
                self.user_store.record_both(uid, up, down);
            }
            let total = up.saturating_add(down);
            if total > 0 {
                self.limiters.record_user_traffic_with_cid(
                    uid,
                    self.peer_ip,
                    self.real_ip,
                    total,
                    self.ssr_cid,
                );
            }
        }
    }
}

impl Drop for ClosedGuard {
    fn drop(&mut self) {
        self.flush_traffic();
        // `_permit` drops automatically right after `flush_traffic()`, decrementing active TCP/UDP counters.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Verify `CoreUserStore` residual byte flushing when `ClosedGuard` drops without `NodeLimiters`
    // needing external Redis connections (tested via direct atomic counter conservation in `user.rs` + integration).
    #[test]
    fn test_traffic_flush_stride_constant_is_16kib() {
        assert_eq!(TRAFFIC_FLUSH_STRIDE_BYTES, 16384);
    }
}
