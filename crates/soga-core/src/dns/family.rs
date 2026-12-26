use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

use soga_config::DnsStrategy;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::udp::monotonic_now_ms;

/// address family temporarily unavailable. Single transient packet drops never trip the breaker.
pub const FAMILY_FAILURE_THRESHOLD: u8 = 3;

/// Cooldown window (`30s`) after which a tripped family allows an automatic recovery probe.
pub const FAMILY_PROBE_COOLDOWN_MS: u64 = 30_000;

/// Background dual-stack routing reachability probe interval (`60s`).
pub const FAMILY_BG_PROBE_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct FamilySlot {
    consecutive_failures: AtomicU8,
    available: AtomicBool,
    tripped_at_ms: AtomicU64,
}

impl FamilySlot {
    const fn new() -> Self {
        Self {
            consecutive_failures: AtomicU8::new(0),
            available: AtomicBool::new(true),
            tripped_at_ms: AtomicU64::new(0),
        }
    }

    fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.available.store(true, Ordering::Release);
    }

    fn record_failure(&self, now_ms: u64) -> bool {
        let mut cur = self.consecutive_failures.load(Ordering::Relaxed);
        let next = loop {
            let candidate = cur.saturating_add(1);
            match self.consecutive_failures.compare_exchange_weak(
                cur,
                candidate,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break candidate,
                Err(actual) => cur = actual,
            }
        };
        if next >= FAMILY_FAILURE_THRESHOLD {
            let was_avail = self.available.swap(false, Ordering::AcqRel);
            if was_avail {
                self.tripped_at_ms.store(now_ms, Ordering::Release);
                return true;
            }
        }
        false
    }

    fn is_usable_at(&self, now_ms: u64, cooldown_ms: u64) -> bool {
        if self.available.load(Ordering::Acquire) {
            return true;
        }
        // Half-open auto-probe recovery: once cooldown elapses, allow a probe attempt and bump `tripped_at_ms`
        let tripped = self.tripped_at_ms.load(Ordering::Acquire);
        if now_ms.saturating_sub(tripped) >= cooldown_ms
            && self
                .tripped_at_ms
                .compare_exchange(tripped, now_ms, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            return true;
        }
        false
    }
}

/// 3-consecutive-failure dual-stack IPv4/IPv6 circuit breaker with auto-probe recovery.
#[derive(Debug)]
pub struct FamilyCircuitBreaker {
    v4: FamilySlot,
    v6: FamilySlot,
    cooldown_ms: u64,
}

impl Default for FamilyCircuitBreaker {
    fn default() -> Self {
        Self::new()
    }
}

impl FamilyCircuitBreaker {
    pub const fn new() -> Self {
        Self::with_cooldown_ms(FAMILY_PROBE_COOLDOWN_MS)
    }

    pub const fn with_cooldown_ms(cooldown_ms: u64) -> Self {
        Self {
            v4: FamilySlot::new(),
            v6: FamilySlot::new(),
            cooldown_ms,
        }
    }

    #[inline]
    pub fn record_v4_success(&self) {
        self.v4.record_success();
    }

    #[inline]
    pub fn record_v6_success(&self) {
        self.v6.record_success();
    }

    #[inline]
    pub fn record_v4_failure(&self) {
        self.record_v4_failure_at(monotonic_now_ms());
    }

    pub fn record_v4_failure_at(&self, now_ms: u64) {
        if self.v4.record_failure(now_ms) {
            debug!("IPv4 family circuit breaker opened after 3 consecutive failures");
        }
    }

    #[inline]
    pub fn record_v6_failure(&self) {
        self.record_v6_failure_at(monotonic_now_ms());
    }

    pub fn record_v6_failure_at(&self, now_ms: u64) {
        if self.v6.record_failure(now_ms) {
            debug!("IPv6 family circuit breaker opened after 3 consecutive failures");
        }
    }

    #[inline]
    pub fn is_v4_available(&self) -> bool {
        self.v4.available.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_v6_available(&self) -> bool {
        self.v6.available.load(Ordering::Acquire)
    }

    #[inline]
    pub fn v4_usable_at(&self, now_ms: u64) -> bool {
        self.v4.is_usable_at(now_ms, self.cooldown_ms)
    }

    #[inline]
    pub fn v6_usable_at(&self, now_ms: u64) -> bool {
        self.v6.is_usable_at(now_ms, self.cooldown_ms)
    }

    /// Computes the effective [`DnsStrategy`] after pruning unavailable families on dual-stack strategies.
    ///
    /// - Single-family explicit strategies (`Ipv4Only` / `Ipv6Only`) are respected as requested.
    /// - Dual-stack strategies (`Ipv4First` / `Ipv6First`) prune an open-circuit family when the
    ///   other family is healthy, falling back to `requested` if both are tripped so resolution never deadlocks.
    pub fn effective_strategy(&self, requested: DnsStrategy) -> DnsStrategy {
        self.effective_strategy_at(requested, monotonic_now_ms())
    }

    pub fn effective_strategy_at(&self, requested: DnsStrategy, now_ms: u64) -> DnsStrategy {
        match requested {
            DnsStrategy::Ipv4Only | DnsStrategy::Ipv6Only => requested,
            DnsStrategy::Ipv4First => {
                let v4_ok = self.v4_usable_at(now_ms);
                let v6_ok = self.v6_usable_at(now_ms);
                match (v4_ok, v6_ok) {
                    (true, true) | (false, false) => DnsStrategy::Ipv4First,
                    (true, false) => DnsStrategy::Ipv4Only,
                    (false, true) => DnsStrategy::Ipv6Only,
                }
            }
            DnsStrategy::Ipv6First => {
                let v4_ok = self.v4_usable_at(now_ms);
                let v6_ok = self.v6_usable_at(now_ms);
                match (v4_ok, v6_ok) {
                    (true, true) | (false, false) => DnsStrategy::Ipv6First,
                    (true, false) => DnsStrategy::Ipv4Only,
                    (false, true) => DnsStrategy::Ipv6Only,
                }
            }
        }
    }

    /// Probes local kernel routing table reachability for IPv4 and IPv6 via non-blocking UDP `connect()`
    /// ( — performs a pure route-table lookup in kernel space with zero network packets sent!).
    pub async fn probe_host_families_once(&self) {
        let v4_targets = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), 53),
        ];
        if probe_udp_route("0.0.0.0:0", &v4_targets).await {
            self.record_v4_success();
        } else {
            self.record_v4_failure();
        }

        let v6_targets = [
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                53,
            ),
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2400, 0x3200, 0, 0, 0, 0, 0, 1)),
                53,
            ),
        ];
        if probe_udp_route("[::]:0", &v6_targets).await {
            self.record_v6_success();
        } else {
            self.record_v6_failure();
        }
    }

    /// Spawns the background IPv4/IPv6 host reachability monitor.
    pub fn spawn_probe_loop(self: &Arc<Self>, cancel: CancellationToken) -> JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            this.probe_host_families_once().await;
            let mut ticker = tokio::time::interval(FAMILY_BG_PROBE_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;

            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        this.probe_host_families_once().await;
                    }
                }
            }
        })
    }
}

async fn probe_udp_route(bind_spec: &str, targets: &[SocketAddr]) -> bool {
    let Ok(sock) = UdpSocket::bind(bind_spec).await else {
        return false;
    };
    for &target in targets {
        if sock.connect(target).await.is_ok()
            && let Ok(local) = sock.local_addr()
            && !local.ip().is_unspecified()
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_family_circuit_breaker_trips_only_after_3_consecutive_failures_and_recovers() {
        let cb = FamilyCircuitBreaker::with_cooldown_ms(10_000);
        assert!(cb.is_v6_available());

        // Failure 1 & 2 -> still available!
        cb.record_v6_failure_at(1000);
        assert!(cb.is_v6_available());
        cb.record_v6_failure_at(2000);
        assert!(cb.is_v6_available());
        assert_eq!(
            cb.effective_strategy_at(DnsStrategy::Ipv6First, 2500),
            DnsStrategy::Ipv6First
        );

        // Success resets counter back to 0!
        cb.record_v6_success();
        cb.record_v6_failure_at(3000);
        cb.record_v6_failure_at(4000);
        assert!(cb.is_v6_available());

        // 3rd consecutive failure -> trips open!
        cb.record_v6_failure_at(5000);
        assert!(!cb.is_v6_available());
        assert_eq!(
            cb.effective_strategy_at(DnsStrategy::Ipv6First, 6000),
            DnsStrategy::Ipv4Only
        );

        // After 10,000ms cooldown -> allows one half-open auto-probe!
        assert_eq!(
            cb.effective_strategy_at(DnsStrategy::Ipv6First, 15_500),
            DnsStrategy::Ipv6First
        );
        // Probe succeeds -> circuit closes completely
        cb.record_v6_success();
        assert!(cb.is_v6_available());
        assert_eq!(
            cb.effective_strategy_at(DnsStrategy::Ipv6First, 16_000),
            DnsStrategy::Ipv6First
        );
    }
}
