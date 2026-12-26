use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static MONOTONIC_ANCHOR: OnceLock<Instant> = OnceLock::new();

/// Returns monotonic elapsed milliseconds since process initialization.
#[inline]
pub fn monotonic_now_ms() -> u64 {
    let anchor = MONOTONIC_ANCHOR.get_or_init(Instant::now);
    u64::try_from(anchor.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Lock-free monotonic millisecond idle tracker for UDP NAT sessions (`udp/activity.rs`).
///
/// Updating activity on hot per-datagram paths costs a single `AtomicU64::store(Relaxed)`
/// without touching kernel/Tokio timer wheels.
#[derive(Debug)]
pub struct ActivityTimer {
    last_active_ms: AtomicU64,
}

impl Default for ActivityTimer {
    fn default() -> Self {
        Self::new()
    }
}

impl ActivityTimer {
    #[inline]
    pub fn new() -> Self {
        Self {
            last_active_ms: AtomicU64::new(monotonic_now_ms()),
        }
    }

    #[inline]
    pub fn with_initial_ms(now_ms: u64) -> Self {
        Self {
            last_active_ms: AtomicU64::new(now_ms),
        }
    }

    /// Marks the session active at the current monotonic tick.
    #[inline]
    pub fn touch(&self) {
        self.touch_at(monotonic_now_ms());
    }

    #[inline]
    pub fn touch_at(&self, now_ms: u64) {
        self.last_active_ms.fetch_max(now_ms, Ordering::Relaxed);
    }

    #[inline]
    pub fn last_active_ms(&self) -> u64 {
        self.last_active_ms.load(Ordering::Relaxed)
    }

    /// Returns elapsed idle duration since the most recent [`Self::touch`].
    #[inline]
    pub fn idle_duration(&self) -> Duration {
        self.idle_duration_at(monotonic_now_ms())
    }

    #[inline]
    pub fn idle_duration_at(&self, now_ms: u64) -> Duration {
        let last = self.last_active_ms.load(Ordering::Relaxed);
        Duration::from_millis(now_ms.saturating_sub(last))
    }

    /// Returns `true` when the session has been idle for at least `timeout`.
    #[inline]
    pub fn is_expired(&self, timeout: Duration) -> bool {
        self.idle_duration() >= timeout
    }

    #[inline]
    pub fn is_expired_at(&self, timeout: Duration, now_ms: u64) -> bool {
        self.idle_duration_at(now_ms) >= timeout
    }

    /// Returns remaining duration before `timeout` elapses (`Duration::ZERO` if already expired).
    #[inline]
    pub fn remaining(&self, timeout: Duration) -> Duration {
        timeout.saturating_sub(self.idle_duration())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_activity_timer_monotonic_expiry_and_touch() {
        let timer = ActivityTimer::with_initial_ms(1_000);
        let timeout = Duration::from_secs(120);

        assert!(!timer.is_expired_at(timeout, 120_999));
        assert!(timer.is_expired_at(timeout, 121_000));

        timer.touch_at(100_000);
        assert!(!timer.is_expired_at(timeout, 219_999));
        assert!(timer.is_expired_at(timeout, 220_000));
    }
}
