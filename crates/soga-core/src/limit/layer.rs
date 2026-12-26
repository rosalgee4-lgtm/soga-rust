use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use smallvec::SmallVec;

/// Fixed 1-second GCRA burst tolerance ($\tau = 10^9\text{ ns}$), allowing up to `1s * rate_bps`
/// accumulated burst credits without permitting >2 GiB 32-bit overflow or large-chunk bypass.
pub const GCRA_BURST_TOLERANCE_NS: u64 = 1_000_000_000;

/// Lock-free Generic Cell Rate Algorithm (GCRA) leaky bucket.
///
/// allocates 64 B (`align 8`) for `ArcInner` (16 B refcounts + 48 B payload).
/// - `rate_bps == 0` represents unlimited bandwidth (zero delay, zero drops).
/// - Supports lock-free runtime rate updates (`set_rate_bps`) from `RedisSpeedLimiter` water-filling
///   and `DynamicSpeedLimiter` penalty transitions without disturbing existing connections.
#[derive(Debug)]
pub struct GcraBucket {
    rate_bps: AtomicU64,
    tat_ns: AtomicU64,
    consumed_bytes: AtomicU64,
    base_instant: Instant,
    track_bytes: bool,
}

impl GcraBucket {
    pub fn new(rate_bps: u64, track_bytes: bool) -> Self {
        Self {
            rate_bps: AtomicU64::new(rate_bps),
            tat_ns: AtomicU64::new(0),
            consumed_bytes: AtomicU64::new(0),
            base_instant: Instant::now(),
            track_bytes,
        }
    }

    pub fn new_arc(rate_bps: u64, track_bytes: bool) -> Arc<Self> {
        Arc::new(Self::new(rate_bps, track_bytes))
    }

    #[inline]
    pub fn rate_bps(&self) -> u64 {
        self.rate_bps.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn set_rate_bps(&self, new_rate_bps: u64) {
        self.rate_bps.store(new_rate_bps, Ordering::Relaxed);
    }

    /// Atomically swaps and resets `consumed_bytes` to `0` for periodic throughput samplers
    /// (`RedisSpeedLimiter` and `DynamicSpeedLimiter`).
    #[inline]
    pub fn swap_consumed_bytes(&self) -> u64 {
        self.consumed_bytes.swap(0, Ordering::Relaxed)
    }

    #[inline]
    pub fn load_consumed_bytes(&self) -> u64 {
        self.consumed_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn add_consumed_bytes(&self, bytes: u64) {
        if self.track_bytes && bytes > 0 {
            self.consumed_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    fn now_rel_ns(&self) -> u64 {
        let elapsed = Instant::now().saturating_duration_since(self.base_instant);
        elapsed.as_nanos().min(u64::MAX as u128) as u64
    }

    #[inline]
    fn emission_interval_ns(bytes: usize, rate_bps: u64) -> u64 {
        let ns = (bytes as u128).saturating_mul(1_000_000_000u128) / (rate_bps as u128);
        ns.min(u64::MAX as u128) as u64
    }

    /// Advances the GCRA Theoretical Arrival Time (`TAT`) for a stream chunk of `bytes`,
    /// returning the exact async sleep duration required when `TAT_new > t_now + 1s`.
    pub fn consume_stream(&self, bytes: usize) -> Duration {
        self.consume_stream_at(bytes, self.now_rel_ns())
    }

    /// Deterministic relative-nanosecond variant of [`GcraBucket::consume_stream`].
    pub fn consume_stream_at(&self, bytes: usize, now_ns: u64) -> Duration {
        if bytes == 0 {
            return Duration::ZERO;
        }
        if self.track_bytes {
            self.consumed_bytes
                .fetch_add(bytes as u64, Ordering::Relaxed);
        }

        let rate = self.rate_bps.load(Ordering::Relaxed);
        if rate == 0 {
            return Duration::ZERO;
        }

        let delta_ns = Self::emission_interval_ns(bytes, rate);
        let allow_at = now_ns.saturating_add(GCRA_BURST_TOLERANCE_NS);

        loop {
            let old_tat = self.tat_ns.load(Ordering::Relaxed);
            let new_tat = old_tat.max(now_ns).saturating_add(delta_ns);
            if self
                .tat_ns
                .compare_exchange_weak(old_tat, new_tat, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                let wait_ns = new_tat.saturating_sub(allow_at);
                return Duration::from_nanos(wait_ns);
            }
        }
    }

    /// Non-blocking probe checking whether `bytes` fits within the 1-second burst window at `now_ns`
    /// without mutating `tat_ns`.
    #[inline]
    pub fn can_accommodate_datagram_at(&self, bytes: usize, now_ns: u64) -> bool {
        if bytes == 0 {
            return true;
        }
        let rate = self.rate_bps.load(Ordering::Relaxed);
        if rate == 0 {
            return true;
        }
        let delta_ns = Self::emission_interval_ns(bytes, rate);
        let old_tat = self.tat_ns.load(Ordering::Relaxed);
        let new_tat = old_tat.max(now_ns).saturating_add(delta_ns);
        new_tat <= now_ns.saturating_add(GCRA_BURST_TOLERANCE_NS)
    }

    /// Non-blocking UDP datagram GCRA admission:
    /// - Returns `true` and commits `TAT_new` if `TAT_new <= t_now + 1s`.
    /// - Returns `false` without advancing `TAT` if the datagram exceeds the burst window (tail-drop).
    pub fn try_consume_datagram(&self, bytes: usize) -> bool {
        self.try_consume_datagram_at(bytes, self.now_rel_ns())
    }

    /// Deterministic relative-nanosecond variant of [`GcraBucket::try_consume_datagram`].
    pub fn try_consume_datagram_at(&self, bytes: usize, now_ns: u64) -> bool {
        if bytes == 0 {
            return true;
        }
        let rate = self.rate_bps.load(Ordering::Relaxed);
        if rate == 0 {
            if self.track_bytes {
                self.consumed_bytes
                    .fetch_add(bytes as u64, Ordering::Relaxed);
            }
            return true;
        }

        let delta_ns = Self::emission_interval_ns(bytes, rate);
        let limit_ns = now_ns.saturating_add(GCRA_BURST_TOLERANCE_NS);

        loop {
            let old_tat = self.tat_ns.load(Ordering::Relaxed);
            let new_tat = old_tat.max(now_ns).saturating_add(delta_ns);
            if new_tat > limit_ns {
                return false;
            }
            if self
                .tat_ns
                .compare_exchange_weak(old_tat, new_tat, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                if self.track_bytes {
                    self.consumed_bytes
                        .fetch_add(bytes as u64, Ordering::Relaxed);
                }
                return true;
            }
        }
    }
}

/// Stack-inlined 3-tier GCRA cascade (`[node_bucket, user_bucket, dynamic_penalty_bucket]`).
pub type BucketCascade = SmallVec<[Arc<GcraBucket>; 3]>;

/// Assembles up to 3 active buckets (`node`, `user`, `dynamic`) into a stack-allocated [`BucketCascade`].
pub fn build_bucket_cascade(
    node_bucket: Option<Arc<GcraBucket>>,
    user_bucket: Option<Arc<GcraBucket>>,
    dynamic_bucket: Option<Arc<GcraBucket>>,
) -> BucketCascade {
    let mut cascade = BucketCascade::new();
    if let Some(b) = node_bucket {
        cascade.push(b);
    }
    if let Some(b) = user_bucket {
        cascade.push(b);
    }
    if let Some(b) = dynamic_bucket {
        cascade.push(b);
    }
    cascade
}

/// Advances all buckets in `cascade` for `bytes` and returns $\max_i w_i$.
#[inline]
pub fn consume_stream_cascade(cascade: &[Arc<GcraBucket>], bytes: usize) -> Duration {
    let mut max_wait = Duration::ZERO;
    for bucket in cascade {
        let w = bucket.consume_stream(bytes);
        if w > max_wait {
            max_wait = w;
        }
    }
    max_wait
}

/// Probes and commits `bytes` across all buckets in `cascade` for a UDP datagram.
/// Returns `false` (tail-drop) if any tier rejects the packet.
#[inline]
pub fn try_consume_datagram_cascade(cascade: &[Arc<GcraBucket>], bytes: usize) -> bool {
    if bytes == 0 || cascade.is_empty() {
        return true;
    }
    if cascade.len() == 1 {
        return cascade[0].try_consume_datagram(bytes);
    }

    // Pre-check all tiers first so a packet rejected by Tier 3 (dynamic penalty) does not burn
    // Tier 1 (node-wide) burst allowance.
    for bucket in cascade {
        let rel_ns = bucket.now_rel_ns();
        if !bucket.can_accommodate_datagram_at(bytes, rel_ns) {
            return false;
        }
    }

    for bucket in cascade {
        if !bucket.try_consume_datagram(bytes) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gcra_bucket_burst_and_exact_wait_math() {
        let bucket = GcraBucket::new(1_000, true); // 1000 B/s -> 1s burst = 1000 B

        // 1. First 1,000 bytes at t=0 fits exactly inside the 1s burst tolerance -> 0 wait!
        assert_eq!(bucket.consume_stream_at(600, 0), Duration::ZERO);
        assert_eq!(bucket.consume_stream_at(400, 0), Duration::ZERO);

        // 2. Additional 500 bytes at t=0 exceeds 1s burst by 0.5s -> 500ms wait!
        assert_eq!(
            bucket.consume_stream_at(500, 0),
            Duration::from_millis(500)
        );
        assert_eq!(bucket.swap_consumed_bytes(), 1_500);
        assert_eq!(bucket.load_consumed_bytes(), 0);

        // 3. Large single chunk > burst (e.g. 4000 B on 1000 B/s limit after idle at t=10s)
        //    must NOT bypass limiting (unlike Go v2 ReserveN bug): TAT = 10s + 4s = 14s, allow_at = 11s -> 3s wait!
        let wait_large = bucket.consume_stream_at(4_000, 10_000_000_000);
        assert_eq!(wait_large, Duration::from_secs(3));
    }

    #[test]
    fn test_gcra_datagram_tail_drop_does_not_advance_tat() {
        let bucket = GcraBucket::new(1_000, true);
        assert!(bucket.try_consume_datagram_at(800, 0));
        // 300 more bytes at t=0 would reach 1100 > 1000 burst -> rejected without advancing TAT!
        assert!(!bucket.try_consume_datagram_at(300, 0));
        // Because TAT remained at 0.8s, a 200-byte packet at t=0 STILL passes!
        assert!(bucket.try_consume_datagram_at(200, 0));
        assert_eq!(bucket.swap_consumed_bytes(), 1_000);
    }
}
