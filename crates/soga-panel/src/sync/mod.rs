use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hashbrown::HashMap;

use crate::{AliveIpRecord, SubmitBatch, TrafficRecord};

static JITTER_HASH_STATE: OnceLock<RandomState> = OnceLock::new();
static JITTER_ANCHOR: OnceLock<Instant> = OnceLock::new();
static JITTER_SEQ: AtomicU64 = AtomicU64::new(0);

/// Compute a millisecond-precision symmetric jittered sleep duration:
///
/// - Converts `base_secs` and `random_range_secs` to milliseconds.
/// - When `random_range_secs == 0`, returns `Duration::from_secs(base_secs)` with zero jitter.
/// - Otherwise hashes the monotonic `Instant::now()` delta (plus an atomic sequence salt so
///   back-to-back calls within the same clock tick still decorrelate) using OS-seeded SipHash-1-3
///   (`RandomState`), producing a uniform offset in `[0, 2 * range_ms]` centered around `base_ms`
///   (`max(0, base_ms + jitter_ms - range_ms)`).
pub fn jitter_duration(base_secs: u64, random_range_secs: u64) -> Duration {
    let base_ms = base_secs.saturating_mul(1000);
    let range_ms = random_range_secs.saturating_mul(1000);
    if range_ms == 0 {
        return Duration::from_millis(base_ms);
    }

    let state = JITTER_HASH_STATE.get_or_init(RandomState::new);
    let anchor = JITTER_ANCHOR.get_or_init(Instant::now);
    let elapsed_nanos = anchor.elapsed().as_nanos();
    let seq = JITTER_SEQ.fetch_add(1, Ordering::Relaxed);

    let mut hasher = state.build_hasher();
    elapsed_nanos.hash(&mut hasher);
    seq.hash(&mut hasher);
    std::thread::current().id().hash(&mut hasher);
    let hash = hasher.finish();

    let span = range_ms.saturating_mul(2).saturating_add(1);
    let jitter_ms = hash % span;
    let sleep_ms = base_ms.saturating_add(jitter_ms).saturating_sub(range_ms);
    Duration::from_millis(sleep_ms)
}

/// Convert a threshold in KiB (`f64`, e.g. `submit_traffic_min_traffic`) into raw Bytes (`u64`).
#[inline]
pub fn kb_threshold_to_bytes(min_kb: f64) -> u64 {
    if !min_kb.is_finite() || min_kb <= 0.0 {
        return 0;
    }
    let bytes = min_kb * 1024.0;
    if bytes >= u64::MAX as f64 {
        u64::MAX
    } else {
        bytes as u64
    }
}

/// Filter user traffic records against `submit_traffic_min_traffic` (in KiB).
///
/// Retains only users where `(up + down) > 0 && (up + down) >= trunc(min_traffic_kb * 1024.0)`.
pub fn filter_traffic_records(records: &[TrafficRecord], min_traffic_kb: f64) -> Vec<TrafficRecord> {
    let threshold_bytes = kb_threshold_to_bytes(min_traffic_kb);
    records
        .iter()
        .filter(|rec| {
            let total = rec.up.saturating_add(rec.down);
            total > 0 && total >= threshold_bytes
        })
        .cloned()
        .collect()
}

/// Cross-filter alive IP records against **unfiltered** cycle user traffic:
///
/// - Always drops records with an empty `ips` list.
/// - When `min_alive_traffic_kb > 0.0`, builds a SwissTable (`hashbrown::HashMap<u32, u64>`)
///   mapping `user_id -> up + down` from `unfiltered_traffic`, and retains only alive-IP records
///   whose `user_id` generated at least `trunc(min_alive_traffic_kb * 1024.0)` bytes in this cycle.
pub fn filter_alive_ip_records(
    alive_ips: &[AliveIpRecord],
    unfiltered_traffic: &[TrafficRecord],
    min_alive_traffic_kb: f64,
) -> Vec<AliveIpRecord> {
    let threshold_bytes = kb_threshold_to_bytes(min_alive_traffic_kb);
    if threshold_bytes == 0 {
        return alive_ips
            .iter()
            .filter(|rec| !rec.ips.is_empty())
            .cloned()
            .collect();
    }

    let mut traffic_by_uid: HashMap<u32, u64> = HashMap::with_capacity(unfiltered_traffic.len());
    for rec in unfiltered_traffic {
        let entry = traffic_by_uid.entry(rec.user_id).or_insert(0);
        *entry = entry.saturating_add(rec.up.saturating_add(rec.down));
    }

    alive_ips
        .iter()
        .filter(|rec| {
            !rec.ips.is_empty()
                && traffic_by_uid.get(&rec.user_id).copied().unwrap_or(0) >= threshold_bytes
        })
        .cloned()
        .collect()
}

/// Apply both `submit_traffic_min_traffic` and `submit_alive_ip_min_traffic` thresholds
/// to a raw [`SubmitBatch`], evaluating alive-IP cross-filtering against the pre-filtered
/// raw traffic snapshot.
pub fn filter_submit_batch(
    raw_batch: &SubmitBatch,
    min_traffic_kb: f64,
    min_alive_traffic_kb: f64,
) -> SubmitBatch {
    let alive_ips = filter_alive_ip_records(
        &raw_batch.alive_ips,
        &raw_batch.traffic,
        min_alive_traffic_kb,
    );
    let traffic = filter_traffic_records(&raw_batch.traffic, min_traffic_kb);
    SubmitBatch {
        traffic,
        alive_ips,
        audit_logs: raw_batch.audit_logs.clone(),
    }
}
