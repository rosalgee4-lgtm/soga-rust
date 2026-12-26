use std::fmt;
use std::sync::LazyLock;
use std::time::Instant;

use hashbrown::HashSet;
use parking_lot::Mutex;
use rand::RngCore;
use rand::rngs::OsRng;

/// Default global target capacity across all shards (` = 400,000`).
pub const DEFAULT_TOTAL_CAPACITY: usize = 400_000;

/// Bits allocated per entry in each generation's Bloom bitset.
pub const BITS_PER_ENTRY: usize = 29;

/// Number of Kirsch-Mitzenmacher double-hashing bit probes ($k = 20$, $p \approx 9.68 \times 10^{-7}$).
pub const NUM_PROBES: usize = 20;

static GLOBAL_BLOOM_FILTER: LazyLock<ShardedBloomReplayFilter> =
    LazyLock::new(ShardedBloomReplayFilter::new);

#[inline]
const fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);

    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;

    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;

    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// Keyed SipHash-1-3 PRF providing HashDoS-resistant 64-bit digests for shard routing
/// and Kirsch-Mitzenmacher double hashing.
pub fn siphash13(k0: u64, k1: u64, data: &[u8]) -> u64 {
    let mut v0 = k0 ^ 0x736f6d6570736575;
    let mut v1 = k1 ^ 0x646f72616e646f6d;
    let mut v2 = k0 ^ 0x6c7967656e657261;
    let mut v3 = k1 ^ 0x7465646279746573;

    let len = data.len();
    let full_chunks = len / 8;
    for i in 0..full_chunks {
        let base = i * 8;
        let m = u64::from_le_bytes([
            data[base],
            data[base + 1],
            data[base + 2],
            data[base + 3],
            data[base + 4],
            data[base + 5],
            data[base + 6],
            data[base + 7],
        ]);
        v3 ^= m;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let mut tail = ((len & 0xff) as u64) << 56;
    let rem = &data[full_chunks * 8..];
    for (idx, &byte) in rem.iter().enumerate() {
        tail |= u64::from(byte) << (idx * 8);
    }

    v3 ^= tail;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= tail;

    v2 ^= 0xff;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}

#[inline]
fn random_sip_keys() -> (u64, u64) {
    let mut buf = [0u8; 16];
    OsRng.fill_bytes(&mut buf);
    let k0 = u64::from_le_bytes(buf[..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(buf[8..16].try_into().unwrap());
    (k0, k1)
}

struct BloomShard {
    current: Box<[u64]>,
    previous: Box<[u64]>,
    capacity: usize,
    count: usize,
}

impl BloomShard {
    fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        let words = capacity
            .saturating_mul(BITS_PER_ENTRY)
            .div_ceil(64)
            .max(1);
        Self {
            current: vec![0u64; words].into_boxed_slice(),
            previous: vec![0u64; words].into_boxed_slice(),
            capacity,
            count: 0,
        }
    }

    #[inline]
    fn test_bitset(words: &[u64], h1: u64, h2: u64) -> bool {
        let num_bits = (words.len() as u64) << 6;
        let mut pos = h1;
        for _ in 0..NUM_PROBES {
            let bit = (pos % num_bits) as usize;
            let word = words[bit >> 6];
            if (word & (1u64 << (bit & 63))) == 0 {
                return false;
            }
            pos = pos.wrapping_add(h2);
        }
        true
    }

    #[inline]
    fn contains_hash(&self, hash: u64) -> bool {
        let h1 = u64::from(hash as u32);
        let h2 = u64::from(((hash >> 32) as u32) | 1);
        Self::test_bitset(&self.current, h1, h2) || Self::test_bitset(&self.previous, h1, h2)
    }

    #[inline]
    fn insert_hash(&mut self, hash: u64) -> bool {
        if self.contains_hash(hash) {
            return false;
        }

        if self.count >= self.capacity {
            std::mem::swap(&mut self.current, &mut self.previous);
            self.current.fill(0);
            self.count = 1;
        } else {
            self.count += 1;
        }

        let num_bits = (self.current.len() as u64) << 6;
        let h1 = u64::from(hash as u32);
        let h2 = u64::from(((hash >> 32) as u32) | 1);
        let mut pos = h1;
        for _ in 0..NUM_PROBES {
            let bit = (pos % num_bits) as usize;
            self.current[bit >> 6] |= 1u64 << (bit & 63);
            pos = pos.wrapping_add(h2);
        }

        true
    }
}

/// 128-byte aligned shard wrapper spanning two 64B cache lines,
/// preventing cross-core hardware prefetcher false sharing.
#[repr(align(128))]
struct AlignedBloomShard {
    lock: Mutex<BloomShard>,
}

/// Engine 1: CPU-sharded, 128-byte cache-line-aligned dual-generation ping-pong Bloom replay filter
/// .
///
///Separates pre-authentication read-only probing ([`Self::check_readonly`]) from post-authentication
/// insertion ([`Self::insert`]) so wrong-password / garbage-packet floods cannot pollute the bitset.
pub struct ShardedBloomReplayFilter {
    shards: Box<[AlignedBloomShard]>,
    k0: u64,
    k1: u64,
    shard_shift: u32,
    shard_capacity: usize,
}

impl Default for ShardedBloomReplayFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ShardedBloomReplayFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardedBloomReplayFilter")
            .field("shard_count", &self.shards.len())
            .field("shard_capacity", &self.shard_capacity)
            .finish_non_exhaustive()
    }
}

impl ShardedBloomReplayFilter {
    /// Creates a new filter with the default `400,000` per-generation capacity and
    /// `next_power_of_two(max(4 * available_parallelism(), 4))` shards.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_TOTAL_CAPACITY)
    }

    /// Creates a filter with custom `total_capacity` across `4 * CPU` shards.
    pub fn with_capacity(total_capacity: usize) -> Self {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let num_shards = cpus.saturating_mul(4).max(4).next_power_of_two();
        Self::with_shards_and_capacity(num_shards, total_capacity)
    }

    /// Creates a filter with an explicit shard count (rounded up to a power of two `>= 2`) and total capacity.
    pub fn with_shards_and_capacity(num_shards: usize, total_capacity: usize) -> Self {
        let num_shards = num_shards.max(2).next_power_of_two();
        let shard_bits = num_shards.trailing_zeros();
        let shard_shift = 64 - shard_bits;
        let total_capacity = total_capacity.max(num_shards);
        let shard_capacity = total_capacity.div_ceil(num_shards).max(1);
        let (k0, k1) = random_sip_keys();

        let shards: Vec<AlignedBloomShard> = (0..num_shards)
            .map(|_| AlignedBloomShard {
                lock: Mutex::new(BloomShard::new(shard_capacity)),
            })
            .collect();

        Self {
            shards: shards.into_boxed_slice(),
            k0,
            k1,
            shard_shift,
            shard_capacity,
        }
    }

    /// Process-wide shared `ShardedBloomReplayFilter` instance.
    #[inline]
    pub fn global() -> &'static Self {
        &GLOBAL_BLOOM_FILTER
    }

    #[inline]
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    #[inline]
    pub fn shard_capacity(&self) -> usize {
        self.shard_capacity
    }

    #[inline]
    fn hash_and_shard(&self, salt: &[u8]) -> (u64, usize) {
        let hash = siphash13(self.k0, self.k1, salt);
        let idx = (hash >> self.shard_shift) as usize;
        (hash, idx)
    }

    /// Stage-3 pre-authentication read-only replay probe.
    ///
    /// Returns `true` if `salt` is already present (replay detected) and `false` if fresh,
    /// **without mutating** either generation's bitset or entry counter.
    pub fn check_readonly(&self, salt: &[u8]) -> bool {
        let (hash, idx) = self.hash_and_shard(salt);
        let shard = self.shards[idx].lock.lock();
        shard.contains_hash(hash)
    }

    /// Alias for [`Self::check_readonly`].
    #[inline]
    pub fn contains(&self, salt: &[u8]) -> bool {
        self.check_readonly(salt)
    }

    /// Post-authentication atomic check-and-insert.
    ///
    /// Following `std::collections::HashSet::insert` and binary (`v14 ^ 1`):
    /// - Returns `true` if `salt` was **newly inserted** (valid, non-replayed handshake).
    /// - Returns `false` if `salt` was **already present** (replay detected!).
    pub fn insert(&self, salt: &[u8]) -> bool {
        let (hash, idx) = self.hash_and_shard(salt);
        let mut shard = self.shards[idx].lock.lock();
        shard.insert_hash(hash)
    }

    /// Clears all shards across both generations.
    pub fn clear(&self) {
        for aligned in self.shards.iter() {
            let mut shard = aligned.lock.lock();
            shard.current.fill(0);
            shard.previous.fill(0);
            shard.count = 0;
        }
    }
}

struct TimedExactState {
    current: HashSet<u64>,
    previous: HashSet<u64>,
    last_rotate_secs: Option<u64>,
}

/// Engine 2: Dual-generation time-windowed exact `hashbrown::HashSet<u64>` replay filter.
///
/// Designed for timestamp-authenticated protocols (such as Shadowsocks-2022 $\pm 30\text{s}$ windows)
/// requiring **zero false positives**. Expired tables are moved out of the mutex and deallocated
/// strictly outside the lock.
pub struct TimedExactReplayFilter {
    k0: u64,
    k1: u64,
    window_secs: u64,
    base_instant: Instant,
    state: Mutex<TimedExactState>,
}

impl fmt::Debug for TimedExactReplayFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TimedExactReplayFilter")
            .field("window_secs", &self.window_secs)
            .finish_non_exhaustive()
    }
}

impl TimedExactReplayFilter {
    /// Creates a new exact replay filter rotating generations every `window_secs` seconds.
    pub fn new(window_secs: u64) -> Self {
        let (k0, k1) = random_sip_keys();
        Self {
            k0,
            k1,
            window_secs: window_secs.max(1),
            base_instant: Instant::now(),
            state: Mutex::new(TimedExactState {
                current: HashSet::new(),
                previous: HashSet::new(),
                last_rotate_secs: None,
            }),
        }
    }

    #[inline]
    pub const fn window_secs(&self) -> u64 {
        self.window_secs
    }

    #[inline]
    fn fingerprint(&self, token: &[u8]) -> u64 {
        siphash13(self.k0, self.k1, token)
    }

    /// Read-only check against non-expired generations at `now_secs`.
    /// Returns `true` if `token` is already present (replay detected), `false` otherwise.
    pub fn check_readonly(&self, token: &[u8], now_secs: u64) -> bool {
        let fp = self.fingerprint(token);
        let guard = self.state.lock();
        let Some(last_rot) = guard.last_rotate_secs else {
            return false;
        };
        let elapsed = now_secs.saturating_sub(last_rot);
        if elapsed >= self.window_secs.saturating_mul(2) {
            false
        } else if elapsed >= self.window_secs {
            guard.current.contains(&fp)
        } else {
            guard.previous.contains(&fp) || guard.current.contains(&fp)
        }
    }

    /// Atomically rotates expired time windows, checks whether `token` was seen in the active or
    /// previous window, and inserts it if fresh.
    ///
    /// - Returns `true` if `token` was **newly inserted** (not a replay).
    /// - Returns `false` if `token` was **already present** (replay detected).
    ///
    /// Expired `hashbrown::HashSet` allocations are dropped outside the mutex guard.
    pub fn check_and_insert(&self, token: &[u8], now_secs: u64) -> bool {
        let fp = self.fingerprint(token);
        let mut drop_first: Option<HashSet<u64>> = None;
        let mut drop_second: Option<HashSet<u64>> = None;

        let inserted = {
            let mut guard = self.state.lock();
            match guard.last_rotate_secs {
                None => {
                    guard.last_rotate_secs = Some(now_secs);
                }
                Some(last_rot) => {
                    let elapsed = now_secs.saturating_sub(last_rot);
                    if elapsed >= self.window_secs.saturating_mul(2) {
                        if !guard.current.is_empty() || guard.current.capacity() > 0 {
                            drop_first = Some(std::mem::take(&mut guard.current));
                        }
                        if !guard.previous.is_empty() || guard.previous.capacity() > 0 {
                            drop_second = Some(std::mem::take(&mut guard.previous));
                        }
                        guard.last_rotate_secs = Some(now_secs);
                    } else if elapsed >= self.window_secs {
                        let next_prev = std::mem::take(&mut guard.current);
                        let expired_prev = std::mem::replace(&mut guard.previous, next_prev);
                        if !expired_prev.is_empty() || expired_prev.capacity() > 0 {
                            drop_first = Some(expired_prev);
                        }
                        guard.last_rotate_secs = Some(now_secs);
                    }
                }
            }

            if guard.previous.contains(&fp) || guard.current.contains(&fp) {
                false
            } else {
                guard.current.insert(fp);
                true
            }
        };

        drop(drop_first);
        drop(drop_second);
        inserted
    }

    /// Monotonic-clock convenience wrapper around [`Self::check_and_insert`] using elapsed seconds
    /// since filter construction.
    #[inline]
    pub fn insert(&self, token: &[u8]) -> bool {
        let now_secs = self.base_instant.elapsed().as_secs();
        self.check_and_insert(token, now_secs)
    }

    /// Clears all stored entries outside the lock.
    pub fn clear(&self) {
        let (old_cur, old_prev) = {
            let mut guard = self.state.lock();
            guard.last_rotate_secs = None;
            (
                std::mem::take(&mut guard.current),
                std::mem::take(&mut guard.previous),
            )
        };
        drop(old_cur);
        drop(old_prev);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shard_alignment_and_anti_pollution_readonly_separation() {
        assert_eq!(std::mem::align_of::<AlignedBloomShard>(), 128);

        let filter = ShardedBloomReplayFilter::with_shards_and_capacity(4, 1024);
        assert_eq!(filter.shard_count(), 4);
        assert_eq!(filter.shard_capacity(), 256);

        // Flood 5,000 unauthenticated candidate salts via check_readonly:
        // must NEVER mutate bitsets or trigger false positives!
        for i in 0..5_000u32 {
            let salt = i.to_be_bytes();
            assert!(!filter.check_readonly(&salt));
        }
        for i in 0..5_000u32 {
            let salt = i.to_be_bytes();
            assert!(
                !filter.check_readonly(&salt),
                "check_readonly must never pollute the bloom filter"
            );
        }

        // Authentic post-auth insert marks salt as seen
        let auth_salt = b"authenticated-ss-salt-0001";
        assert!(!filter.check_readonly(auth_salt));
        assert!(filter.insert(auth_salt));
        assert!(filter.check_readonly(auth_salt));
        assert!(!filter.insert(auth_salt));
    }

    #[test]
    fn test_bloom_ping_pong_generation_rotation() {
        // Use 2 shards with shard_capacity = 32 each so we can deterministically exercise rotation
        let filter = ShardedBloomReplayFilter::with_shards_and_capacity(2, 64);
        assert_eq!(filter.shard_capacity(), 32);

        // Find 32 distinct tokens mapping to shard 0
        let mut shard0_tokens: Vec<[u8; 8]> = Vec::new();
        let mut candidate = 0u64;
        while shard0_tokens.len() < 96 {
            let bytes = candidate.to_le_bytes();
            if filter.hash_and_shard(&bytes).1 == 0 {
                shard0_tokens.push(bytes);
            }
            candidate += 1;
        }

        // Fill Generation 1 (32 entries in shard 0)
        for tok in &shard0_tokens[0..32] {
            assert!(filter.insert(tok));
            assert!(filter.check_readonly(tok));
        }

        // Inserting the 33rd entry into shard 0 rotates Gen 1 -> previous, Gen 2 -> current (count = 1)
        assert!(filter.insert(&shard0_tokens[32]));
        assert!(filter.check_readonly(&shard0_tokens[32]));

        // All 32 entries from Gen 1 MUST STILL be detected via `previous` (zero blind spot!)
        for tok in &shard0_tokens[0..32] {
            assert!(
                filter.check_readonly(tok),
                "previous generation must retain entries after first ping-pong swap"
            );
            assert!(!filter.insert(tok));
        }

        // Fill remaining 31 slots of Gen 2 (`shard0_tokens[33..64]`), then insert 65th (`shard0_tokens[64]`)
        // which rotates Gen 2 -> previous and zeroes Gen 1!
        for tok in &shard0_tokens[33..64] {
            assert!(filter.insert(tok));
        }
        assert!(filter.insert(&shard0_tokens[64]));

        // Gen 2 entries (`32..64`) are still protected in `previous`
        for tok in &shard0_tokens[32..64] {
            assert!(filter.check_readonly(tok));
        }

        // Gen 1 entries (`0..32`) have now aged out cleanly
        let aged_out_count = shard0_tokens[0..32]
            .iter()
            .filter(|tok| !filter.check_readonly(*tok))
            .count();
        assert_eq!(aged_out_count, 32);
    }

    #[test]
    fn test_timed_exact_replay_filter_rotation_and_expiry() {
        let filter = TimedExactReplayFilter::new(30);

        let s1 = b"ss2022-salt-t100";
        let s2 = b"ss2022-salt-t135";
        let s3 = b"ss2022-salt-t210";

        // t = 100: insert s1
        assert!(!filter.check_readonly(s1, 100));
        assert!(filter.check_and_insert(s1, 100));
        assert!(filter.check_readonly(s1, 100));
        assert!(!filter.check_and_insert(s1, 115));

        // t = 135 (>= 100 + 30): rotates current -> previous; s1 still rejected from `previous`!
        assert!(filter.check_readonly(s1, 135));
        assert!(filter.check_and_insert(s2, 135));
        assert!(!filter.check_and_insert(s1, 135));
        assert!(!filter.check_and_insert(s2, 150));

        // t = 166 (>= 135 + 30): second single-window rotation drops s1's table, retains s2 in `previous`
        assert!(!filter.check_readonly(s1, 166));
        assert!(filter.check_readonly(s2, 166));
        assert!(filter.check_and_insert(s1, 166));

        // t = 250 (>= 166 + 2*30): double-window jump clears both `current` and `previous`
        assert!(!filter.check_readonly(s1, 250));
        assert!(!filter.check_readonly(s2, 250));
        assert!(filter.check_and_insert(s1, 250));
        assert!(filter.check_and_insert(s3, 250));
    }
}
