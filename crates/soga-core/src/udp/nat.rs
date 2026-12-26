use std::hash::Hash;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hashbrown::HashMap;
use parking_lot::Mutex;

use super::activity::{ActivityTimer, monotonic_now_ms};

const MIN_SHRINK_CAPACITY: usize = 64;

/// Single flat SwissTable entry inside [`UdpNatTable`].
#[derive(Debug)]
pub struct NatEntry<V> {
    pub value: V,
    pub activity: Arc<ActivityTimer>,
    pub reverse_peer: Option<SocketAddr>,
}

struct NatInner<K, V> {
    forward: HashMap<K, NatEntry<V>>,
    reverse: HashMap<SocketAddr, K>,
}

impl<K: Eq + Hash + Clone, V> NatInner<K, V> {
    fn maybe_shrink(&mut self) {
        if self.forward.capacity() > MIN_SHRINK_CAPACITY
            && self.forward.len().saturating_mul(4) < self.forward.capacity()
        {
            let target_cap = (self.forward.len().saturating_mul(2)).max(MIN_SHRINK_CAPACITY);
            self.forward.shrink_to(target_cap);
        }
        if self.reverse.capacity() > MIN_SHRINK_CAPACITY
            && self.reverse.len().saturating_mul(4) < self.reverse.capacity()
        {
            let target_cap = (self.reverse.len().saturating_mul(2)).max(MIN_SHRINK_CAPACITY);
            self.reverse.shrink_to(target_cap);
        }
    }
}

/// Flat `hashbrown::HashMap` SIMD SwissTable UDP NAT table (`.. `).
///
/// Maintains forward session lookup (`K -> NatEntry<V>`) and optional reverse peer lookup
/// (`SocketAddr -> K`) in contiguous SwissTable memory without per-node heap boxing,
/// automatically shrinking bucket allocations after burst spikes subside.
pub struct UdpNatTable<K, V> {
    inner: Mutex<NatInner<K, V>>,
}

impl<K, V> std::fmt::Debug for UdpNatTable<K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.inner.lock();
        f.debug_struct("UdpNatTable")
            .field("len", &guard.forward.len())
            .field("capacity", &guard.forward.capacity())
            .field("reverse_len", &guard.reverse.len())
            .finish()
    }
}

impl<K, V> Default for UdpNatTable<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> UdpNatTable<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(NatInner {
                forward: HashMap::new(),
                reverse: HashMap::new(),
            }),
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().forward.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().forward.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.inner.lock().forward.capacity()
    }

    /// Looks up `key`, refreshing its monotonic `ActivityTimer` if found.
    pub fn get_and_touch(&self, key: &K) -> Option<(V, Arc<ActivityTimer>)> {
        let guard = self.inner.lock();
        let entry = guard.forward.get(key)?;
        entry.activity.touch();
        Some((entry.value.clone(), Arc::clone(&entry.activity)))
    }

    /// Resolves a reverse `peer` socket address back to `(K, V)`.
    pub fn lookup_reverse(&self, peer: &SocketAddr) -> Option<(K, V)> {
        let guard = self.inner.lock();
        let key = guard.reverse.get(peer)?.clone();
        let entry = guard.forward.get(&key)?;
        entry.activity.touch();
        Some((key, entry.value.clone()))
    }

    /// Inserts or updates a NAT entry and optional reverse peer mapping.
    pub fn insert(
        &self,
        key: K,
        value: V,
        activity: Arc<ActivityTimer>,
        reverse_peer: Option<SocketAddr>,
    ) {
        let mut guard = self.inner.lock();
        if let Some(prev) = guard.forward.remove(&key)
            && let Some(old_peer) = prev.reverse_peer
        {
            guard.reverse.remove(&old_peer);
        }
        if let Some(peer) = reverse_peer {
            guard.reverse.insert(peer, key.clone());
        }
        guard.forward.insert(
            key,
            NatEntry {
                value,
                activity,
                reverse_peer,
            },
        );
    }

    /// Atomically fetches an existing entry (refreshing activity) or constructs a new entry with `init`.
    pub fn get_or_insert_with<F>(&self, key: K, init: F) -> (V, Arc<ActivityTimer>, bool)
    where
        F: FnOnce(Arc<ActivityTimer>) -> (V, Option<SocketAddr>),
    {
        let mut guard = self.inner.lock();
        if let Some(existing) = guard.forward.get(&key) {
            existing.activity.touch();
            return (existing.value.clone(), Arc::clone(&existing.activity), false);
        }

        let activity = Arc::new(ActivityTimer::new());
        let (value, reverse_peer) = init(Arc::clone(&activity));
        if let Some(peer) = reverse_peer {
            guard.reverse.insert(peer, key.clone());
        }
        guard.forward.insert(
            key,
            NatEntry {
                value: value.clone(),
                activity: Arc::clone(&activity),
                reverse_peer,
            },
        );
        (value, activity, true)
    }

    /// Removes `key` (and its reverse peer mapping, if any), shrinking the SwissTable if sparse.
    pub fn remove(&self, key: &K) -> Option<V> {
        let mut guard = self.inner.lock();
        let removed = guard.forward.remove(key)?;
        if let Some(peer) = removed.reverse_peer {
            guard.reverse.remove(&peer);
        }
        guard.maybe_shrink();
        Some(removed.value)
    }

    /// Conditionally removes `key` (and its reverse peer mapping, if any) only when
    /// `pred(&entry.value)` returns `true`, shrinking the SwissTable if sparse.
    pub fn remove_if<F>(&self, key: &K, pred: F) -> Option<V>
    where
        F: FnOnce(&V) -> bool,
    {
        let mut guard = self.inner.lock();
        let should_remove = guard
            .forward
            .get(key)
            .is_some_and(|entry| pred(&entry.value));
        if !should_remove {
            return None;
        }
        let removed = guard.forward.remove(key)?;
        if let Some(peer) = removed.reverse_peer {
            guard.reverse.remove(&peer);
        }
        guard.maybe_shrink();
        Some(removed.value)
    }

    /// Evicts all entries idle for `>= timeout`, returning evicted `(K, V)` pairs and shrinking if sparse.
    pub fn evict_expired(&self, timeout: Duration) -> Vec<(K, V)> {
        self.evict_expired_at(timeout, monotonic_now_ms())
    }

    pub fn evict_expired_at(&self, timeout: Duration, now_ms: u64) -> Vec<(K, V)> {
        let mut guard = self.inner.lock();
        let expired_keys: Vec<K> = guard
            .forward
            .iter()
            .filter_map(|(k, entry)| {
                if entry.activity.is_expired_at(timeout, now_ms) {
                    Some(k.clone())
                } else {
                    None
                }
            })
            .collect();

        if expired_keys.is_empty() {
            return Vec::new();
        }

        let mut evicted = Vec::with_capacity(expired_keys.len());
        for k in expired_keys {
            if let Some(removed) = guard.forward.remove(&k) {
                if let Some(peer) = removed.reverse_peer {
                    guard.reverse.remove(&peer);
                }
                evicted.push((k, removed.value));
            }
        }
        guard.maybe_shrink();
        evicted
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock();
        guard.forward.clear();
        guard.reverse.clear();
        guard.forward.shrink_to_fit();
        guard.reverse.shrink_to_fit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_udp_nat_table_forward_reverse_eviction_and_auto_shrink() {
        let table = UdpNatTable::<(SocketAddr, u32), u64>::new();
        let timeout = Duration::from_secs(60);

        for i in 1..=256u32 {
            let client: SocketAddr = format!("10.0.0.1:{}", 10000 + i).parse().unwrap();
            let peer: SocketAddr = format!("198.51.100.1:{}", 20000 + i).parse().unwrap();
            let act = Arc::new(ActivityTimer::with_initial_ms(if i <= 250 { 1000 } else { 90_000 }));
            table.insert((client, i), u64::from(i), act, Some(peer));
        }

        assert_eq!(table.len(), 256);
        let peak_cap = table.capacity();
        assert!(peak_cap >= 256);

        let rev_peer: SocketAddr = "198.51.100.1:20255".parse().unwrap();
        let ((_, uid), val) = table.lookup_reverse(&rev_peer).unwrap();
        assert_eq!(uid, 255);
        assert_eq!(val, 255);

        // Evict first 250 expired sessions at t = 70_000 ms
        let evicted = table.evict_expired_at(timeout, 70_000);
        assert_eq!(evicted.len(), 250);
        assert_eq!(table.len(), 6);
        assert!(
            table.capacity() < peak_cap,
            "SwissTable must shrink after 97% of burst sessions expire (peak {peak_cap}, now {})",
            table.capacity()
        );
    }

    #[test]
    fn test_udp_nat_table_remove_if_prevents_aba_deletion() {
        let table = UdpNatTable::<(SocketAddr, u32), (u64, &'static str)>::new();
        let client: SocketAddr = "10.0.0.9:51000".parse().unwrap();
        let peer: SocketAddr = "198.51.100.9:443".parse().unwrap();
        let key = (client, 42u32);

        table.insert(key, (2, "gen-2"), Arc::new(ActivityTimer::new()), Some(peer));

        // Stale session task (gen 1) finishing after gen 2 replaced the slot must NOT delete gen 2.
        assert_eq!(table.remove_if(&key, |(g, _)| *g == 1), None);
        assert_eq!(table.len(), 1);
        assert_eq!(table.lookup_reverse(&peer), Some((key, (2, "gen-2"))));

        // Matching generation removes both forward and reverse entries atomically.
        assert_eq!(table.remove_if(&key, |(g, _)| *g == 2), Some((2, "gen-2")));
        assert!(table.is_empty());
        assert_eq!(table.lookup_reverse(&peer), None);
    }
}
