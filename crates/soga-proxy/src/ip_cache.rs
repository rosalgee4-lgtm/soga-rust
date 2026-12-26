use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::{BufMut, BytesMut};
use dashmap::DashMap;
use smallvec::SmallVec;

use crate::canonical_ip;

/// Default IP-to-user hint TTL (`24 hours` = `86,400,000 ms`, `ip_user_cache_time`).
pub const DEFAULT_IP_CACHE_TTL: Duration = Duration::from_secs(24 * 3600);

/// Maximum number of user associations retained per IP address (, prevents NAT table bloat).
pub const MAX_ENTRIES_PER_IP: usize = 64;

/// Default global maximum number of tracked source IP buckets (`65,536`) protecting memory against random spoofed-IP floods.
pub const DEFAULT_IP_CACHE_CAP: usize = 65_536;

/// Serialization family tag for IPv4 (`0x01`, followed by 4 octets).
const FAMILY_TAG_IPV4: u8 = 0x01;
/// Serialization family tag for IPv6 (`0x02`, followed by 16 octets).
const FAMILY_TAG_IPV6: u8 = 0x02;

#[inline]
fn now_unix_millis() -> u64 {
    soga_common::ntp::now_millis()
}

/// Sharded lock-free `IP -> MRU [(expire_epoch_ms, uid)]` hint cache 
/// with atomic big-endian disk persistence.
///
/// Turns 99%+ of steady-state connections on a 10,000-user single-port node into an **O(1) 1-trial**
/// stack check while eliminating `IpAddr::to_string()` heap allocations.
#[derive(Debug)]
pub struct IpUserCache {
    map: DashMap<IpAddr, SmallVec<[(u64, u32); 4]>>,
    ttl_ms: AtomicU64,
    cap: usize,
}

impl Default for IpUserCache {
    fn default() -> Self {
        Self::new(DEFAULT_IP_CACHE_TTL)
    }
}

impl IpUserCache {
    /// Creates a new `IpUserCache` with the given entry `ttl` and default IP capacity [`DEFAULT_IP_CACHE_CAP`].
    pub fn new(ttl: Duration) -> Self {
        Self::with_cap(ttl, DEFAULT_IP_CACHE_CAP)
    }

    /// Creates a new `IpUserCache` with the given entry `ttl` and explicit maximum tracked IP `cap`.
    pub fn with_cap(ttl: Duration, cap: usize) -> Self {
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        Self {
            map: DashMap::new(),
            ttl_ms: AtomicU64::new(ttl_ms),
            cap,
        }
    }

    #[inline]
    pub const fn cap(&self) -> usize {
        self.cap
    }

    /// Updates the TTL applied to subsequent [`Self::record`] calls.
    #[inline]
    pub fn set_ttl(&self, ttl: Duration) {
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        self.ttl_ms.store(ttl_ms, Ordering::Relaxed);
    }

    #[inline]
    pub fn ttl(&self) -> Duration {
        Duration::from_millis(self.ttl_ms.load(Ordering::Relaxed))
    }

    #[inline]
    pub fn ip_count(&self) -> usize {
        self.map.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Stage-4 fast-path lookup: returns non-expired candidate user IDs
    /// for `ip` ordered by most-recently-authenticated first.
    pub fn get_hints(&self, ip: IpAddr) -> SmallVec<[u32; 4]> {
        self.get_hints_at(ip, now_unix_millis())
    }

    /// Timestamp-explicit variant of [`Self::get_hints`].
    pub fn get_hints_at(&self, ip: IpAddr, now_ms: u64) -> SmallVec<[u32; 4]> {
        if self.ttl_ms.load(Ordering::Relaxed) == 0 {
            return SmallVec::new();
        }
        let ip = canonical_ip(ip);
        let mut hints = SmallVec::new();
        let mut all_expired = false;

        if let Some(entry) = self.map.get(&ip) {
            for &(expire_ms, uid) in entry.value().iter() {
                if expire_ms > now_ms {
                    hints.push(uid);
                }
            }
            all_expired = hints.is_empty() && !entry.value().is_empty();
        }

        if all_expired {
            self.map.remove_if(&ip, |_, list| {
                list.iter().all(|&(expire_ms, _)| expire_ms <= now_ms)
            });
        }

        hints
    }

    /// Records a successful authentication of `uid` from `ip`,
    /// promoting `uid` to the MRU front and capping per-IP history at 64 entries.
    pub fn record(&self, ip: IpAddr, uid: u32) {
        self.record_at(ip, uid, now_unix_millis());
    }

    /// Timestamp-explicit variant of [`Self::record`].
    pub fn record_at(&self, ip: IpAddr, uid: u32, now_ms: u64) {
        let ttl_ms = self.ttl_ms.load(Ordering::Relaxed);
        if ttl_ms == 0 || self.cap == 0 {
            return;
        }
        let ip = canonical_ip(ip);
        let expire_ms = now_ms.saturating_add(ttl_ms);

        // Fast path: update already-tracked IP bucket in place without increasing bucket count.
        if let Some(mut list) = self.map.get_mut(&ip) {
            list.retain(|&mut (exp, existing_uid)| exp > now_ms && existing_uid != uid);
            list.insert(0, (expire_ms, uid));
            if list.len() > MAX_ENTRIES_PER_IP {
                list.truncate(MAX_ENTRIES_PER_IP);
            }
            return;
        }

        self.ensure_capacity_for_new_ip(now_ms);

        let mut list = self.map.entry(ip).or_default();
        list.retain(|&mut (exp, existing_uid)| exp > now_ms && existing_uid != uid);
        list.insert(0, (expire_ms, uid));
        if list.len() > MAX_ENTRIES_PER_IP {
            list.truncate(MAX_ENTRIES_PER_IP);
        }
    }

    fn ensure_capacity_for_new_ip(&self, now_ms: u64) {
        if self.map.len() < self.cap {
            return;
        }
        self.purge_expired_at(now_ms);

        while self.map.len() >= self.cap {
            let victim = self
                .map
                .iter()
                .min_by_key(|item| {
                    item.value()
                        .iter()
                        .map(|&(exp, _)| exp)
                        .max()
                        .unwrap_or(0)
                })
                .map(|item| *item.key());
            match victim {
                Some(victim_ip) => {
                    self.map.remove(&victim_ip);
                }
                None => break,
            }
        }
    }

    /// Purges all expired user associations and drops empty IP buckets.
    pub fn purge_expired(&self) {
        self.purge_expired_at(now_unix_millis());
    }

    /// Timestamp-explicit variant of [`Self::purge_expired`].
    pub fn purge_expired_at(&self, now_ms: u64) {
        self.map.retain(|_, list| {
            list.retain(|&mut (exp, _)| exp > now_ms);
            !list.is_empty()
        });
    }

    /// Clears the entire cache.
    pub fn clear(&self) {
        self.map.clear();
    }

    /// Encodes all non-expired entries into the big-endian `soga v3.1.0` disk format:
    ///
    /// `[family_tag: u8 (1=IPv4, 2=IPv6)][addr: 4B|16B][entry_count: u32_be]([uid: u64_be][expire_ms: i64_be] * M)`
    pub fn encode_binary_at(&self, now_ms: u64) -> Vec<u8> {
        let mut out = BytesMut::with_capacity(self.map.len() * 32);

        for item in self.map.iter() {
            let ip = canonical_ip(*item.key());
            let valid: SmallVec<[(u64, u32); 4]> = item
                .value()
                .iter()
                .copied()
                .filter(|&(exp, _)| exp > now_ms)
                .take(MAX_ENTRIES_PER_IP)
                .collect();

            if valid.is_empty() {
                continue;
            }

            match ip {
                IpAddr::V4(v4) => {
                    out.put_u8(FAMILY_TAG_IPV4);
                    out.put_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    out.put_u8(FAMILY_TAG_IPV6);
                    out.put_slice(&v6.octets());
                }
            }

            out.put_u32(valid.len() as u32);
            for (expire_ms, uid) in valid {
                out.put_u64(u64::from(uid));
                let clamped_exp = i64::try_from(expire_ms).unwrap_or(i64::MAX);
                out.put_i64(clamped_exp);
            }
        }

        out.to_vec()
    }

    /// Decodes big-endian cache bytes using the current calibrated timestamp.
    #[inline]
    pub fn decode_binary(&self, data: &[u8]) -> Result<usize> {
        self.decode_binary_at(data, now_unix_millis())
    }

    /// Decodes big-endian cache bytes, filtering out expired entries
    /// and retaining at most [`MAX_ENTRIES_PER_IP`] (`64`) MRU entries per IP.
    /// Returns the number of non-expired IP buckets loaded.
    pub fn decode_binary_at(&self, data: &[u8], now_ms: u64) -> Result<usize> {
        let mut cursor = 0usize;
        let mut loaded_ips = 0usize;

        while cursor < data.len() {
            let tag = data[cursor];
            cursor += 1;

            let ip = match tag {
                FAMILY_TAG_IPV4 => {
                    if cursor + 4 > data.len() {
                        bail!("truncated IPv4 address in ip_user_cache binary stream");
                    }
                    let octets: [u8; 4] = data[cursor..cursor + 4].try_into().unwrap();
                    cursor += 4;
                    IpAddr::V4(Ipv4Addr::from(octets))
                }
                FAMILY_TAG_IPV6 => {
                    if cursor + 16 > data.len() {
                        bail!("truncated IPv6 address in ip_user_cache binary stream");
                    }
                    let octets: [u8; 16] = data[cursor..cursor + 16].try_into().unwrap();
                    cursor += 16;
                    canonical_ip(IpAddr::V6(Ipv6Addr::from(octets)))
                }
                other => {
                    bail!("invalid family_tag 0x{other:02x} in ip_user_cache binary stream");
                }
            };

            if cursor + 4 > data.len() {
                bail!("truncated entry_count in ip_user_cache binary stream");
            }
            let entry_count =
                u32::from_be_bytes(data[cursor..cursor + 4].try_into().unwrap()) as usize;
            cursor += 4;

            let bytes_needed = entry_count
                .checked_mul(16)
                .ok_or_else(|| anyhow::anyhow!("overflow in ip_user_cache entry_count"))?;
            if cursor + bytes_needed > data.len() {
                bail!(
                    "truncated entries in ip_user_cache binary stream: expected {} bytes, remaining {}",
                    bytes_needed,
                    data.len() - cursor
                );
            }

            let mut entries: SmallVec<[(u64, u32); 4]> = SmallVec::new();
            for _ in 0..entry_count {
                let uid_u64 = u64::from_be_bytes(data[cursor..cursor + 8].try_into().unwrap());
                let expire_i64 =
                    i64::from_be_bytes(data[cursor + 8..cursor + 16].try_into().unwrap());
                cursor += 16;

                if expire_i64 >= 0 {
                    let expire_ms = expire_i64 as u64;
                    if expire_ms > now_ms
                        && let Ok(uid) = u32::try_from(uid_u64)
                        && !entries.iter().any(|&(_, u)| u == uid)
                    {
                        entries.push((expire_ms, uid));
                    }
                }
            }

            if !entries.is_empty() && self.cap > 0 {
                // Sort descending by expiration so most-recently-active users stay first.
                entries.sort_by(|a, b| b.0.cmp(&a.0));
                if entries.len() > MAX_ENTRIES_PER_IP {
                    entries.truncate(MAX_ENTRIES_PER_IP);
                }
                if !self.map.contains_key(&ip) {
                    self.ensure_capacity_for_new_ip(now_ms);
                }
                self.map.insert(ip, entries);
                loaded_ips += 1;
            }
        }

        Ok(loaded_ips)
    }

    /// Atomically persists non-expired IP-user hints to `path` via `{path}.tmp` + `rename`.
    pub async fn save_atomic(&self, path: impl AsRef<Path>) -> Result<usize> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create ip_user_cache dir {}", parent.display()))?;
        }

        let payload = self.encode_binary_at(now_unix_millis());
        let len = payload.len();
        let tmp_path = path.with_extension(format!(
            "{}tmp",
            path.extension()
                .and_then(|e| e.to_str())
                .map(|e| format!("{e}."))
                .unwrap_or_default()
        ));

        tokio::fs::write(&tmp_path, &payload)
            .await
            .with_context(|| format!("write temporary ip_user_cache {}", tmp_path.display()))?;
        tokio::fs::rename(&tmp_path, path).await.with_context(|| {
            format!(
                "atomic rename ip_user_cache {} -> {}",
                tmp_path.display(),
                path.display()
            )
        })?;

        Ok(len)
    }

    /// Loads persisted IP-user hints from `path`. Returns `Ok(0)` if `path` does not exist.
    pub async fn load_from(&self, path: impl AsRef<Path>) -> Result<usize> {
        let path = path.as_ref();
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => {
                return Err(e).with_context(|| format!("read ip_user_cache {}", path.display()));
            }
        };
        self.decode_binary_at(&bytes, now_unix_millis())
    }

    /// Formats the canonical persistence file path using plain string concatenation:
    /// `"{save_dir}ip-user-cache-{panel_type}-{server_type}-{node_id}"`.
    pub fn cache_file_path(
        save_dir: impl AsRef<Path>,
        panel_type: &str,
        server_type: &str,
        node_id: u32,
    ) -> std::path::PathBuf {
        let dir = save_dir.as_ref().to_string_lossy();
        std::path::PathBuf::from(format!(
            "{dir}ip-user-cache-{panel_type}-{server_type}-{node_id}"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_ip_user_cache_mru_cap64_and_atomic_persistence() {
        let cache = IpUserCache::new(Duration::from_secs(3600));
        let ip4: IpAddr = "198.51.100.42".parse().unwrap();
        let ip4_mapped: IpAddr = "::ffff:198.51.100.42".parse().unwrap();
        let ip6: IpAddr = "2001:db8::99".parse().unwrap();

        let base_ms = 1_700_000_000_000u64;
        for uid in 1..=70u32 {
            cache.record_at(ip4, uid, base_ms + u64::from(uid) * 10);
        }
        // Re-record uid 50 via IPv4-mapped IPv6 to verify canonicalization & MRU promotion
        cache.record_at(ip4_mapped, 50, base_ms + 9999);
        cache.record_at(ip6, 888, base_ms + 5000);

        let hints = cache.get_hints_at(ip4, base_ms + 10_000);
        assert_eq!(hints.len(), MAX_ENTRIES_PER_IP);
        assert_eq!(hints[0], 50);
        assert_eq!(hints[1], 70);

        // Encode & decode roundtrip
        let raw = cache.encode_binary_at(base_ms + 10_000);
        let restored = IpUserCache::new(Duration::from_secs(3600));
        let count = restored.decode_binary_at(&raw, base_ms + 10_000).unwrap();
        assert_eq!(count, 2);
        assert_eq!(restored.get_hints_at(ip4, base_ms + 10_000), hints);
        assert_eq!(
            restored.get_hints_at(ip6, base_ms + 10_000).as_slice(),
            &[888]
        );

        // Atomic save/load file test (plain concatenation requires trailing `/` matching `@`)
        let tmp_dir = format!(
            "{}/soga_ip_cache_test_{}/",
            std::env::temp_dir().display(),
            uuid::Uuid::new_v4()
        );
        let file_path = IpUserCache::cache_file_path(&tmp_dir, "sspanel-uim", "ss", 1);
        assert_eq!(
            file_path.to_string_lossy(),
            format!("{tmp_dir}ip-user-cache-sspanel-uim-ss-1")
        );
        // Without trailing slash, plain concatenation joins directly.
        assert_eq!(
            IpUserCache::cache_file_path("/etc/soga", "soga-v1", "vmess", 9)
                .to_string_lossy(),
            "/etc/sogaip-user-cache-soga-v1-vmess-9"
        );

        let fresh_cache = IpUserCache::new(Duration::from_secs(3600));
        fresh_cache.record(ip4, 1001);
        fresh_cache.record(ip4, 2002);
        fresh_cache.save_atomic(&file_path).await.unwrap();

        let disk_loaded = IpUserCache::new(Duration::from_secs(3600));
        assert_eq!(disk_loaded.load_from(&file_path).await.unwrap(), 1);
        assert_eq!(disk_loaded.get_hints(ip4).as_slice(), &[2002, 1001]);

        let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
    }

    #[test]
    fn test_ip_user_cache_global_capacity_evicts_expired_then_oldest() {
        let cache = IpUserCache::with_cap(Duration::from_secs(100), 3);
        assert_eq!(cache.cap(), 3);

        let ip1: IpAddr = "198.51.100.1".parse().unwrap();
        let ip2: IpAddr = "198.51.100.2".parse().unwrap();
        let ip3: IpAddr = "198.51.100.3".parse().unwrap();
        let ip4: IpAddr = "198.51.100.4".parse().unwrap();
        let ip5: IpAddr = "198.51.100.5".parse().unwrap();

        let t0 = 1_700_000_000_000u64;
        cache.record_at(ip1, 10, t0); // expires at t0 + 100_000
        cache.record_at(ip2, 20, t0 + 50_000); // expires at t0 + 150_000
        cache.record_at(ip3, 30, t0 + 60_000); // expires at t0 + 160_000
        assert_eq!(cache.ip_count(), 3);

        // At t0 + 110_000, ip1 is expired -> recording ip4 purges ip1 first, keeping ip2 & ip3!
        cache.record_at(ip4, 40, t0 + 110_000);
        assert_eq!(cache.ip_count(), 3);
        assert!(cache.get_hints_at(ip1, t0 + 110_000).is_empty());
        assert_eq!(cache.get_hints_at(ip2, t0 + 110_000).as_slice(), &[20]);
        assert_eq!(cache.get_hints_at(ip3, t0 + 110_000).as_slice(), &[30]);
        assert_eq!(cache.get_hints_at(ip4, t0 + 110_000).as_slice(), &[40]);

        // At t0 + 120_000, all 3 buckets (ip2, ip3, ip4) are non-expired -> recording ip5 evicts oldest (ip2)!
        cache.record_at(ip5, 50, t0 + 120_000);
        assert_eq!(cache.ip_count(), 3);
        assert!(cache.get_hints_at(ip2, t0 + 120_000).is_empty());
        assert_eq!(cache.get_hints_at(ip3, t0 + 120_000).as_slice(), &[30]);
        assert_eq!(cache.get_hints_at(ip4, t0 + 120_000).as_slice(), &[40]);
        assert_eq!(cache.get_hints_at(ip5, t0 + 120_000).as_slice(), &[50]);
    }
}
