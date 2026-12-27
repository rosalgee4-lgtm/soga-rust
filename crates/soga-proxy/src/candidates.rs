use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex as StdMutex};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use smallvec::SmallVec;
use soga_crypto::ShardedBloomReplayFilter;
use tokio::sync::{Semaphore, oneshot, watch};

use crate::canonical_ip;
use crate::ip_cache::IpUserCache;
use crate::user::{ProxyUser, UserSnapshot};

/// Stage-7 maximum queue wait time before fast-dropping full-table scans (`5s`).
pub const TRIAL_QUEUE_DEADLINE: Duration = Duration::from_secs(5);

/// Stage-8 cooperative client-disconnect / IP-ban check stride (`i % 50 == 0`).
pub const TRIAL_CANCEL_POLL_STRIDE: usize = 50;

pub const DEFAULT_INVALID_ACCESS_COUNT: u32 = 30;
/// Default sliding-window duration (`invalid_access_duration = 60s`).
pub const DEFAULT_INVALID_ACCESS_WINDOW: Duration = Duration::from_secs(60);
/// Default IP ban duration (`invalid_access_forbidden_time = 600s`).
pub const DEFAULT_INVALID_ACCESS_BAN_TIME: Duration = Duration::from_secs(600);

/// Stage-6 process-wide trial decryption concurrency semaphore (, `permits = N_CPU`).
static TRIAL_SEMAPHORE: LazyLock<Arc<Semaphore>> = LazyLock::new(|| {
    let permits = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .max(1);
    Arc::new(Semaphore::new(permits))
});

/// Dedicated connectionless UDP trial decryption concurrency semaphore (`permits = N_CPU`),
/// isolating forged-source-IP UDP garbage floods from the TCP `TRIAL_SEMAPHORE` login queue.
static UDP_TRIAL_SEMAPHORE: LazyLock<Arc<Semaphore>> = LazyLock::new(|| {
    let permits = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .max(1);
    Arc::new(Semaphore::new(permits))
});

/// Returns the global CPU-bounded trial decryption semaphore (`permits = available_parallelism()`).
#[inline]
pub fn global_trial_semaphore() -> &'static Arc<Semaphore> {
    &TRIAL_SEMAPHORE
}

/// Returns the dedicated connectionless UDP trial decryption semaphore (`permits = available_parallelism()`).
#[inline]
pub fn global_udp_trial_semaphore() -> &'static Arc<Semaphore> {
    &UDP_TRIAL_SEMAPHORE
}

/// Stage-7 timer-free trial semaphore acquisition.
///
/// Waits on [`global_trial_semaphore`] without allocating a Tokio timer heap node and drops
/// the acquired permit (`None`) if queue wait exceeded [`TRIAL_QUEUE_DEADLINE`] (`5s`).
pub async fn acquire_trial_permit_within_deadline() -> Option<tokio::sync::OwnedSemaphorePermit> {
    let queued_at = Instant::now();
    let permit = global_trial_semaphore().clone().acquire_owned().await.ok()?;
    if queued_at.elapsed() > TRIAL_QUEUE_DEADLINE {
        drop(permit);
        return None;
    }
    Some(permit)
}

/// Timer-free dedicated UDP trial semaphore acquisition.
///
/// Waits on [`global_udp_trial_semaphore`] without allocating a Tokio timer heap node and drops
/// the acquired permit (`None`) if queue wait exceeded [`TRIAL_QUEUE_DEADLINE`] (`5s`).
pub async fn acquire_udp_trial_permit_within_deadline() -> Option<tokio::sync::OwnedSemaphorePermit>
{
    let queued_at = Instant::now();
    let permit = global_udp_trial_semaphore()
        .clone()
        .acquire_owned()
        .await
        .ok()?;
    if queued_at.elapsed() > TRIAL_QUEUE_DEADLINE {
        drop(permit);
        return None;
    }
    Some(permit)
}

/// Configuration for [`BanTracker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BanConfig {
    pub enable: bool,
    pub max_fails: u32,
    pub window: Duration,
    pub ban_duration: Duration,
}

impl Default for BanConfig {
    fn default() -> Self {
        Self {
            enable: false,
            max_fails: DEFAULT_INVALID_ACCESS_COUNT,
            window: DEFAULT_INVALID_ACCESS_WINDOW,
            ban_duration: DEFAULT_INVALID_ACCESS_BAN_TIME,
        }
    }
}

impl BanConfig {
    pub const fn enabled_default() -> Self {
        Self {
            enable: true,
            max_fails: DEFAULT_INVALID_ACCESS_COUNT,
            window: DEFAULT_INVALID_ACCESS_WINDOW,
            ban_duration: DEFAULT_INVALID_ACCESS_BAN_TIME,
        }
    }
}

impl From<&soga_config::InvalidAccessConf> for BanConfig {
    fn from(conf: &soga_config::InvalidAccessConf) -> Self {
        Self {
            enable: conf.enable,
            max_fails: conf.count,
            window: Duration::from_secs(conf.duration.max(1) as u64),
            ban_duration: Duration::from_secs(conf.forbidden_time.max(1) as u64),
        }
    }
}

/// Fixed-window failure entry matching the specification:
/// `{ window_start: Instant, count: u32, expire_at: Instant }`.
#[derive(Clone, Copy, Debug)]
struct FailEntry {
    window_start: Instant,
    count: u32,
    expire_at: Instant,
}

/// Stage-2 dual-`DashMap` fixed-window wrong-password IP ban tracker ().
///
/// Automatically strips `::ffff:a.b.c.d` IPv4-mapped IPv6 prefixes via [`canonical_ip`] so dual-stack
/// sockets cannot bypass per-IP failure accounting.
///
/// Behavior:
/// - Each IP tracks a fixed-window counter; if `now < expire_at && now - window_start < window`
///   then `count += 1`, else reset to `count = 1, window_start = now`.
/// - Bans when `count > max_fails` (e.g. 31st failure when `max_fails == 30`).
/// - When `max_fails == 0`, nothing is inserted into the failures map (disabled when `enable == false`;
///   when `enable == true && max_fails == 0`, jumps straight to the ban map path in).
/// - Tracks atomic entry counts against `cap` (verified: `TimedCache` default `cap = usize::MAX`).
#[derive(Debug)]
pub struct BanTracker {
    config: BanConfig,
    cap: usize,
    failures_count: AtomicUsize,
    failures_last_cleanup: StdMutex<Instant>,
    /// Fixed-window failure counters per unbanned IP (`offset +56`).
    failures: DashMap<IpAddr, FailEntry>,
    banned_count: AtomicUsize,
    banned_last_cleanup: StdMutex<Instant>,
    /// Active banned IPs mapped to monotonic unban deadlines (`offset +152`).
    banned: DashMap<IpAddr, Instant>,
}

impl Default for BanTracker {
    fn default() -> Self {
        Self::new(BanConfig::default())
    }
}

impl BanTracker {
    pub fn new(config: BanConfig) -> Self {
        Self::with_cap(config, usize::MAX)
    }

    /// Creates a `BanTracker` with an explicit tracked-IP capacity cap ( `+16` / `+112`).
    pub fn with_cap(config: BanConfig, cap: usize) -> Self {
        let now = Instant::now();
        Self {
            config,
            cap,
            failures_count: AtomicUsize::new(0),
            failures_last_cleanup: StdMutex::new(now),
            failures: DashMap::new(),
            banned_count: AtomicUsize::new(0),
            banned_last_cleanup: StdMutex::new(now),
            banned: DashMap::new(),
        }
    }

    #[inline]
    pub const fn config(&self) -> BanConfig {
        self.config
    }

    #[inline]
    pub const fn cap(&self) -> usize {
        self.cap
    }

    /// Pre-handshake O(1) ban check.
    pub fn is_banned(&self, ip: IpAddr) -> bool {
        self.is_banned_at(ip, Instant::now())
    }

    pub fn is_banned_at(&self, ip: IpAddr, now: Instant) -> bool {
        if !self.config.enable {
            return false;
        }
        let ip = canonical_ip(ip);
        if let Some(deadline) = self.banned.get(&ip) {
            return now < *deadline.value();
        }
        false
    }

    /// Records an authentication failure for `ip`.
    /// Returns `true` if `count > max_fails` (e.g. 31st failure when `max_fails == 30`) and `ip` is banned.
    pub fn record_fail(&self, ip: IpAddr) -> bool {
        self.record_fail_at(ip, Instant::now())
    }

    pub fn record_fail_at(&self, ip: IpAddr, now: Instant) -> bool {
        if !self.config.enable {
            return false;
        }
        let ip = canonical_ip(ip);

        // Throttled expired-entry cleanup for failures map ( `+32/+40`).
        if let Ok(mut last) = self.failures_last_cleanup.try_lock()
            && now.saturating_duration_since(*last) >= self.config.window
        {
            *last = now;
            let mut removed = 0usize;
            self.failures.retain(|_, entry| {
                if entry.expire_at <= now {
                    removed += 1;
                    false
                } else {
                    true
                }
            });
            if removed > 0 {
                self.failures_count.fetch_sub(removed, Ordering::Relaxed);
            }
        }

        let window = self.config.window;
        let max_fails = self.config.max_fails;

        let should_ban = match self.failures.entry(ip) {
            dashmap::mapref::entry::Entry::Occupied(mut occ) => {
                let prev = *occ.get();
                let (window_start, count) = if prev.expire_at > now
                    && now.saturating_duration_since(prev.window_start) < window
                {
                    (prev.window_start, prev.count.saturating_add(1))
                } else {
                    (now, 1)
                };
                if count <= max_fails {
                    occ.insert(FailEntry {
                        window_start,
                        count,
                        expire_at: now + window,
                    });
                    false
                } else {
                    occ.remove();
                    self.failures_count.fetch_sub(1, Ordering::Relaxed);
                    true
                }
            }
            dashmap::mapref::entry::Entry::Vacant(vac) => {
                if max_fails == 0 {
                    // : when `+208 == 0`, skip failures map insertion and jump to ban path.
                    true
                } else if self.failures_count.load(Ordering::Relaxed) < self.cap {
                    vac.insert(FailEntry {
                        window_start: now,
                        count: 1,
                        expire_at: now + window,
                    });
                    self.failures_count.fetch_add(1, Ordering::Relaxed);
                    false
                } else {
                    return false;
                }
            }
        };

        if !should_ban {
            return false;
        }

        // Throttled expired-entry cleanup for banned map ( `+128/+136`).
        if let Ok(mut last) = self.banned_last_cleanup.try_lock()
            && now.saturating_duration_since(*last) >= self.config.ban_duration
        {
            *last = now;
            let mut removed = 0usize;
            self.banned.retain(|_, deadline| {
                if *deadline <= now {
                    removed += 1;
                    false
                } else {
                    true
                }
            });
            if removed > 0 {
                self.banned_count.fetch_sub(removed, Ordering::Relaxed);
            }
        }

        let expiry = now + self.config.ban_duration;
        match self.banned.entry(ip) {
            dashmap::mapref::entry::Entry::Occupied(mut occ) => {
                occ.insert(expiry);
            }
            dashmap::mapref::entry::Entry::Vacant(vac) => {
                if self.banned_count.load(Ordering::Relaxed) < self.cap {
                    vac.insert(expiry);
                    self.banned_count.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        true
    }

    /// Clears failure history (and any active ban) upon valid authentication.
    pub fn clear(&self, ip: IpAddr) {
        if !self.config.enable {
            return;
        }
        let ip = canonical_ip(ip);
        if self.failures.remove(&ip).is_some() {
            self.failures_count.fetch_sub(1, Ordering::Relaxed);
        }
        if self.banned.remove(&ip).is_some() {
            self.banned_count.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Sweeps expired bans and stale failure windows.
    pub fn purge_expired(&self) {
        let now = Instant::now();
        let mut removed_banned = 0usize;
        self.banned.retain(|_, deadline| {
            if now < *deadline {
                true
            } else {
                removed_banned += 1;
                false
            }
        });
        if removed_banned > 0 {
            self.banned_count.fetch_sub(removed_banned, Ordering::Relaxed);
        }
        let mut removed_fail = 0usize;
        self.failures.retain(|_, entry| {
            if entry.expire_at > now {
                true
            } else {
                removed_fail += 1;
                false
            }
        });
        if removed_fail > 0 {
            self.failures_count.fetch_sub(removed_fail, Ordering::Relaxed);
        }
    }
}

/// Published state of an [`InflightIpMap`] singleflight Leader scan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InflightLeaderState {
    /// Leader scan is still in progress.
    #[default]
    Pending,
    /// Leader matched `uid`.
    Matched(u32),
    /// Leader completed the full candidate scan and no user matched.
    Exhausted,
    /// Leader aborted before completing the full scan (dropped, timed out in queue, banned, or cancelled).
    Aborted,
}

/// RAII Leader guard for [`InflightIpMap`].
///
/// Guarantees that even if the Leader task times out, cancels, or panics, its map slot
/// is removed and all waiting Followers are woken with [`InflightLeaderState::Aborted`]
/// so legitimate CGNAT Followers fall through to run their own scan instead of hanging or failing with 0 trials.
pub struct InflightLeaderGuard {
    ip: IpAddr,
    map: Arc<StdMutex<HashMap<IpAddr, watch::Receiver<InflightLeaderState>>>>,
    tx: watch::Sender<InflightLeaderState>,
    finished: bool,
}

impl InflightLeaderGuard {
    /// Publishes an explicit [`InflightLeaderState`] to all waiting Followers and removes the inflight entry.
    pub fn finish_state(mut self, state: InflightLeaderState) {
        self.map.lock().unwrap().remove(&self.ip);
        let _ = self.tx.send(state);
        self.finished = true;
    }

    /// Publishes a matched `uid` ([`InflightLeaderState::Matched`]).
    #[inline]
    pub fn finish_matched(self, uid: u32) {
        self.finish_state(InflightLeaderState::Matched(uid));
    }

    /// Publishes a completed full-scan miss ([`InflightLeaderState::Exhausted`]).
    #[inline]
    pub fn finish_exhausted(self) {
        self.finish_state(InflightLeaderState::Exhausted);
    }

    /// Publishes an aborted/cancelled/overloaded scan ([`InflightLeaderState::Aborted`]).
    #[inline]
    pub fn finish_aborted(self) {
        self.finish_state(InflightLeaderState::Aborted);
    }

    /// Publishes the Leader's completed scan result (`Some(uid)` -> `Matched(uid)`, `None` -> `Exhausted`)
    /// to all waiting Followers and removes the inflight entry.
    pub fn finish(self, matched_uid: Option<u32>) {
        match matched_uid {
            Some(uid) => self.finish_matched(uid),
            None => self.finish_exhausted(),
        }
    }
}

impl Drop for InflightLeaderGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.map.lock().unwrap().remove(&self.ip);
            let _ = self.tx.send(InflightLeaderState::Aborted);
        }
    }
}

/// Election result from [`InflightIpMap::acquire_or_subscribe`].
pub enum InflightRole {
    Leader(InflightLeaderGuard),
    Follower(watch::Receiver<InflightLeaderState>),
}

/// Stage-5 same-IP `tokio::sync::watch` singleflight coordinator.
///
/// Uses `std::sync::Mutex<HashMap<IpAddr, watch::Receiver<...>>>` matching the specification.
/// Coalesces concurrent uncached connections from the same source IP so only 1 Leader performs
/// the `O(N)` full-table scan while Followers suspend at **0% CPU**.
#[derive(Clone, Debug, Default)]
pub struct InflightIpMap {
    inner: Arc<StdMutex<HashMap<IpAddr, watch::Receiver<InflightLeaderState>>>>,
}

impl InflightIpMap {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(StdMutex::new(HashMap::new())),
        }
    }

    /// Atomically elects the first connection from `ip` as `Leader` and subscribes subsequent
    /// concurrent connections from `ip` as `Follower`s.
    pub fn acquire_or_subscribe(&self, ip: IpAddr) -> InflightRole {
        let ip = canonical_ip(ip);
        let mut guard = self.inner.lock().unwrap();
        match guard.entry(ip) {
            Entry::Occupied(occ) => InflightRole::Follower(occ.get().clone()),
            Entry::Vacant(vac) => {
                let (tx, rx) = watch::channel(InflightLeaderState::Pending);
                vac.insert(rx);
                InflightRole::Leader(InflightLeaderGuard {
                    ip,
                    map: Arc::clone(&self.inner),
                    tx,
                    finished: false,
                })
            }
        }
    }

    #[inline]
    pub fn inflight_count(&self) -> usize {
        self.inner.lock().unwrap().len()
    }
}

/// Awaits the Stage-5 singleflight Leader's terminal [`InflightLeaderState`] (`Matched`, `Exhausted`, or `Aborted`).
pub async fn recv_inflight_leader_state(
    rx: &mut watch::Receiver<InflightLeaderState>,
) -> InflightLeaderState {
    loop {
        let state = *rx.borrow_and_update();
        if state != InflightLeaderState::Pending {
            return state;
        }
        if rx.changed().await.is_err() {
            let final_state = *rx.borrow();
            return if final_state == InflightLeaderState::Pending {
                InflightLeaderState::Aborted
            } else {
                final_state
            };
        }
    }
}

/// Awaits the Stage-5 singleflight Leader's published UID (`Some(uid)` on match, `None` on miss/abort).
pub async fn recv_inflight_leader_uid(rx: &mut watch::Receiver<InflightLeaderState>) -> Option<u32> {
    match recv_inflight_leader_state(rx).await {
        InflightLeaderState::Matched(uid) => Some(uid),
        InflightLeaderState::Pending
        | InflightLeaderState::Exhausted
        | InflightLeaderState::Aborted => None,
    }
}

/// Trait implemented by lock-free `ArcSwap` user snapshots or precomputed per-user cipher tables.
pub trait CandidateStore: Send + Sync + 'static {
    type Item: Send + Sync + 'static;

    fn items(&self) -> &[Self::Item];
    fn item_uid(item: &Self::Item) -> u32;
    fn get_by_uid(&self, uid: u32) -> Option<&Self::Item>;
}

impl CandidateStore for UserSnapshot {
    type Item = Arc<ProxyUser>;

    #[inline]
    fn items(&self) -> &[Self::Item] {
        &self.users
    }

    #[inline]
    fn item_uid(item: &Self::Item) -> u32 {
        item.id
    }

    #[inline]
    fn get_by_uid(&self, uid: u32) -> Option<&Self::Item> {
        self.by_id.get(&uid)
    }
}

/// Generic O(1)-indexed immutable candidate table for protocol-specific precomputed keys
/// (e.g., Shadowsocks master keys, VMess expanded AES-128 `AuthID` round keys, Mieru bucket keys).
#[derive(Debug)]
pub struct IndexedCandidates<T> {
    items: Vec<T>,
    by_uid: HashMap<u32, usize>,
    uid_fn: fn(&T) -> u32,
}

impl<T: Send + Sync + 'static> IndexedCandidates<T> {
    pub fn new(items: Vec<T>, uid_fn: fn(&T) -> u32) -> Self {
        let mut by_uid = HashMap::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            by_uid.insert(uid_fn(item), idx);
        }
        Self {
            items,
            by_uid,
            uid_fn,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

impl<T: Send + Sync + 'static> CandidateStore for IndexedCandidates<T> {
    type Item = T;

    #[inline]
    fn items(&self) -> &[Self::Item] {
        &self.items
    }

    #[inline]
    fn item_uid(item: &Self::Item) -> u32 {
        // Fallback unreachable because `contains_uid` / iteration uses instance `uid_of`,
        // while `CandidateStore::item_uid` is available for direct trait impls; see `uid_of_item` below.
        let _ = item;
        0
    }

    #[inline]
    fn get_by_uid(&self, uid: u32) -> Option<&Self::Item> {
        self.by_uid.get(&uid).and_then(|&idx| self.items.get(idx))
    }
}

/// Helper trait allowing `IndexedCandidates<T>` to extract UIDs via its stored function pointer
/// while `UserSnapshot` extracts `item.id` statically.
pub trait CandidateTable: Send + Sync + 'static {
    type Item: Send + Sync + 'static;

    fn items(&self) -> &[Self::Item];
    fn uid_of(&self, item: &Self::Item) -> u32;
    fn get_by_uid(&self, uid: u32) -> Option<&Self::Item>;
}

impl CandidateTable for UserSnapshot {
    type Item = Arc<ProxyUser>;

    #[inline]
    fn items(&self) -> &[Self::Item] {
        &self.users
    }

    #[inline]
    fn uid_of(&self, item: &Self::Item) -> u32 {
        item.id
    }

    #[inline]
    fn get_by_uid(&self, uid: u32) -> Option<&Self::Item> {
        self.by_id.get(&uid)
    }
}

impl<T: Send + Sync + 'static> CandidateTable for IndexedCandidates<T> {
    type Item = T;

    #[inline]
    fn items(&self) -> &[Self::Item] {
        &self.items
    }

    #[inline]
    fn uid_of(&self, item: &Self::Item) -> u32 {
        (self.uid_fn)(item)
    }

    #[inline]
    fn get_by_uid(&self, uid: u32) -> Option<&Self::Item> {
        self.by_uid.get(&uid).and_then(|&idx| self.items.get(idx))
    }
}

/// Outcome of the 8-stage [`CandidateAuthenticator`].
#[derive(Debug, PartialEq, Eq)]
pub enum AuthOutcome<O> {
    /// Successfully authenticated `user_id` with protocol trial output `output`.
    Authenticated { user_id: u32, output: O },
    /// Client IP is currently banned by [`BanTracker`] (Stage 2, 0 crypto ops).
    Banned,
    /// Handshake salt/token matched [`ShardedBloomReplayFilter`] (Stage 3).
    Replay,
    /// Queue wait exceeded [`TRIAL_QUEUE_DEADLINE`] (`5s`) under distributed flood (Stage 7, 0 crypto ops).
    QueueTimeout,
    /// Aborted mid-scan due to client disconnect or concurrent IP ban (Stage 8).
    Cancelled,
    /// No user matched the handshake credentials.
    Failed,
}

impl<O> AuthOutcome<O> {
    #[inline]
    pub const fn is_authenticated(&self) -> bool {
        matches!(self, Self::Authenticated { .. })
    }
}

/// SIMD-accelerated check testing whether `uid` is already present in `excluded`.
#[inline]
pub fn is_uid_excluded(uid: u32, excluded: &[u32]) -> bool {
    if excluded.is_empty() {
        return false;
    }

    #[cfg(target_arch = "x86_64")]
    {
        // SSE2 4-way parallel u32 comparison matching `_mm_cmpeq_epi32` + `_mm_movemask_epi8` in.
        use core::arch::x86_64::{_mm_cmpeq_epi32, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi32};
        // SAFETY: SSE2 is baseline guaranteed on all x86_64 targets; unaligned loads stay strictly within 4-u32 chunks.
        unsafe {
            let needle = _mm_set1_epi32(uid as i32);
            let chunks = excluded.chunks_exact(4);
            let rem = chunks.remainder();
            for chunk in chunks {
                let vec = _mm_loadu_si128(chunk.as_ptr().cast());
                if _mm_movemask_epi8(_mm_cmpeq_epi32(vec, needle)) != 0 {
                    return true;
                }
            }
            return rem.contains(&uid);
        }
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        excluded.contains(&uid)
    }
}

/// Complete 8-Stage Multi-User Fast Authenticator & Anti-Flood Engine.
///
/// Orchestrates:
/// 1. Lock-free `Arc<T>` candidate snapshot (`CandidateTable`)
/// 2. Pre-handshake dual-`DashMap` sliding-window IP ban check (`BanTracker`)
/// 3. Read-only `ShardedBloomReplayFilter::check_readonly` anti-pollution precheck + post-auth `insert`
/// 4. Sharded `IpUserCache` MRU hint `O(1)` stack fast-path
/// 5. Same-IP `tokio::sync::watch` singleflight Leader/Follower election (`InflightIpMap`) with shared-NAT fallback
/// 6. Global `TRIAL_SEMAPHORE` (`permits = available_parallelism()`) concurrency cap
/// 7. `5s` queue deadline fast-drop (`TRIAL_QUEUE_DEADLINE`)
/// 8. `tokio::task::spawn_blocking` full-table trial scanner polling client disconnect & IP ban every 50 users (`i % 50 == 0`)
#[derive(Clone, Debug)]
pub struct CandidateAuthenticator {
    ip_cache: Arc<IpUserCache>,
    ban_tracker: Arc<BanTracker>,
    inflight: InflightIpMap,
    replay_filter: Option<Arc<ShardedBloomReplayFilter>>,
    semaphore: Arc<Semaphore>,
    queue_deadline: Duration,
}

impl Default for CandidateAuthenticator {
    fn default() -> Self {
        Self::new(
            Arc::new(IpUserCache::default()),
            Arc::new(BanTracker::default()),
        )
    }
}

impl CandidateAuthenticator {
    pub fn new(ip_cache: Arc<IpUserCache>, ban_tracker: Arc<BanTracker>) -> Self {
        Self {
            ip_cache,
            ban_tracker,
            inflight: InflightIpMap::new(),
            replay_filter: None,
            semaphore: Arc::clone(global_trial_semaphore()),
            queue_deadline: TRIAL_QUEUE_DEADLINE,
        }
    }

    pub fn with_replay_filter(mut self, filter: Arc<ShardedBloomReplayFilter>) -> Self {
        self.replay_filter = Some(filter);
        self
    }

    pub fn with_semaphore(mut self, semaphore: Arc<Semaphore>) -> Self {
        self.semaphore = semaphore;
        self
    }

    pub fn with_queue_deadline(mut self, deadline: Duration) -> Self {
        self.queue_deadline = deadline;
        self
    }

    #[inline]
    pub fn ip_cache(&self) -> &Arc<IpUserCache> {
        &self.ip_cache
    }

    #[inline]
    pub fn ban_tracker(&self) -> &Arc<BanTracker> {
        &self.ban_tracker
    }

    #[inline]
    pub fn inflight(&self) -> &InflightIpMap {
        &self.inflight
    }

    /// Runs the 8-stage authentication pipeline without an external disconnect flag.
    /// (Dropping the returned future still cancels Stage 8 within 50 users via `oneshot::is_closed()`.)
    pub async fn authenticate<T, O, F>(
        &self,
        client_ip: IpAddr,
        replay_token: Option<&[u8]>,
        table: Arc<T>,
        trial_fn: F,
    ) -> AuthOutcome<O>
    where
        T: CandidateTable,
        O: Send + 'static,
        F: Fn(&T::Item) -> Option<O> + Send + Sync + 'static,
    {
        self.authenticate_with_cancel(client_ip, replay_token, table, None, trial_fn)
            .await
    }

    /// Full 8-stage authentication pipeline with optional explicit client-disconnect flag.
    pub async fn authenticate_with_cancel<T, O, F>(
        &self,
        client_ip: IpAddr,
        replay_token: Option<&[u8]>,
        table: Arc<T>,
        disconnect_flag: Option<Arc<AtomicBool>>,
        trial_fn: F,
    ) -> AuthOutcome<O>
    where
        T: CandidateTable,
        O: Send + 'static,
        F: Fn(&T::Item) -> Option<O> + Send + Sync + 'static,
    {
        let ip = canonical_ip(client_ip);

        // Stage 2: Pre-handshake IP ban gate (0 crypto operations).
        if self.ban_tracker.is_banned(ip) {
            return AuthOutcome::Banned;
        }

        if table.items().is_empty() {
            return AuthOutcome::Failed;
        }

        // Stage 3 (Part A): Read-only replay precheck so wrong-password floods cannot pollute Bloom bitsets.
        if let Some(salt) = replay_token
            && self.check_replay_readonly(salt)
        {
            self.ban_tracker.record_fail(ip);
            return AuthOutcome::Replay;
        }

        // Stage 4: Sharded IpUserCache MRU hint O(1) synchronous stack fast-path.
        let mut excluded_uids: SmallVec<[u32; 8]> = SmallVec::new();
        for hint_uid in self.ip_cache.get_hints(ip) {
            if is_uid_excluded(hint_uid, &excluded_uids) {
                continue;
            }
            if let Some(candidate) = table.get_by_uid(hint_uid) {
                if let Some(output) = trial_fn(candidate) {
                    return self.finalize_success(ip, hint_uid, output, replay_token);
                }
                excluded_uids.push(hint_uid);
            }
        }

        // Stage 5: Same-IP `tokio::sync::watch` singleflight Leader/Follower election.
        let mut leader_guard = match self.inflight.acquire_or_subscribe(ip) {
            InflightRole::Leader(guard) => Some(guard),
            InflightRole::Follower(mut rx) => match recv_inflight_leader_state(&mut rx).await {
                // Single-IP wrong-password flood: Leader completed the full scan and found None ->
                // all concurrent Followers fail immediately with ZERO cryptographic operations!
                InflightLeaderState::Exhausted => return AuthOutcome::Failed,
                InflightLeaderState::Matched(leader_uid) => {
                    if !is_uid_excluded(leader_uid, &excluded_uids)
                        && let Some(candidate) = table.get_by_uid(leader_uid)
                    {
                        if let Some(output) = trial_fn(candidate) {
                            return self.finalize_success(ip, leader_uid, output, replay_token);
                        }
                        // Shared-NAT multi-user fallback: exclude Leader's UID and degrade to Stage 6!
                        excluded_uids.push(leader_uid);
                    }
                    None
                }
                // Leader aborted (dropped, timed out in queue, or cancelled mid-scan):
                // fall through to Stage 6 so legitimate CGNAT Followers run their own scan!
                InflightLeaderState::Aborted | InflightLeaderState::Pending => None,
            },
        };

        // Stage 6 & Stage 7: Acquire CPU-bounded TRIAL_SEMAPHORE with NO timer, then
        // drop if elapsed time after acquiring the permit is strictly `> queue_deadline`.
        let arrival = Instant::now();
        let permit = match Arc::clone(&self.semaphore).acquire_owned().await {
            Ok(permit) => {
                if arrival.elapsed() > self.queue_deadline {
                    drop(permit);
                    if let Some(guard) = leader_guard.take() {
                        guard.finish_aborted();
                    }
                    return AuthOutcome::QueueTimeout;
                }
                permit
            }
            Err(_) => {
                if let Some(guard) = leader_guard.take() {
                    guard.finish_aborted();
                }
                return AuthOutcome::QueueTimeout;
            }
        };

        // Re-check client-alive flag (`*(arc+16) != 0` in) and IP ban after acquiring permit.
        if let Some(flag) = &disconnect_flag
            && flag.load(Ordering::Relaxed)
        {
            drop(permit);
            if let Some(guard) = leader_guard.take() {
                guard.finish_aborted();
            }
            return AuthOutcome::Cancelled;
        }
        if self.ban_tracker.is_banned(ip) {
            drop(permit);
            if let Some(guard) = leader_guard.take() {
                guard.finish_aborted();
            }
            return AuthOutcome::Banned;
        }

        // Stage 8: Offload full-table scan to `spawn_blocking`, counting only failed trials
        // (skipped UIDs are not counted) and checking disconnect/ban when `cnt != 0 && cnt % 50 == 0`.
        let (cancel_probe_tx, _cancel_anchor_rx) = oneshot::channel::<()>();
        let ban_for_worker = Arc::clone(&self.ban_tracker);
        let trial_fn = Arc::new(trial_fn);

        enum ScanResult<O> {
            Matched(u32, O),
            Exhausted,
            Cancelled,
        }

        let join_res = tokio::task::spawn_blocking(move || {
            let mut failed_trials = 0usize;
            for item in table.items() {
                let uid = table.uid_of(item);
                if is_uid_excluded(uid, &excluded_uids) {
                    continue;
                }

                if failed_trials != 0 && failed_trials % TRIAL_CANCEL_POLL_STRIDE == 0 {
                    if cancel_probe_tx.is_closed() {
                        return ScanResult::Cancelled;
                    }
                    if let Some(flag) = &disconnect_flag
                        && flag.load(Ordering::Relaxed)
                    {
                        return ScanResult::Cancelled;
                    }
                    if ban_for_worker.is_banned(ip) {
                        return ScanResult::Cancelled;
                    }
                }

                if let Some(output) = trial_fn(item) {
                    return ScanResult::Matched(uid, output);
                }
                failed_trials += 1;
            }
            ScanResult::Exhausted
        })
        .await;

        // Release CPU permit immediately upon scan completion.
        drop(permit);

        match join_res {
            Ok(ScanResult::Matched(uid, output)) => {
                if let Some(guard) = leader_guard.take() {
                    guard.finish_matched(uid);
                }
                self.finalize_success(ip, uid, output, replay_token)
            }
            Ok(ScanResult::Exhausted) => {
                if let Some(guard) = leader_guard.take() {
                    guard.finish_exhausted();
                }
                self.ban_tracker.record_fail(ip);
                AuthOutcome::Failed
            }
            Ok(ScanResult::Cancelled) | Err(_) => {
                if let Some(guard) = leader_guard.take() {
                    guard.finish_aborted();
                }
                AuthOutcome::Cancelled
            }
        }
    }

    #[inline]
    fn check_replay_readonly(&self, salt: &[u8]) -> bool {
        match &self.replay_filter {
            Some(f) => f.check_readonly(salt),
            None => ShardedBloomReplayFilter::global().check_readonly(salt),
        }
    }

    #[inline]
    fn commit_replay_token(&self, salt: &[u8]) -> bool {
        match &self.replay_filter {
            Some(f) => f.insert(salt),
            None => ShardedBloomReplayFilter::global().insert(salt),
        }
    }

    fn finalize_success<O>(
        &self,
        ip: IpAddr,
        uid: u32,
        output: O,
        replay_token: Option<&[u8]>,
    ) -> AuthOutcome<O> {
        if let Some(salt) = replay_token
            && !self.commit_replay_token(salt)
        {
            self.ban_tracker.record_fail(ip);
            return AuthOutcome::Replay;
        }
        self.ip_cache.record(ip, uid);
        self.ban_tracker.clear(ip);
        AuthOutcome::Authenticated {
            user_id: uid,
            output,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[derive(Clone, Debug)]
    struct DummyKey {
        uid: u32,
        secret: u32,
    }

    fn make_table(count: u32) -> Arc<IndexedCandidates<DummyKey>> {
        let items = (1..=count)
            .map(|uid| DummyKey {
                uid,
                secret: uid.wrapping_mul(0x9E37_79B9),
            })
            .collect();
        Arc::new(IndexedCandidates::new(items, |k| k.uid))
    }

    #[tokio::test]
    async fn test_8stage_ip_cache_hint_o1_and_replay_anti_pollution() {
        let ip_cache = Arc::new(IpUserCache::new(Duration::from_secs(3600)));
        let ban = Arc::new(BanTracker::new(BanConfig {
            enable: true,
            max_fails: 3,
            window: Duration::from_secs(60),
            ban_duration: Duration::from_secs(300),
        }));
        let replay = Arc::new(ShardedBloomReplayFilter::with_shards_and_capacity(4, 1024));
        let auth = CandidateAuthenticator::new(ip_cache, ban).with_replay_filter(replay.clone());

        let table = make_table(500);
        let client_ip: IpAddr = "203.0.113.10".parse().unwrap();
        let target_secret = 432u32.wrapping_mul(0x9E37_79B9);

        // Cold connection scans table, caches uid=432, and commits salt-1
        let trials_cold = Arc::new(AtomicUsize::new(0));
        let tc = Arc::clone(&trials_cold);
        let res1 = auth
            .authenticate(client_ip, Some(b"salt-1"), Arc::clone(&table), move |k| {
                tc.fetch_add(1, Ordering::Relaxed);
                (k.secret == target_secret).then_some(k.uid)
            })
            .await;
        assert_eq!(
            res1,
            AuthOutcome::Authenticated {
                user_id: 432,
                output: 432
            }
        );
        assert_eq!(trials_cold.load(Ordering::Relaxed), 432);

        // Warm connection from IPv4-mapped IPv6 hits Stage-4 IpUserCache in EXACTLY 1 trial!
        let trials_warm = Arc::new(AtomicUsize::new(0));
        let tw = Arc::clone(&trials_warm);
        let mapped_ip: IpAddr = "::ffff:203.0.113.10".parse().unwrap();
        let res2 = auth
            .authenticate(mapped_ip, Some(b"salt-2"), Arc::clone(&table), move |k| {
                tw.fetch_add(1, Ordering::Relaxed);
                (k.secret == target_secret).then_some(k.uid)
            })
            .await;
        assert_eq!(
            res2,
            AuthOutcome::Authenticated {
                user_id: 432,
                output: 432
            }
        );
        assert_eq!(trials_warm.load(Ordering::Relaxed), 1);

        // Replaying salt-1 is rejected in Stage 3 with 0 trial decryptions
        let trials_replay = Arc::new(AtomicUsize::new(0));
        let tr = Arc::clone(&trials_replay);
        let res_rep = auth
            .authenticate(client_ip, Some(b"salt-1"), Arc::clone(&table), move |k| {
                tr.fetch_add(1, Ordering::Relaxed);
                Some(k.uid)
            })
            .await;
        assert_eq!(res_rep, AuthOutcome::Replay);
        assert_eq!(trials_replay.load(Ordering::Relaxed), 0);

        // Wrong-password attempt does NOT pollute replay filter with `unauth-salt`
        let bad_ip: IpAddr = "198.51.100.77".parse().unwrap();
        let res_fail = auth
            .authenticate(bad_ip, Some(b"unauth-salt"), Arc::clone(&table), |_| {
                Option::<u32>::None
            })
            .await;
        assert_eq!(res_fail, AuthOutcome::Failed);
        assert!(
            !replay.check_readonly(b"unauth-salt"),
            "failed trial must never insert salt into Bloom filter"
        );
    }

    #[tokio::test]
    async fn test_singleflight_wrong_password_flood_and_shared_nat_fallback() {
        let auth = Arc::new(CandidateAuthenticator::new(
            Arc::new(IpUserCache::new(Duration::from_secs(3600))),
            Arc::new(BanTracker::new(BanConfig::enabled_default())),
        ));
        let table = make_table(200);

        // 1. Single-IP wrong-password flood: 20 concurrent connections from one uncached attacker IP.
        // Leader scans 200 users and broadcasts None -> 19 Followers execute 0 trials!
        let attacker_ip: IpAddr = "192.0.2.99".parse().unwrap();
        let total_flood_trials = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(tokio::sync::Barrier::new(20));

        let mut handles = Vec::new();
        for _ in 0..20 {
            let auth_c = Arc::clone(&auth);
            let tbl_c = Arc::clone(&table);
            let cnt_c = Arc::clone(&total_flood_trials);
            let bar_c = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                bar_c.wait().await;
                auth_c
                    .authenticate(attacker_ip, None, tbl_c, move |k| {
                        cnt_c.fetch_add(1, Ordering::Relaxed);
                        if k.uid == 1 {
                            std::thread::sleep(Duration::from_millis(25));
                        }
                        Option::<u32>::None
                    })
                    .await
            }));
        }
        for h in handles {
            assert_eq!(h.await.unwrap(), AuthOutcome::Failed);
        }
        // Without singleflight this would be 20 * 200 = 4,000 trials; with Stage-5 singleflight it is 200!
        assert_eq!(total_flood_trials.load(Ordering::Relaxed), 200);

        // 2. Shared-NAT multi-user fallback: User 150 and User 180 connect simultaneously from same NAT IP.
        let nat_ip: IpAddr = "198.51.100.250".parse().unwrap();
        let nat_barrier = Arc::new(tokio::sync::Barrier::new(2));
        let s150 = 150u32.wrapping_mul(0x9E37_79B9);
        let s180 = 180u32.wrapping_mul(0x9E37_79B9);

        let a1 = Arc::clone(&auth);
        let t1 = Arc::clone(&table);
        let b1 = Arc::clone(&nat_barrier);
        let h1 = tokio::spawn(async move {
            b1.wait().await;
            a1.authenticate(nat_ip, None, t1, move |k| {
                if k.uid == 1 {
                    std::thread::sleep(Duration::from_millis(20));
                }
                (k.secret == s150).then_some(k.uid)
            })
            .await
        });

        let a2 = Arc::clone(&auth);
        let t2 = Arc::clone(&table);
        let b2 = Arc::clone(&nat_barrier);
        let h2 = tokio::spawn(async move {
            b2.wait().await;
            a2.authenticate(nat_ip, None, t2, move |k| {
                if k.uid == 1 {
                    std::thread::sleep(Duration::from_millis(20));
                }
                (k.secret == s180).then_some(k.uid)
            })
            .await
        });

        let (r1, r2) = tokio::join!(h1, h2);
        assert_eq!(
            r1.unwrap(),
            AuthOutcome::Authenticated {
                user_id: 150,
                output: 150
            }
        );
        assert_eq!(
            r2.unwrap(),
            AuthOutcome::Authenticated {
                user_id: 180,
                output: 180
            }
        );
    }

    #[tokio::test]
    async fn test_ban_tracker_and_every_50_disconnect_abort() {
        let ban = Arc::new(BanTracker::new(BanConfig {
            enable: true,
            max_fails: 2,
            window: Duration::from_secs(60),
            ban_duration: Duration::from_secs(600),
        }));
        let auth = CandidateAuthenticator::new(Arc::new(IpUserCache::default()), Arc::clone(&ban));
        let table = make_table(500);
        let ip: IpAddr = "203.0.113.55".parse().unwrap();

        // Client disconnects mid-scan -> aborts at next `failed_trials != 0 && failed_trials % 50 == 0` boundary.
        let disconnected = Arc::new(AtomicBool::new(false));
        let disc_clone = Arc::clone(&disconnected);
        let scanned = Arc::new(AtomicUsize::new(0));
        let sc_clone = Arc::clone(&scanned);

        let res_cancel = auth
            .authenticate_with_cancel(ip, None, Arc::clone(&table), Some(disconnected), move |k| {
                sc_clone.fetch_add(1, Ordering::Relaxed);
                if k.uid == 60 {
                    disc_clone.store(true, Ordering::Relaxed);
                }
                Option::<u32>::None
            })
            .await;
        assert_eq!(res_cancel, AuthOutcome::Cancelled);
        assert_eq!(
            scanned.load(Ordering::Relaxed),
            100,
            "must abort at failed_trials=100 boundary"
        );

        // : ban triggers when `count > max_fails` (3rd failure when `max_fails == 2`).
        assert_eq!(
            auth.authenticate(ip, None, Arc::clone(&table), |_| Option::<u32>::None)
                .await,
            AuthOutcome::Failed
        );
        assert!(!ban.is_banned(ip));
        assert_eq!(
            auth.authenticate(ip, None, Arc::clone(&table), |_| Option::<u32>::None)
                .await,
            AuthOutcome::Failed
        );
        assert!(!ban.is_banned(ip));
        assert_eq!(
            auth.authenticate(ip, None, Arc::clone(&table), |_| Option::<u32>::None)
                .await,
            AuthOutcome::Failed
        );
        assert!(ban.is_banned("::ffff:203.0.113.55".parse().unwrap()));

        let banned_trials = Arc::new(AtomicUsize::new(0));
        let bt = Arc::clone(&banned_trials);
        let res_ban = auth
            .authenticate(ip, None, Arc::clone(&table), move |_| {
                bt.fetch_add(1, Ordering::Relaxed);
                Some(1u32)
            })
            .await;
        assert_eq!(res_ban, AuthOutcome::Banned);
        assert_eq!(banned_trials.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_ban_tracker_fixed_window_threshold_and_cap() {
        // : fixed window counter resets after `window`, bans strictly when `count > max_fails`,
        // and enforces the tracked-IP capacity cap.
        let t0 = Instant::now();
        let tracker = BanTracker::with_cap(
            BanConfig {
                enable: true,
                max_fails: 30,
                window: Duration::from_secs(60),
                ban_duration: Duration::from_secs(600),
            },
            2,
        );
        let ip1: IpAddr = "198.51.100.1".parse().unwrap();
        let ip2: IpAddr = "198.51.100.2".parse().unwrap();
        let ip3: IpAddr = "198.51.100.3".parse().unwrap();

        for i in 0..30 {
            assert!(
                !tracker.record_fail_at(ip1, t0 + Duration::from_secs(i)),
                "failure {} must not ban when max_fails=30",
                i + 1
            );
        }
        assert!(
            tracker.record_fail_at(ip1, t0 + Duration::from_secs(30)),
            "31st failure (`count > max_fails`) must ban"
        );
        assert!(tracker.is_banned_at(ip1, t0 + Duration::from_secs(31)));
        assert!(!tracker.is_banned_at(ip1, t0 + Duration::from_secs(630)));

        // Fixed window resets cleanly once `now - window_start >= window` (not sliding).
        assert!(!tracker.record_fail_at(ip2, t0));
        assert!(!tracker.record_fail_at(ip2, t0 + Duration::from_secs(59)));
        // At t0+60s, window resets to count=1.
        assert!(!tracker.record_fail_at(ip2, t0 + Duration::from_secs(60)));
        for _ in 0..29 {
            assert!(!tracker.record_fail_at(ip2, t0 + Duration::from_secs(61)));
        }
        assert!(tracker.record_fail_at(ip2, t0 + Duration::from_secs(61)));

        // Capacity cap: while `ip1` and `ip2` occupy the map, `ip3` is not tracked.
        let ip4: IpAddr = "198.51.100.4".parse().unwrap();
        let capped = BanTracker::with_cap(
            BanConfig {
                enable: true,
                max_fails: 2,
                window: Duration::from_secs(60),
                ban_duration: Duration::from_secs(600),
            },
            1,
        );
        assert!(!capped.record_fail_at(ip3, t0));
        assert!(!capped.record_fail_at(ip4, t0));
        assert!(!capped.record_fail_at(ip4, t0));
        assert!(!capped.record_fail_at(ip4, t0));
        assert!(!capped.is_banned_at(ip4, t0));
    }

    #[tokio::test]
    async fn test_acquire_trial_permit_within_deadline_and_inflight_helper() {
        let permit = acquire_trial_permit_within_deadline()
            .await
            .expect("must acquire global trial permit within deadline");
        drop(permit);

        let udp_permit = acquire_udp_trial_permit_within_deadline()
            .await
            .expect("must acquire global udp trial permit within deadline");
        assert!(
            !Arc::ptr_eq(global_trial_semaphore(), global_udp_trial_semaphore()),
            "UDP trial semaphore must be completely independent from TCP TRIAL_SEMAPHORE"
        );
        drop(udp_permit);

        let inflight = InflightIpMap::new();
        let ip: IpAddr = "198.51.100.77".parse().unwrap();
        let guard = match inflight.acquire_or_subscribe(ip) {
            InflightRole::Leader(g) => g,
            InflightRole::Follower(_) => panic!("expected Leader"),
        };
        let mut rx = match inflight.acquire_or_subscribe(ip) {
            InflightRole::Follower(r) => r,
            InflightRole::Leader(_) => panic!("expected Follower"),
        };
        tokio::spawn(async move {
            tokio::task::yield_now().await;
            guard.finish(Some(42));
        });
        assert_eq!(recv_inflight_leader_uid(&mut rx).await, Some(42));
        assert_eq!(inflight.inflight_count(), 0);
    }

    #[tokio::test]
    async fn test_inflight_aborted_leader_lets_cgnat_follower_fall_through() {
        // 1. Direct InflightLeaderGuard drop without `finish` must publish `Aborted`, never `Exhausted`.
        let inflight = InflightIpMap::new();
        let ip: IpAddr = "198.51.100.123".parse().unwrap();
        let guard = match inflight.acquire_or_subscribe(ip) {
            InflightRole::Leader(g) => g,
            InflightRole::Follower(_) => panic!("expected Leader"),
        };
        let mut rx = match inflight.acquire_or_subscribe(ip) {
            InflightRole::Follower(r) => r,
            InflightRole::Leader(_) => panic!("expected Follower"),
        };
        drop(guard);
        assert_eq!(
            recv_inflight_leader_state(&mut rx).await,
            InflightLeaderState::Aborted
        );

        // 2. Full CandidateAuthenticator: Leader aborts mid-scan on disconnect, while concurrent CGNAT Follower
        // carries valid credentials for uid=175 -> Follower MUST fall through and authenticate!
        let auth = Arc::new(CandidateAuthenticator::new(
            Arc::new(IpUserCache::new(Duration::from_secs(3600))),
            Arc::new(BanTracker::new(BanConfig::enabled_default())),
        ));
        let table = make_table(200);
        let cgnat_ip: IpAddr = "198.51.100.201".parse().unwrap();
        let (leader_entered_tx, leader_entered_rx) = oneshot::channel::<()>();
        let (follower_subscribed_tx, follower_subscribed_rx) = oneshot::channel::<()>();

        let auth_leader = Arc::clone(&auth);
        let tbl_leader = Arc::clone(&table);
        let disc = Arc::new(AtomicBool::new(false));
        let disc_w = Arc::clone(&disc);
        let leader_entered_cell = Arc::new(StdMutex::new(Some(leader_entered_tx)));
        let follower_sub_cell = Arc::new(StdMutex::new(Some(follower_subscribed_rx)));

        let leader_task = tokio::spawn(async move {
            auth_leader
                .authenticate_with_cancel(cgnat_ip, None, tbl_leader, Some(disc), move |k| {
                    if k.uid == 1 {
                        if let Some(tx) = leader_entered_cell.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        if let Some(rx_sub) = follower_sub_cell.lock().unwrap().take() {
                            let _ = rx_sub.blocking_recv();
                        }
                        disc_w.store(true, Ordering::Relaxed);
                    }
                    Option::<u32>::None
                })
                .await
        });

        leader_entered_rx.await.unwrap();
        let auth_follower = Arc::clone(&auth);
        let tbl_follower = Arc::clone(&table);
        let secret_175 = 175u32.wrapping_mul(0x9E37_79B9);
        let follower_task = tokio::spawn(async move {
            auth_follower
                .authenticate(cgnat_ip, None, tbl_follower, move |k| {
                    (k.secret == secret_175).then_some(k.uid)
                })
                .await
        });
        tokio::task::yield_now().await;
        let _ = follower_subscribed_tx.send(());

        assert_eq!(leader_task.await.unwrap(), AuthOutcome::Cancelled);
        assert_eq!(
            follower_task.await.unwrap(),
            AuthOutcome::Authenticated {
                user_id: 175,
                output: 175,
            }
        );
    }
}
