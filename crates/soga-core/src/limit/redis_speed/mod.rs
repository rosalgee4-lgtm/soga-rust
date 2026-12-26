use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use dashmap::DashMap;
use futures_util::StreamExt;
use parking_lot::{Mutex, RwLock};
use rand::Rng;
use soga_config::RedisSpeedLimitConf;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use super::layer::GcraBucket;
use super::redis::{REDIS_CMD_TIMEOUT, RedisClient};

/// Wire protocol version byte (`0x01`) for `soga_speed_{db}` Pub/Sub binary frames.
pub const SPEED_FRAME_VERSION: u8 = 0x01;
const SPEED_FRAME_HEADER_LEN: usize = 9;
const SPEED_FRAME_ENTRY_LEN: usize = 8;
const SATURATION_BIT_MASK: u32 = 0x8000_0000;
const SPEED_KIB_MASK: u32 = 0x7FFF_FFFF;

/// Single 8-byte user throughput entry inside a `9 + 8N` byte `soga_speed_{db}` binary frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpeedFrameEntry {
    pub user_id: u32,
    pub is_saturated: bool,
    /// Throughput in KiB/s (`0..= 0x7FFF_FFFF`, max `2 TiB/s`).
    pub speed_kib_s: u32,
}

impl SpeedFrameEntry {
    /// Constructs a [`SpeedFrameEntry`] from raw `Bytes/s`, rounding up to `KiB/s` (`ceil(bps / 1024)`).
    #[inline]
    pub fn from_bps(user_id: u32, speed_bps: u64, is_saturated: bool) -> Self {
        let kib = speed_bps.div_ceil(1024).min(SPEED_KIB_MASK as u64) as u32;
        Self {
            user_id,
            is_saturated,
            speed_kib_s: kib,
        }
    }

    /// Converts `speed_kib_s` back to `Bytes/s` (`speed_kib_s << 10`).
    #[inline]
    pub const fn speed_bps(&self) -> u64 {
        (self.speed_kib_s as u64) << 10
    }
}

/// Encodes an outbound `9 + 8N` byte big-endian binary Pub/Sub frame:
/// - Byte `0`: `0x01`
/// - Bytes `1..9`: `instance_id` (`u64` BE)
/// - `N` × 8B: `user_id` (`u32` BE) || `((is_saturated as u32) << 31) | (speed_kib_s & 0x7FFF_FFFF)` (`u32` BE)
pub fn encode_speed_frame(instance_id: u64, entries: &[SpeedFrameEntry]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(SPEED_FRAME_HEADER_LEN + entries.len() * SPEED_FRAME_ENTRY_LEN);
    buf.push(SPEED_FRAME_VERSION);
    buf.extend_from_slice(&instance_id.to_be_bytes());
    for entry in entries {
        buf.extend_from_slice(&entry.user_id.to_be_bytes());
        let packed = (if entry.is_saturated {
            SATURATION_BIT_MASK
        } else {
            0
        }) | (entry.speed_kib_s & SPEED_KIB_MASK);
        buf.extend_from_slice(&packed.to_be_bytes());
    }
    buf
}

/// Decodes a `9 + 8N` byte big-endian binary Pub/Sub frame (`..`).
/// Exact error order and messages from the specification:
/// 1. `len == 0` -> `"empty message"`
/// 2. `version != 1` -> `"unsupported message version {}"`
/// 3. `len <= 8` -> `"message too short"`
/// 4. `(len - 9) % 8 != 0` -> `"invalid message length {}"`
pub fn decode_speed_frame(payload: &[u8]) -> Result<(u64, Vec<SpeedFrameEntry>)> {
    if payload.is_empty() {
        bail!("empty message");
    }
    let version = payload[0];
    if version != SPEED_FRAME_VERSION {
        bail!("unsupported message version {version}");
    }
    if payload.len() <= 8 {
        bail!("message too short");
    }
    if !(payload.len() - SPEED_FRAME_HEADER_LEN).is_multiple_of(SPEED_FRAME_ENTRY_LEN) {
        bail!("invalid message length {}", payload.len());
    }

    let instance_id = u64::from_be_bytes(payload[1..9].try_into().expect("8-byte instance_id"));
    let count = (payload.len() - SPEED_FRAME_HEADER_LEN) / SPEED_FRAME_ENTRY_LEN;
    let mut entries = Vec::with_capacity(count);

    for idx in 0..count {
        let base = SPEED_FRAME_HEADER_LEN + idx * SPEED_FRAME_ENTRY_LEN;
        let user_id = u32::from_be_bytes(payload[base..base + 4].try_into().unwrap());
        let packed = u32::from_be_bytes(payload[base + 4..base + 8].try_into().unwrap());
        let is_saturated = (packed & SATURATION_BIT_MASK) != 0;
        let speed_kib_s = packed & SPEED_KIB_MASK;
        entries.push(SpeedFrameEntry {
            user_id,
            is_saturated,
            speed_kib_s,
        });
    }

    Ok((instance_id, entries))
}

/// Evaluates the **90% quota saturation flag**:
/// `true` when `allocated_quota_bps > 0`, `global_limit_bps > 0`, and `local_speed >= allocated_quota * 9 / 10`.
#[inline]
pub const fn check_is_saturated(
    local_speed_bps: u64,
    allocated_quota_bps: u64,
    global_limit_bps: u64,
) -> bool {
    if allocated_quota_bps == 0 || global_limit_bps == 0 {
        return false;
    }
    (local_speed_bps as u128) * 10 >= (allocated_quota_bps as u128) * 9
}

/// Evaluates **1% low-speed noise suppression**:
/// Skips broadcasting unsaturated user entries whose throughput satisfies `100 * speed < global_limit`.
#[inline]
pub const fn should_suppress_noise(
    local_speed_bps: u64,
    global_limit_bps: u64,
    is_saturated: bool,
) -> bool {
    if is_saturated || global_limit_bps == 0 {
        return false;
    }
    (local_speed_bps as u128) * 100 < (global_limit_bps as u128)
}

/// **Progressive Max-Min Fair Water-Filling** quota solver (`calc_quota` @ +):
///
/// Given a user's `global_limit_bps` ($L$) and active peer demands `[(peer_speed_bps, peer_is_saturated)]`:
/// 1. Maps each peer to its effective demand:
///    $$d_i = \begin{cases} L, & \text{if } \text{is\_saturated}_i \\ \min(s_i, L), & \text{otherwise} \end{cases}$$
///    (breaking closed-loop starvation so throttled peers running at $\ge 90\%$ of a previous small quota
///    claim full fair share!).
/// 2. Sorts $d_{(1)} \le d_{(2)} \le \dots \le d_{(k)}$ ascending.
/// 3. Iteratively freezes unsaturated peers whose demand $d_{(i)} \le \lfloor R / m \rfloor$, subtracting $d_{(i)}$
///    from remaining pool $R$ and decrementing $m$ (initially $k + 1$ including the local scope).
/// 4. Distributes remaining bandwidth equally across all remaining saturated peers (including local),
///    clamping to `[1, global_limit_bps]` so `0` ("unlimited" in GCRA) is never written when $L > 0$.
pub fn calculate_water_fill_quota(global_limit_bps: u64, peer_demands: &[(u64, bool)]) -> u64 {
    if global_limit_bps == 0 {
        return 0;
    }
    if peer_demands.is_empty() {
        return global_limit_bps;
    }

    let mut demands: Vec<u64> = peer_demands
        .iter()
        .map(|&(speed_bps, is_saturated)| {
            if is_saturated {
                global_limit_bps
            } else {
                speed_bps.min(global_limit_bps)
            }
        })
        .collect();
    demands.sort_unstable();

    let mut remaining = global_limit_bps;
    let mut participants = (demands.len() as u64).saturating_add(1);

    for d in demands {
        let fair_share = remaining / participants;
        if d > fair_share {
            return fair_share.max(1).min(global_limit_bps);
        }
        remaining = remaining.saturating_sub(d);
        participants -= 1;
    }

    // All k peers were unsaturated (`participants == 1`); local scope receives all remaining bandwidth.
    (remaining / participants.max(1)).max(1).min(global_limit_bps)
}

#[derive(Clone, Copy, Debug)]
struct ScopeSpeedRecord {
    user_id: u32,
    scope_id: u32, // `0` for remote Redis peers, `>= 1` for local in-process NodeSpeedScopes
    speed_bps: u64,
    is_saturated: bool,
}

#[derive(Clone, Debug)]
struct PeerSnapshot {
    last_seen: Instant,
    /// Sorted by `(user_id, scope_id)` for fast binary search lookup.
    records: Vec<ScopeSpeedRecord>,
}

#[derive(Debug)]
struct UserScopeBuckets {
    udp_bucket: Arc<GcraBucket>,
    tcp_bucket: Arc<GcraBucket>,
    global_limit_bps: AtomicU64,
    quota_in_window: AtomicU64,
}

/// Per-node (`NodeSpec`) speed scope registered with [`RedisSpeedLimiter`].
/// Distinguishes sibling nodes running inside the same `soga` process (`scope_id = 1, 2,...`)
/// so multi-node single-process deployments share global user quotas identically to cross-host peers!
#[derive(Debug)]
pub struct NodeSpeedScope {
    scope_id: u32,
    limiter: Arc<RedisSpeedLimiter>,
    users: DashMap<u32, UserScopeBuckets>,
}

impl NodeSpeedScope {
    pub fn scope_id(&self) -> u32 {
        self.scope_id
    }

    /// Retrieves or lazily allocates the independent `(udp_bucket, tcp_bucket)` pair for `user_id`,
    /// initializing both protocol buckets via live water-filling against current peer state.
    pub fn get_or_create_buckets(
        &self,
        user_id: u32,
        global_limit_bps: u64,
    ) -> (Arc<GcraBucket>, Arc<GcraBucket>) {
        if let Some(existing) = self.users.get(&user_id) {
            let prev_limit = existing
                .global_limit_bps
                .swap(global_limit_bps, Ordering::Relaxed);
            if prev_limit != global_limit_bps {
                let q = self
                    .limiter
                    .compute_quota_for_scope(self.scope_id, user_id, global_limit_bps);
                existing.udp_bucket.set_rate_bps(q);
                existing.tcp_bucket.set_rate_bps(q);
            }
            return (
                Arc::clone(&existing.udp_bucket),
                Arc::clone(&existing.tcp_bucket),
            );
        }

        let initial_quota =
            self.limiter
                .compute_quota_for_scope(self.scope_id, user_id, global_limit_bps);
        let entry = self.users.entry(user_id).or_insert_with(|| UserScopeBuckets {
            udp_bucket: GcraBucket::new_arc(initial_quota, true),
            tcp_bucket: GcraBucket::new_arc(initial_quota, true),
            global_limit_bps: AtomicU64::new(global_limit_bps),
            quota_in_window: AtomicU64::new(initial_quota),
        });
        (
            Arc::clone(&entry.udp_bucket),
            Arc::clone(&entry.tcp_bucket),
        )
    }

    /// Selects the independent TCP (`is_tcp == true`) or UDP (`is_tcp == false`) GCRA bucket for `user_id`.
    #[inline]
    pub fn bucket_for_protocol(
        &self,
        user_id: u32,
        global_limit_bps: u64,
        is_tcp: bool,
    ) -> Arc<GcraBucket> {
        let (udp, tcp) = self.get_or_create_buckets(user_id, global_limit_bps);
        if is_tcp { tcp } else { udp }
    }

    /// Updates cached user `speed_limit_bps` values when a panel user snapshot refreshes.
    pub fn update_user_limit(&self, user_id: u32, global_limit_bps: u64) {
        if let Some(entry) = self.users.get(&user_id) {
            let prev = entry
                .global_limit_bps
                .swap(global_limit_bps, Ordering::Relaxed);
            if prev != global_limit_bps {
                let q = self
                    .limiter
                    .compute_quota_for_scope(self.scope_id, user_id, global_limit_bps);
                entry.udp_bucket.set_rate_bps(q);
                entry.tcp_bucket.set_rate_bps(q);
                entry.quota_in_window.store(q, Ordering::Relaxed);
            }
        }
    }

    fn apply_recomputed_quota(&self, user_id: u32) {
        if let Some(entry) = self.users.get(&user_id) {
            let global_limit = entry.global_limit_bps.load(Ordering::Relaxed);
            let new_quota =
                self.limiter
                    .compute_quota_for_scope(self.scope_id, user_id, global_limit);
            entry.udp_bucket.set_rate_bps(new_quota);
            entry.tcp_bucket.set_rate_bps(new_quota);
            entry.quota_in_window.store(new_quota, Ordering::Relaxed);
        }
    }

    fn apply_recomputed_all(&self) {
        let uids: Vec<u32> = self.users.iter().map(|e| *e.key()).collect();
        for uid in uids {
            self.apply_recomputed_quota(uid);
        }
    }
}

/// v3.1.0 Global Redis Distributed Speed Limiter (`crates/soga-core/src/limit/redis_speed/mod.rs`):
/// - Broadcasts `9 + 8N` byte big-endian frames on `soga_speed_{db}` (isolating Redis DB indices across Pub/Sub).
/// - Tracks both cross-host peers (`peer_instance_id`) and in-process sibling nodes (`NodeSpeedScope`).
/// - Meters directly over the full `sync_interval` window, runs stale peer GC,
///   and maintains a `2.5 * sync_interval` self-echo Pub/Sub watchdog with automatic reconnection.
#[derive(Debug)]
pub struct RedisSpeedLimiter {
    redis: Arc<RedisClient>,
    channel_name: String,
    sync_interval: Duration,
    peer_ttl: Duration,
    watchdog_timeout: Duration,
    instance_id: u64,
    next_scope_id: AtomicU32,
    invalid_msg_warned: AtomicBool,
    scopes: Mutex<Vec<Weak<NodeSpeedScope>>>,
    peers: RwLock<HashMap<u64, PeerSnapshot>>,
}

impl RedisSpeedLimiter {
    pub fn new(conf: &RedisSpeedLimitConf) -> Result<Arc<Self>> {
        let redis = RedisClient::new(&conf.addr, &conf.password, conf.db, conf.tls)?;
        let interval_secs = conf.sync_interval.max(1) as u64;
        let sync_interval = Duration::from_secs(interval_secs);
        // Exact `2.5 * sync_interval` (`5 * 2500ms = 12,500ms = 12.5s` when `sync_interval = 5s`).
        let ttl_ms = interval_secs.saturating_mul(2_500);
        let peer_ttl = Duration::from_millis(ttl_ms);
        let watchdog_timeout = Duration::from_millis(ttl_ms.max(12_500));
        let channel_name = format!("soga_speed_{}", conf.db.max(0));
        let instance_id: u64 = rand::thread_rng().r#gen();

        Ok(Arc::new(Self {
            redis,
            channel_name,
            sync_interval,
            peer_ttl,
            watchdog_timeout,
            instance_id,
            next_scope_id: AtomicU32::new(1),
            invalid_msg_warned: AtomicBool::new(false),
            scopes: Mutex::new(Vec::new()),
            peers: RwLock::new(HashMap::new()),
        }))
    }

    pub fn channel_name(&self) -> &str {
        &self.channel_name
    }

    pub fn instance_id(&self) -> u64 {
        self.instance_id
    }

    pub fn peer_ttl(&self) -> Duration {
        self.peer_ttl
    }

    pub fn watchdog_timeout(&self) -> Duration {
        self.watchdog_timeout
    }

    /// Registers a new per-node [`NodeSpeedScope`] (`scope_id = 1, 2,...`).
    pub fn register_scope(self: &Arc<Self>) -> Arc<NodeSpeedScope> {
        let scope_id = self.next_scope_id.fetch_add(1, Ordering::Relaxed);
        let scope = Arc::new(NodeSpeedScope {
            scope_id,
            limiter: Arc::clone(self),
            users: DashMap::new(),
        });
        let mut guard = self.scopes.lock();
        guard.retain(|w| w.strong_count() > 0);
        guard.push(Arc::downgrade(&scope));
        scope
    }

    fn live_scopes(&self) -> Vec<Arc<NodeSpeedScope>> {
        let mut guard = self.scopes.lock();
        let mut live = Vec::with_capacity(guard.len());
        guard.retain(|w| {
            if let Some(arc) = w.upgrade() {
                live.push(arc);
                true
            } else {
                false
            }
        });
        live
    }

    /// Computes the water-filled local quota (`Bytes/s`) for `(local_scope_id, user_id)` ( +).
    pub fn compute_quota_for_scope(
        &self,
        local_scope_id: u32,
        user_id: u32,
        global_limit_bps: u64,
    ) -> u64 {
        if global_limit_bps == 0 {
            return 0;
        }

        let mut peer_demands: Vec<(u64, bool)> = Vec::new();
        {
            let peers = self.peers.read();
            for snap in peers.values() {
                let idx = snap.records.partition_point(|r| r.user_id < user_id);
                for rec in &snap.records[idx..] {
                    if rec.user_id != user_id {
                        break;
                    }
                    if rec.scope_id != local_scope_id {
                        peer_demands.push((rec.speed_bps, rec.is_saturated));
                    }
                }
            }
        }

        calculate_water_fill_quota(global_limit_bps, &peer_demands)
    }

    /// Ingests a decoded remote peer frame into the peer table and immediately recomputes affected users.
    pub fn ingest_peer_frame(&self, sender_instance_id: u64, entries: &[SpeedFrameEntry], now: Instant) {
        if sender_instance_id == self.instance_id {
            return;
        }

        let mut records: Vec<ScopeSpeedRecord> = entries
            .iter()
            .map(|e| ScopeSpeedRecord {
                user_id: e.user_id,
                scope_id: 0,
                speed_bps: e.speed_bps(),
                is_saturated: e.is_saturated,
            })
            .collect();
        records.sort_by_key(|r| (r.user_id, r.scope_id));

        let mut affected_users: HashSet<u32> = records.iter().map(|r| r.user_id).collect();
        {
            let mut peers = self.peers.write();
            if let Some(prev) = peers.insert(
                sender_instance_id,
                PeerSnapshot {
                    last_seen: now,
                    records,
                },
            ) {
                for old in prev.records {
                    affected_users.insert(old.user_id);
                }
            }
        }

        if !affected_users.is_empty() {
            for scope in self.live_scopes() {
                for &uid in &affected_users {
                    scope.apply_recomputed_quota(uid);
                }
            }
        }
    }

    /// Purges remote peer snapshots older than `peer_ttl` and releases their bandwidth back to active scopes.
    pub fn evict_stale_peers(&self, now: Instant) -> usize {
        let mut affected_users = HashSet::new();
        let mut evicted = 0usize;

        {
            let mut peers = self.peers.write();
            let self_id = self.instance_id;
            let ttl = self.peer_ttl;
            peers.retain(|&inst_id, snap| {
                if inst_id == self_id || now.saturating_duration_since(snap.last_seen) < ttl {
                    true
                } else {
                    evicted += 1;
                    for r in &snap.records {
                        affected_users.insert(r.user_id);
                    }
                    false
                }
            });
        }

        if !affected_users.is_empty() {
            for scope in self.live_scopes() {
                for &uid in &affected_users {
                    scope.apply_recomputed_quota(uid);
                }
            }
        }
        evicted
    }

    /// Collects local throughput across all registered [`NodeSpeedScope`]s over the full `sync_interval` window
    /// , updates the in-process peer table, refreshes local GCRA bucket rates,
    /// and produces the `9 + 8N` binary broadcast frame.
    pub fn collect_and_build_broadcast_frame(&self, dt_secs: f64) -> Vec<u8> {
        let dt = dt_secs.max(0.1);
        let scopes = self.live_scopes();
        let mut local_scope_records: Vec<ScopeSpeedRecord> = Vec::new();
        let mut aggregated_outbound: HashMap<u32, (u64, bool)> = HashMap::new();

        for scope in &scopes {
            let mut idle_remove = Vec::new();

            for entry in scope.users.iter() {
                let uid = *entry.key();
                // Atomic swap directly over the entire sync_interval window ( lines 7533-7575).
                let total_udp = entry.udp_bucket.swap_consumed_bytes();
                let total_tcp = entry.tcp_bucket.swap_consumed_bytes();

                let combined_bps = ((total_udp.saturating_add(total_tcp) as f64) / dt) as u64;
                let max_proto_bytes = total_udp.max(total_tcp);

                if combined_bps == 0
                    && Arc::strong_count(&entry.udp_bucket) <= 1
                    && Arc::strong_count(&entry.tcp_bucket) <= 1
                {
                    idle_remove.push(uid);
                    continue;
                }

                let global_limit = entry.global_limit_bps.load(Ordering::Relaxed);
                let quota = entry.quota_in_window.load(Ordering::Relaxed);
                // `thr = (double)quota_bps * elapsed_secs * 0.9; sat = max(udp, tcp) >= thr`.
                let is_saturated = quota > 0
                    && global_limit > 0
                    && (max_proto_bytes as f64) >= (quota as f64) * dt * 0.9;

                if should_suppress_noise(combined_bps, global_limit, is_saturated) {
                    continue;
                }

                if combined_bps > 0 || is_saturated {
                    local_scope_records.push(ScopeSpeedRecord {
                        user_id: uid,
                        scope_id: scope.scope_id,
                        speed_bps: combined_bps,
                        is_saturated,
                    });

                    let agg = aggregated_outbound.entry(uid).or_insert((0, false));
                    agg.0 = agg.0.saturating_add(combined_bps);
                    agg.1 |= is_saturated;
                }
            }

            for uid in idle_remove {
                scope.users.remove_if(&uid, |_, b| {
                    b.udp_bucket.load_consumed_bytes() == 0
                        && b.tcp_bucket.load_consumed_bytes() == 0
                        && Arc::strong_count(&b.udp_bucket) <= 1
                        && Arc::strong_count(&b.tcp_bucket) <= 1
                });
            }
        }

        local_scope_records.sort_by_key(|r| (r.user_id, r.scope_id));
        {
            let mut peers = self.peers.write();
            peers.insert(
                self.instance_id,
                PeerSnapshot {
                    last_seen: Instant::now(),
                    records: local_scope_records,
                },
            );
        }

        for scope in &scopes {
            scope.apply_recomputed_all();
        }

        let mut frame_entries: Vec<SpeedFrameEntry> = aggregated_outbound
            .into_iter()
            .map(|(uid, (bps, sat))| SpeedFrameEntry::from_bps(uid, bps, sat))
            .collect();
        frame_entries.sort_by_key(|e| e.user_id);

        encode_speed_frame(self.instance_id, &frame_entries)
    }

    async fn run_pubsub_io_loop(
        self: Arc<Self>,
        mut outbound_rx: watch::Receiver<Vec<u8>>,
        cancel: CancellationToken,
    ) {
        let mut first_attempt = true;

        loop {
            if cancel.is_cancelled() {
                break;
            }

            let conn_pair = async {
                let mut pubsub = self.redis.open_pubsub().await?;
                tokio::time::timeout(
                    REDIS_CMD_TIMEOUT,
                    pubsub.subscribe(&self.channel_name),
                )
                .await
                .map_err(|_| anyhow::anyhow!("redis subscribe timeout"))??;
                let pub_conn = self.redis.open_multiplexed().await?;
                Ok::<_, anyhow::Error>((pubsub, pub_conn))
            }
            .await;

            let (mut pubsub, mut pub_conn) = match conn_pair {
                Ok(pair) => {
                    info!("redis speed limit connected");
                    first_attempt = false;
                    pair
                }
                Err(err) => {
                    if first_attempt {
                        info!(
                            "redis speed limit connection failed: {err}, reconnecting in background"
                        );
                        first_attempt = false;
                    } else {
                        error!("redis speed limit reconnect failed: {err}");
                    }
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_secs(5)) => continue,
                    }
                }
            };

            // Publish latest local frame immediately on connect so self-echo watchdog is primed.
            let initial_frame = outbound_rx.borrow_and_update().clone();
            if !initial_frame.is_empty() {
                let _ = tokio::time::timeout(
                    REDIS_CMD_TIMEOUT,
                    redis::cmd("PUBLISH")
                        .arg(&self.channel_name)
                        .arg(initial_frame.as_slice())
                        .query_async::<i64>(&mut pub_conn),
                )
                .await;
            }

            let mut msg_stream = pubsub.on_message();
            let watchdog_sleep = tokio::time::sleep(self.watchdog_timeout);
            tokio::pin!(watchdog_sleep);

            let disconnect_reason: Option<&'static str> = loop {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        return;
                    }
                    _ = &mut watchdog_sleep => {
                        // 12.5-second Self-Echo Watchdog: our own periodic PUBLISH must
                        // echo back through SUBSCRIBE within `watchdog_timeout`; silence indicates dead socket.
                        break Some("no message received");
                    }
                    changed = outbound_rx.changed() => {
                        if changed.is_err() {
                            return;
                        }
                        let payload = outbound_rx.borrow_and_update().clone();
                        let pub_res = tokio::time::timeout(
                            REDIS_CMD_TIMEOUT,
                            redis::cmd("PUBLISH")
                                .arg(&self.channel_name)
                                .arg(payload.as_slice())
                                .query_async::<i64>(&mut pub_conn),
                        )
                        .await;
                        if pub_res.is_err() || matches!(pub_res, Ok(Err(_))) {
                            break Some("publish failed");
                        }
                        // template at (xref)
                        let online_processes = self.peers.read().len();
                        debug!(
                            "redis speed limit publish {} bytes, {} processes online",
                            payload.len(),
                            online_processes
                        );
                    }
                    maybe_msg = msg_stream.next() => {
                        let Some(msg) = maybe_msg else {
                            break Some("pubsub stream closed");
                        };
                        // Reset 12.5s self-echo watchdog on ANY message (including our own `instance_id` echo!).
                        watchdog_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + self.watchdog_timeout);

                        let payload: &[u8] = msg.get_payload_bytes();
                        match decode_speed_frame(payload) {
                            Ok((sender_id, entries)) => {
                                if sender_id != self.instance_id {
                                    self.ingest_peer_frame(sender_id, &entries, Instant::now());
                                }
                            }
                            Err(err) => {
                                // Warn only once (`xchg al, [r12+1ECh]` at)
                                if !self.invalid_msg_warned.swap(true, Ordering::Relaxed) {
                                    warn!("ignore invalid redis speed limit message: {err}");
                                }
                            }
                        }
                    }
                }
            };

            if let Some(reason) = disconnect_reason {
                warn!("redis speed limit pubsub disconnected ({reason}), reconnecting");
            }
            drop(msg_stream);
            drop(pubsub);

            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
        }
    }

    pub fn spawn_background_loops(
        self: &Arc<Self>,
        cancel: CancellationToken,
    ) -> Vec<JoinHandle<()>> {
        let initial_heartbeat = encode_speed_frame(self.instance_id, &[]);
        let (tx, rx) = watch::channel(initial_heartbeat);
        let mut handles = Vec::with_capacity(3);

        // Task A: Publisher ticking directly at `sync_interval` (, no 1s intermediate tick)
        let lim_col = Arc::clone(self);
        let cancel_col = cancel.clone();
        handles.push(tokio::spawn(async move {
            let mut sync_tick = tokio::time::interval(lim_col.sync_interval);
            sync_tick.tick().await;
            let mut last_broadcast = Instant::now();

            loop {
                tokio::select! {
                    _ = cancel_col.cancelled() => break,
                    _ = sync_tick.tick() => {
                        let elapsed = last_broadcast.elapsed();
                        last_broadcast = Instant::now();
                        let frame = lim_col.collect_and_build_broadcast_frame(elapsed.as_secs_f64());
                        let _ = tx.send(frame);
                    }
                }
            }
        }));

        // Task B: Dual-connection Redis Pub/Sub I/O + 12.5s Self-Echo Watchdog
        let lim_io = Arc::clone(self);
        let cancel_io = cancel.clone();
        handles.push(tokio::spawn(async move {
            lim_io.run_pubsub_io_loop(rx, cancel_io).await;
        }));

        // Task C: 1-second stale peer GC
        let lim_gc = Arc::clone(self);
        let cancel_gc = cancel;
        handles.push(tokio::spawn(async move {
            let mut gc_tick = tokio::time::interval(Duration::from_secs(1));
            gc_tick.tick().await;
            loop {
                tokio::select! {
                    _ = cancel_gc.cancelled() => break,
                    _ = gc_tick.tick() => {
                        lim_gc.evict_stale_peers(Instant::now());
                    }
                }
            }
        }));

        handles
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_9_plus_8n_binary_frame_encode_decode_saturation_bit_and_noise_suppression() {
        let inst_id: u64 = 0x0123_4567_89AB_CDEF;
        let entries = vec![
            SpeedFrameEntry::from_bps(1001, 10 * 1024 * 1024, false), // 10 MiB/s unsaturated
            SpeedFrameEntry::from_bps(2002, 45 * 1024 * 1024, true),  // 45 MiB/s saturated
        ];

        let encoded = encode_speed_frame(inst_id, &entries);
        assert_eq!(encoded.len(), 9 + 8 * 2);
        assert_eq!(encoded[0], 0x01);

        let (decoded_id, decoded_entries) = decode_speed_frame(&encoded).unwrap();
        assert_eq!(decoded_id, inst_id);
        assert_eq!(decoded_entries.len(), 2);
        assert_eq!(decoded_entries[0].user_id, 1001);
        assert!(!decoded_entries[0].is_saturated);
        assert_eq!(decoded_entries[0].speed_bps(), 10 * 1024 * 1024);

        assert_eq!(decoded_entries[1].user_id, 2002);
        assert!(decoded_entries[1].is_saturated);
        assert_eq!(decoded_entries[1].speed_bps(), 45 * 1024 * 1024);

        // Exact decoder error order and texts (`..`)
        assert_eq!(decode_speed_frame(&[]).unwrap_err().to_string(), "empty message");
        let mut bad_ver = encoded.clone();
        bad_ver[0] = 0x02;
        assert_eq!(
            decode_speed_frame(&bad_ver).unwrap_err().to_string(),
            "unsupported message version 2"
        );
        assert_eq!(
            decode_speed_frame(&[0x01, 1, 2, 3]).unwrap_err().to_string(),
            "message too short"
        );
        assert_eq!(
            decode_speed_frame(&[0x01, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])
                .unwrap_err()
                .to_string(),
            "invalid message length 12"
        );

        // 90% saturation threshold & 1% noise suppression
        let mib = 1024 * 1024;
        assert!(check_is_saturated(90 * mib, 100 * mib, 100 * mib));
        assert!(!check_is_saturated(89 * mib, 100 * mib, 100 * mib));

        assert!(should_suppress_noise(500 * 1024, 100 * mib, false)); // 0.48% < 1% -> suppressed
        assert!(!should_suppress_noise(2 * mib, 100 * mib, false));   // 2% >= 1% -> published
        assert!(!should_suppress_noise(500 * 1024, 100 * mib, true)); // saturated -> published
    }

    #[test]
    fn test_progressive_max_min_fair_water_filling_multi_peer_mix() {
        let mib = 1024 * 1024u64;
        let global_limit = 100 * mib;

        // 1. No peers -> 100% global limit
        assert_eq!(calculate_water_fill_quota(global_limit, &[]), 100 * mib);

        // 2. Exact doc/03 Section 2.5.3 benchmark:
        //    - Peer 1: 10 MiB/s unsaturated
        //    - Peer 2: 44 MiB/s saturated (previously throttled at 45 MiB/s -> demand promoted to 100 MiB/s!)
        //    - Local Node 3: must receive (100 - 10) / 2 = 45 MiB/s!
        let q_node3 = calculate_water_fill_quota(
            global_limit,
            &[(10 * mib, false), (44 * mib, true)],
        );
        assert_eq!(q_node3, 45 * mib);

        // 3. Multi-level progressive freeze across 4 nodes (3 peers + local):
        //    Global = 100 MiB/s
        //    - Peer A: 5 MiB/s unsaturated (<= 100/4=25 -> freezes at 5; R=95, m=3)
        //    - Peer B: 15 MiB/s unsaturated (<= 95/3=31.66 -> freezes at 15; R=80, m=2)
        //    - Peer C: 38 MiB/s saturated (demand=100 > 80/2=40 -> splits R=80 equally with local -> 40 MiB/s!)
        let q_cascaded = calculate_water_fill_quota(
            global_limit,
            &[(38 * mib, true), (5 * mib, false), (15 * mib, false)],
        );
        assert_eq!(q_cascaded, 40 * mib);

        // 4. All peers unsaturated (10 MiB/s + 20 MiB/s) -> local gets remaining 70 MiB/s!
        let q_all_unsat = calculate_water_fill_quota(
            global_limit,
            &[(10 * mib, false), (20 * mib, false)],
        );
        assert_eq!(q_all_unsat, 70 * mib);
    }

    #[test]
    fn test_in_process_multi_node_scopes_coordinate_via_water_filling() {
        let conf = RedisSpeedLimitConf {
            enable: true,
            addr: "127.0.0.1:6379".to_owned(),
            password: String::new(),
            db: 3,
            tls: false,
            sync_interval: 5,
        };
        let limiter = RedisSpeedLimiter::new(&conf).unwrap();
        assert_eq!(limiter.channel_name(), "soga_speed_3");
        assert_eq!(limiter.watchdog_timeout(), Duration::from_millis(12_500));

        let scope1 = limiter.register_scope();
        let scope2 = limiter.register_scope();
        assert_ne!(scope1.scope_id(), scope2.scope_id());

        let mib = 1024 * 1024u64;
        let (up1, _down1) = scope1.get_or_create_buckets(77, 100 * mib);
        let (up2, _down2) = scope2.get_or_create_buckets(77, 100 * mib);

        // Simulate saturated 5s download on both in-process nodes (95 MiB/s * 5s each)
        up1.add_consumed_bytes(95 * mib * 5);
        up2.add_consumed_bytes(95 * mib * 5);
        let frame = limiter.collect_and_build_broadcast_frame(5.0);
        assert_eq!(frame.len(), 9 + 8); // 1 aggregated user in outbound Redis frame

        // Both in-process nodes must now see each other as saturated peers and split 100 MiB/s -> 50 MiB/s each!
        assert_eq!(up1.rate_bps(), 50 * mib);
        assert_eq!(up2.rate_bps(), 50 * mib);
    }
}
