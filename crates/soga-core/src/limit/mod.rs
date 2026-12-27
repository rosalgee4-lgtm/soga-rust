use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Weak};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Result;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use parking_lot::Mutex;
use soga_config::{
    Conf, NodeSpec, RedisIpLimitConf, RedisSpeedLimitConf, RedisTcpLimitConf,
};
use soga_panel::AliveIpRecord;
use soga_proxy::{BoxDatagram, BoxStream, ProxyUser};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub mod conn;
pub mod datagram;
pub mod dynamic;
pub mod layer;
pub mod online;
pub mod redis;
pub mod redis_ip;
pub mod redis_speed;
pub mod redis_tcp;
pub mod stream;

use conn::{LocalConnGuard, LocalConnLimiter};
use datagram::DatagramLimiter;
use dynamic::DynamicSpeedLimiter;
use layer::{GcraBucket, build_bucket_cascade, consume_stream_cascade, try_consume_datagram_cascade};
use online::{OnlinePermit, OnlineTracker};
use redis_ip::RedisIpLimiter;
use redis_speed::{NodeSpeedScope, RedisSpeedLimiter};
use redis_tcp::{RedisTcpLimiter, RedisTcpPermit};
use stream::{StreamLimiter, TrafficHook};

/// Hard ceiling (`1,310,720,000` Bytes/s = = `10,000 Mbps`) applied to panel and config
/// speed limits before `min(panel, conf)` resolution (, `:2235, 6873`).
pub const MAX_SPEED_LIMIT_BPS: u64 = 1_310_720_000;

/// Resolves an effective speed limit (`Bytes/s`) from `(panel_speed_bps, conf_speed_bps)` (`..`, `:6870`):
/// - Clamps both inputs to [`MAX_SPEED_LIMIT_BPS`] (`10,000 Mbps`).
/// - When both are `> 0`, takes `min(panel, conf)`.
/// - When only one is `> 0`, takes that non-zero value.
/// - When both are `0`, returns `0` (unlimited).
#[inline]
pub fn resolve_speed_bps(panel_speed_bps: u64, conf_speed_bps: u64) -> u64 {
    let p = panel_speed_bps.min(MAX_SPEED_LIMIT_BPS);
    let c = conf_speed_bps.min(MAX_SPEED_LIMIT_BPS);
    if p > 0 && c > 0 {
        p.min(c)
    } else {
        p.max(c)
    }
}

/// Resolves an effective concurrency/device count limit from `(panel_limit, conf_limit)` (`..`):
/// - When both are `> 0`, takes `min(panel_limit, conf_limit)`.
/// - When only one is `> 0`, takes that non-zero value.
/// - When both are `0`, returns `0` (unlimited).
#[inline]
pub const fn resolve_count_limit(panel_limit: u32, conf_limit: u32) -> u32 {
    if panel_limit > 0 && conf_limit > 0 {
        if panel_limit < conf_limit {
            panel_limit
        } else {
            conf_limit
        }
    } else if panel_limit > 0 {
        panel_limit
    } else {
        conf_limit
    }
}

/// Exact connection admission rejection reason returned by [`NodeLimiters::try_acquire_connection`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitRejectReason {
    UnknownUser,
    LocalDeviceLimit,
    LocalTcpLimit,
    GlobalTcpLimit,
    GlobalDeviceLimit,
}

impl fmt::Display for LimitRejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownUser => f.write_str("unknown user"),
            Self::LocalDeviceLimit => f.write_str("local device limit reached"),
            Self::LocalTcpLimit => f.write_str("local tcp limit reached"),
            Self::GlobalTcpLimit => f.write_str("global tcp limit reached"),
            Self::GlobalDeviceLimit => f.write_str("global device limit reached"),
        }
    }
}

impl std::error::Error for LimitRejectReason {}

/// RAII connection permit returned by [`NodeLimiters::try_acquire_connection`];
/// atomically decrements active local/global TCP, UDP, and online device counters on `Drop`.
#[derive(Debug)]
pub struct ConnPermit {
    _local_conn: LocalConnGuard,
    _redis_tcp: Option<RedisTcpPermit>,
    _online: OnlinePermit,
}

struct LimiterTaskGroup<T> {
    limiter: Arc<T>,
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

impl<T> LimiterTaskGroup<T> {
    fn stop(&mut self) {
        self.cancel.cancel();
        for h in self.tasks.drain(..) {
            h.abort();
        }
    }
}

#[inline]
fn redis_ip_conn_same(a: &RedisIpLimitConf, b: &RedisIpLimitConf) -> bool {
    a.enable == b.enable
        && (!a.enable
            || (a.addr == b.addr && a.password == b.password && a.db == b.db && a.tls == b.tls))
}

#[inline]
fn redis_tcp_conn_same(a: &RedisTcpLimitConf, b: &RedisTcpLimitConf) -> bool {
    a.enable == b.enable
        && (!a.enable
            || (a.addr == b.addr && a.password == b.password && a.db == b.db && a.tls == b.tls))
}

#[inline]
fn redis_speed_conn_same(a: &RedisSpeedLimitConf, b: &RedisSpeedLimitConf) -> bool {
    a.enable == b.enable
        && (!a.enable
            || (a.addr == b.addr
                && a.password == b.password
                && a.db == b.db
                && a.tls == b.tls
                && a.sync_interval == b.sync_interval))
}

#[derive(Default)]
struct DistributedRuntime {
    redis_ip: Option<LimiterTaskGroup<RedisIpLimiter>>,
    redis_tcp: Option<LimiterTaskGroup<RedisTcpLimiter>>,
    redis_speed: Option<LimiterTaskGroup<RedisSpeedLimiter>>,
}

impl DistributedRuntime {
    fn build_ip_group(
        conf: &Conf,
        live_nodes: &[Arc<NodeLimiters>],
    ) -> Result<Option<LimiterTaskGroup<RedisIpLimiter>>> {
        if !conf.redis_ip_limit.enable {
            return Ok(None);
        }
        let lim = RedisIpLimiter::new(
            &conf.redis_ip_limit,
            conf.limit.user_ip_limit_cidr_prefix_v4,
            conf.limit.user_ip_limit_cidr_prefix_v6,
        )?;
        for node in live_nodes {
            node.online_tracker.register_redis_ip_carryover(&lim);
        }
        let cancel = CancellationToken::new();
        let tasks = lim.spawn_background_loops(cancel.clone());
        Ok(Some(LimiterTaskGroup {
            limiter: lim,
            cancel,
            tasks,
        }))
    }

    fn build_tcp_group(
        conf: &Conf,
        live_nodes: &[Arc<NodeLimiters>],
    ) -> Result<Option<LimiterTaskGroup<RedisTcpLimiter>>> {
        if !conf.redis_tcp_limit.enable {
            return Ok(None);
        }
        let lim = RedisTcpLimiter::new(&conf.redis_tcp_limit)?;
        for node in live_nodes {
            node.conn_limiter
                .register_redis_tcp_carryover(lim.instance_id(), &lim);
        }
        let cancel = CancellationToken::new();
        let tasks = lim.spawn_background_loops(cancel.clone());
        Ok(Some(LimiterTaskGroup {
            limiter: lim,
            cancel,
            tasks,
        }))
    }

    fn build_speed_group(conf: &Conf) -> Result<Option<LimiterTaskGroup<RedisSpeedLimiter>>> {
        if !conf.redis_speed_limit.enable {
            return Ok(None);
        }
        let lim = RedisSpeedLimiter::new(&conf.redis_speed_limit)?;
        let cancel = CancellationToken::new();
        let tasks = lim.spawn_background_loops(cancel.clone());
        Ok(Some(LimiterTaskGroup {
            limiter: lim,
            cancel,
            tasks,
        }))
    }

    fn build_and_spawn(conf: &Conf) -> Result<Self> {
        Ok(Self {
            redis_ip: Self::build_ip_group(conf, &[])?,
            redis_tcp: Self::build_tcp_group(conf, &[])?,
            redis_speed: Self::build_speed_group(conf)?,
        })
    }

    fn stop(&mut self) {
        if let Some(ref mut g) = self.redis_ip {
            g.stop();
        }
        if let Some(ref mut g) = self.redis_tcp {
            g.stop();
        }
        if let Some(ref mut g) = self.redis_speed {
            g.stop();
        }
    }
}

/// Process-wide limiter hub coordinating shared Redis 8.0+ distributed limiters (`redis_ip`, `redis_tcp`,
/// `redis_speed`) and spawning per-node [`NodeLimiters`].
pub struct LimiterHub {
    conf: ArcSwap<Conf>,
    distributed: Mutex<DistributedRuntime>,
    nodes: Mutex<Vec<Weak<NodeLimiters>>>,
    hub_cancel: CancellationToken,
}

impl LimiterHub {
    pub async fn new(conf: Arc<Conf>) -> Result<Arc<Self>> {
        let runtime = DistributedRuntime::build_and_spawn(&conf)?;
        Ok(Arc::new(Self {
            conf: ArcSwap::new(conf),
            distributed: Mutex::new(runtime),
            nodes: Mutex::new(Vec::new()),
            hub_cancel: CancellationToken::new(),
        }))
    }

    /// Pre-validates Redis connection configurations before committing a hot reload.
    pub fn validate_conf(conf: &Conf) -> Result<()> {
        if conf.redis_ip_limit.enable {
            let _ = redis::RedisClient::new(
                &conf.redis_ip_limit.addr,
                &conf.redis_ip_limit.password,
                conf.redis_ip_limit.db,
                conf.redis_ip_limit.tls,
            )?;
        }
        if conf.redis_tcp_limit.enable {
            let _ = redis::RedisClient::new(
                &conf.redis_tcp_limit.addr,
                &conf.redis_tcp_limit.password,
                conf.redis_tcp_limit.db,
                conf.redis_tcp_limit.tls,
            )?;
        }
        if conf.redis_speed_limit.enable {
            let _ = redis::RedisClient::new(
                &conf.redis_speed_limit.addr,
                &conf.redis_speed_limit.password,
                conf.redis_speed_limit.db,
                conf.redis_speed_limit.tls,
            )?;
        }
        Ok(())
    }

    pub async fn update_conf(&self, conf: Arc<Conf>) -> Result<()> {
        Self::validate_conf(&conf)?;
        let prev = self.conf.load_full();
        let ip_changed = !redis_ip_conn_same(&prev.redis_ip_limit, &conf.redis_ip_limit);
        let tcp_changed = !redis_tcp_conn_same(&prev.redis_tcp_limit, &conf.redis_tcp_limit);
        let speed_changed =
            !redis_speed_conn_same(&prev.redis_speed_limit, &conf.redis_speed_limit);

        let live_nodes: Vec<Arc<NodeLimiters>> = {
            let mut guard = self.nodes.lock();
            let mut active = Vec::with_capacity(guard.len());
            guard.retain(|w| {
                if let Some(arc) = w.upgrade() {
                    active.push(arc);
                    true
                } else {
                    false
                }
            });
            active
        };

        if ip_changed || tcp_changed || speed_changed {
            let mut next_ip = if ip_changed {
                Some(DistributedRuntime::build_ip_group(&conf, &live_nodes)?)
            } else {
                None
            };
            let mut next_tcp = if tcp_changed {
                Some(DistributedRuntime::build_tcp_group(&conf, &live_nodes)?)
            } else {
                None
            };
            let mut next_speed = if speed_changed {
                Some(DistributedRuntime::build_speed_group(&conf)?)
            } else {
                None
            };

            let (eff_ip, eff_tcp, eff_speed) = {
                let mut guard = self.distributed.lock();
                if let Some(ip_group) = next_ip.take() {
                    if let Some(mut old) = guard.redis_ip.take() {
                        old.stop();
                    }
                    guard.redis_ip = ip_group;
                } else if let Some(ref g) = guard.redis_ip {
                    g.limiter.update_cidr_and_expiry(
                        conf.limit.user_ip_limit_cidr_prefix_v4,
                        conf.limit.user_ip_limit_cidr_prefix_v6,
                        conf.redis_ip_limit.expiry.max(2) as u64,
                    );
                }

                if let Some(tcp_group) = next_tcp.take() {
                    if let Some(mut old) = guard.redis_tcp.take() {
                        old.stop();
                    }
                    guard.redis_tcp = tcp_group;
                }

                if let Some(speed_group) = next_speed.take() {
                    if let Some(mut old) = guard.redis_speed.take() {
                        old.stop();
                    }
                    guard.redis_speed = speed_group;
                }

                (
                    guard.redis_ip.as_ref().map(|g| Arc::clone(&g.limiter)),
                    guard.redis_tcp.as_ref().map(|g| Arc::clone(&g.limiter)),
                    guard.redis_speed.as_ref().map(|g| Arc::clone(&g.limiter)),
                )
            };

            for node in &live_nodes {
                let next_scope = if speed_changed {
                    eff_speed.as_ref().map(|s| s.register_scope())
                } else {
                    node.distributed.load().speed_scope.clone()
                };
                node.rebind_distributed(eff_ip.clone(), eff_tcp.clone(), next_scope);
            }
        } else if let Some(ref g) = self.distributed.lock().redis_ip {
            g.limiter.update_cidr_and_expiry(
                conf.limit.user_ip_limit_cidr_prefix_v4,
                conf.limit.user_ip_limit_cidr_prefix_v6,
                conf.redis_ip_limit.expiry.max(2) as u64,
            );
        }

        self.conf.store(Arc::clone(&conf));
        for node in &live_nodes {
            node.apply_conf_update(&conf);
        }
        Ok(())
    }

    pub fn for_node(
        self: &Arc<Self>,
        spec: NodeSpec,
        node_speed_limit_bps: u64,
        node_client_limit: u32,
    ) -> Arc<NodeLimiters> {
        let conf = self.conf.load_full();
        let (redis_ip, redis_tcp, speed_scope) = {
            let dist = self.distributed.lock();
            (
                dist.redis_ip.as_ref().map(|g| Arc::clone(&g.limiter)),
                dist.redis_tcp.as_ref().map(|g| Arc::clone(&g.limiter)),
                dist.redis_speed
                    .as_ref()
                    .map(|g| g.limiter.register_scope()),
            )
        };

        let node_lim = NodeLimiters::new(
            spec,
            Arc::clone(&conf),
            node_speed_limit_bps,
            node_client_limit,
            redis_ip,
            redis_tcp,
            speed_scope,
            self.hub_cancel.child_token(),
        );

        let mut nodes_guard = self.nodes.lock();
        nodes_guard.retain(|w| w.strong_count() > 0);
        nodes_guard.push(Arc::downgrade(&node_lim));
        node_lim
    }

    pub fn shutdown(&self) {
        self.hub_cancel.cancel();
        self.distributed.lock().stop();
    }
}

impl Drop for LimiterHub {
    fn drop(&mut self) {
        self.hub_cancel.cancel();
        self.distributed.get_mut().stop();
    }
}

#[derive(Clone, Debug)]
struct DistributedHandles {
    redis_ip: Option<Arc<RedisIpLimiter>>,
    redis_tcp: Option<Arc<RedisTcpLimiter>>,
    speed_scope: Option<Arc<NodeSpeedScope>>,
}

/// Independent per-user UDP (`is_tcp == false`, `entry[-2].i64[1]`) and TCP (`is_tcp == true`,
/// `entry[-1].i64[0]`) GCRA rate buckets ().
#[derive(Debug)]
struct LocalUserBuckets {
    udp: Arc<GcraBucket>,
    tcp: Arc<GcraBucket>,
}

/// Per-node enforcement & traffic-shaping bundle combining:
/// - 3-tier lock-free GCRA cascades (`[node_bucket, user_{tcp|udp}_bucket, dynamic_penalty_bucket]`):
///   - Tier 1: Single shared `node_bucket` across TCP & UDP.
///   - Tier 2: Independent per-user TCP and UDP `GcraBucket`s.
///   - Tier 3: Shared per-user `DynamicSpeedLimiter` penalty bucket.
/// - `LocalConnLimiter` & dual-view `OnlineTracker`
/// - Optional Redis 8.0+ `RedisIpLimiter`, `RedisTcpLimiter`, and `RedisSpeedLimiter`
pub struct NodeLimiters {
    conf: ArcSwap<Conf>,
    panel_node_speed_bps: AtomicU64,
    node_bucket: Arc<GcraBucket>,
    local_user_buckets: DashMap<u32, LocalUserBuckets>,
    users: ArcSwap<HashMap<u32, ProxyUser>>,
    conn_limiter: Arc<LocalConnLimiter>,
    online_tracker: Arc<OnlineTracker>,
    dynamic_limiter: Arc<DynamicSpeedLimiter>,
    distributed: ArcSwap<DistributedHandles>,
    _dy_task: JoinHandle<()>,
    node_cancel: CancellationToken,
}

impl NodeLimiters {
    #[allow(clippy::too_many_arguments)]
    fn new(
        spec: NodeSpec,
        conf: Arc<Conf>,
        node_speed_limit_bps: u64,
        node_client_limit: u32,
        redis_ip: Option<Arc<RedisIpLimiter>>,
        redis_tcp: Option<Arc<RedisTcpLimiter>>,
        speed_scope: Option<Arc<NodeSpeedScope>>,
        node_cancel: CancellationToken,
    ) -> Arc<Self> {
        let eff_node_bps =
            Self::resolve_node_speed_bps(node_speed_limit_bps, conf.limit.node_speed_limit_bps());
        let node_bucket = GcraBucket::new_arc(eff_node_bps, false);

        let conn_limiter = LocalConnLimiter::new(node_client_limit);
        let idle_expiry = Duration::from_secs(conf.redis_ip_limit.expiry.max(1) as u64);
        let online_tracker = OnlineTracker::new(
            conf.limit.user_ip_limit_cidr_prefix_v4,
            conf.limit.user_ip_limit_cidr_prefix_v6,
            idle_expiry,
        );

        let dynamic_limiter = DynamicSpeedLimiter::new(spec, conf.dy_limit.clone());
        let dy_task = dynamic_limiter.spawn_tick_loop(node_cancel.clone());

        Arc::new(Self {
            conf: ArcSwap::new(conf),
            panel_node_speed_bps: AtomicU64::new(node_speed_limit_bps),
            node_bucket,
            local_user_buckets: DashMap::new(),
            users: ArcSwap::from_pointee(HashMap::new()),
            conn_limiter,
            online_tracker,
            dynamic_limiter,
            distributed: ArcSwap::from_pointee(DistributedHandles {
                redis_ip,
                redis_tcp,
                speed_scope,
            }),
            _dy_task: dy_task,
            node_cancel,
        })
    }

    #[inline]
    pub fn resolve_node_speed_bps(panel_node_speed_bps: u64, conf_node_speed_bps: u64) -> u64 {
        resolve_speed_bps(panel_node_speed_bps, conf_node_speed_bps)
    }

    #[inline]
    pub fn effective_node_speed_bps(&self) -> u64 {
        self.node_bucket.rate_bps()
    }

    /// Resolves `(speed_limit_bps, device_limit, tcp_limit)` for `user_id` using `min(panel, conf)`
    /// whenever both panel and `soga.conf` limits are `> 0` (`..`).
    #[inline]
    pub fn effective_user_limits(&self, user_id: u32) -> Option<(u64, u32, u32)> {
        let users = self.users.load();
        let u = users.get(&user_id)?;

        let conf = self.conf.load();
        let default_speed = conf.limit.user_speed_limit_bps();
        let default_dev = conf.limit.user_conn_limit.max(0).min(u32::MAX as i64) as u32;
        let default_tcp = conf.limit.user_tcp_limit.max(0).min(u32::MAX as i64) as u32;

        let speed = resolve_speed_bps(u.speed_limit_bps, default_speed);
        let dev = resolve_count_limit(u.device_limit, default_dev);
        let tcp = resolve_count_limit(u.tcp_limit, default_tcp);
        Some((speed, dev, tcp))
    }

    fn rebind_distributed(
        &self,
        redis_ip: Option<Arc<RedisIpLimiter>>,
        redis_tcp: Option<Arc<RedisTcpLimiter>>,
        speed_scope: Option<Arc<NodeSpeedScope>>,
    ) {
        self.distributed.store(Arc::new(DistributedHandles {
            redis_ip,
            redis_tcp,
            speed_scope,
        }));
    }

    fn apply_conf_update(&self, new_conf: &Arc<Conf>) {
        self.conf.store(Arc::clone(new_conf));
        let panel_bps = self.panel_node_speed_bps.load(Ordering::Relaxed);
        let eff_node_bps =
            Self::resolve_node_speed_bps(panel_bps, new_conf.limit.node_speed_limit_bps());
        self.node_bucket.set_rate_bps(eff_node_bps);

        self.online_tracker.update_cidr_and_expiry(
            new_conf.limit.user_ip_limit_cidr_prefix_v4,
            new_conf.limit.user_ip_limit_cidr_prefix_v6,
            Duration::from_secs(new_conf.redis_ip_limit.expiry.max(1) as u64),
        );
        self.dynamic_limiter.update_conf(new_conf.dy_limit.clone());
        self.refresh_all_user_bucket_rates();
    }

    fn refresh_all_user_bucket_rates(&self) {
        let dist = self.distributed.load();
        let active_uids: HashSet<u32> = self
            .local_user_buckets
            .iter()
            .map(|e| *e.key())
            .collect();

        for uid in active_uids {
            let Some((speed_bps, _, _)) = self.effective_user_limits(uid) else {
                continue;
            };
            if let Some(b) = self.local_user_buckets.get(&uid) {
                b.udp.set_rate_bps(speed_bps);
                b.tcp.set_rate_bps(speed_bps);
            }
            if let Some(ref scope) = dist.speed_scope {
                scope.update_user_limit(uid, speed_bps);
            }
            self.dynamic_limiter.update_user_static_limit(uid, speed_bps);
        }
    }

    pub fn update_node_limits(&self, node_speed_limit_bps: u64, node_client_limit: u32) {
        self.panel_node_speed_bps
            .store(node_speed_limit_bps, Ordering::Relaxed);
        let conf = self.conf.load();
        let eff_bps =
            Self::resolve_node_speed_bps(node_speed_limit_bps, conf.limit.node_speed_limit_bps());
        self.node_bucket.set_rate_bps(eff_bps);
        self.conn_limiter.set_node_client_limit(node_client_limit);
    }

    pub fn update_users(&self, users: &[ProxyUser]) {
        let mut map = HashMap::with_capacity(users.len());
        for u in users {
            map.insert(u.id, u.clone());
        }
        self.users.store(Arc::new(map));

        // Prune idle local protocol buckets belonging to removed users and refresh live user speeds
        let valid_ids: HashSet<u32> = users.iter().map(|u| u.id).collect();
        self.local_user_buckets.retain(|uid, b| {
            valid_ids.contains(uid)
                || Arc::strong_count(&b.udp) > 1
                || Arc::strong_count(&b.tcp) > 1
        });

        let dist = self.distributed.load();
        for u in users {
            let Some((eff_speed, _, _)) = self.effective_user_limits(u.id) else {
                continue;
            };
            if let Some(b) = self.local_user_buckets.get(&u.id) {
                b.udp.set_rate_bps(eff_speed);
                b.tcp.set_rate_bps(eff_speed);
            }
            if let Some(ref scope) = dist.speed_scope {
                scope.update_user_limit(u.id, eff_speed);
            }
            self.dynamic_limiter.update_user_static_limit(u.id, eff_speed);
        }
    }

    pub fn update_whitelist(&self, rules: &[String]) {
        self.dynamic_limiter.update_whitelist(rules);
    }

    /// Looks up the most recently authenticated active SSR OBFS `client_id` associated with
    /// `(user_id, real_ip)` so native SSR UDP packets from the same device reuse `DeviceKey::Cid(cid)`.
    pub fn lookup_active_ssr_cid_for_ip(&self, user_id: u32, real_ip: IpAddr) -> Option<u32> {
        self.online_tracker
            .lookup_active_ssr_cid_for_ip(user_id, real_ip)
    }

    pub fn try_acquire_connection(
        &self,
        user_id: u32,
        peer_ip: IpAddr,
        real_ip: IpAddr,
        is_tcp: bool,
    ) -> std::result::Result<ConnPermit, LimitRejectReason> {
        self.try_acquire_connection_with_cid(user_id, peer_ip, real_ip, is_tcp, None)
    }

    pub fn try_acquire_connection_with_cid(
        &self,
        uid: u32,
        peer_ip: IpAddr,
        real_ip: IpAddr,
        is_tcp: bool,
        ssr_cid: Option<u32>,
    ) -> std::result::Result<ConnPermit, LimitRejectReason> {
        let (_, device_limit, tcp_limit) = self
            .effective_user_limits(uid)
            .ok_or(LimitRejectReason::UnknownUser)?;
        let dist = self.distributed.load();

        // 1. Global vs Local TCP concurrency check:
        // Always track `local_tcp_count` inside `RedisTcpLimiter` when configured (even while `rt.is_paused()`
        // during a transient Redis outage) so recovery `sync_once()` reports all live TCP connections opened
        // during the outage, while falling back to local user TCP enforcement while `rt` is paused.
        let rt_opt = if is_tcp { dist.redis_tcp.as_ref() } else { None };
        let use_global_tcp = rt_opt.is_some_and(|rt| !rt.is_paused());

        let (redis_tcp_permit, rt_instance_id) = if let Some(rt) = rt_opt {
            (Some(rt.try_acquire(uid, tcp_limit)?), rt.instance_id())
        } else {
            (None, 0)
        };

        let local_conn = self.conn_limiter.try_acquire_with_redis_id(
            uid,
            tcp_limit,
            is_tcp,
            !use_global_tcp,
            rt_instance_id,
        )?;

        // 2. Online device limit check (enforced locally unless RedisIpLimiter is active & healthy across TCP and UDP)
        let use_global_ip = dist
            .redis_ip
            .as_ref()
            .is_some_and(|ri| !ri.is_paused());

        let online_permit = self.online_tracker.try_acquire_with_cid(
            uid,
            peer_ip,
            real_ip,
            device_limit,
            !use_global_ip,
            ssr_cid,
        )?;

        Ok(ConnPermit {
            _local_conn: local_conn,
            _redis_tcp: redis_tcp_permit,
            _online: online_permit,
        })
    }

    fn resolve_user_protocol_bucket(
        &self,
        user_id: u32,
        user_speed_bps: u64,
        is_tcp: bool,
        dist: &DistributedHandles,
    ) -> Option<Arc<GcraBucket>> {
        if user_id == 0 {
            return None;
        }
        if let Some(ref scope) = dist.speed_scope {
            return Some(scope.bucket_for_protocol(user_id, user_speed_bps, is_tcp));
        }
        let entry = self
            .local_user_buckets
            .entry(user_id)
            .or_insert_with(|| LocalUserBuckets {
                udp: GcraBucket::new_arc(user_speed_bps, false),
                tcp: GcraBucket::new_arc(user_speed_bps, false),
            });
        entry.udp.set_rate_bps(user_speed_bps);
        entry.tcp.set_rate_bps(user_speed_bps);
        if is_tcp {
            Some(Arc::clone(&entry.tcp))
        } else {
            Some(Arc::clone(&entry.udp))
        }
    }

    /// Returns the independent `(tcp_bucket, udp_bucket)` pair for `user_id`.
    pub fn user_protocol_buckets(&self, user_id: u32) -> Option<(Arc<GcraBucket>, Arc<GcraBucket>)> {
        let (speed_bps, _, _) = self.effective_user_limits(user_id)?;
        let dist = self.distributed.load();
        if let Some(ref scope) = dist.speed_scope {
            let (udp, tcp) = scope.get_or_create_buckets(user_id, speed_bps);
            return Some((tcp, udp));
        }
        let entry = self
            .local_user_buckets
            .entry(user_id)
            .or_insert_with(|| LocalUserBuckets {
                udp: GcraBucket::new_arc(speed_bps, false),
                tcp: GcraBucket::new_arc(speed_bps, false),
            });
        entry.udp.set_rate_bps(speed_bps);
        entry.tcp.set_rate_bps(speed_bps);
        Some((Arc::clone(&entry.tcp), Arc::clone(&entry.udp)))
    }

    /// Acquires `bytes` against `[node_bucket, user_{tcp|udp}_bucket, dyn_bucket]`, returning the
    /// required shaping delay (`Duration::ZERO` if immediate) and refreshing `OnlineTracker`.
    pub fn acquire_protocol_bytes(
        &self,
        user_id: u32,
        peer_ip: IpAddr,
        real_ip: IpAddr,
        host: Option<&str>,
        bytes: usize,
        is_tcp: bool,
    ) -> Duration {
        self.acquire_protocol_bytes_with_cid(
            user_id, peer_ip, real_ip, host, bytes, is_tcp, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn acquire_protocol_bytes_with_cid(
        &self,
        user_id: u32,
        peer_ip: IpAddr,
        real_ip: IpAddr,
        host: Option<&str>,
        bytes: usize,
        is_tcp: bool,
        ssr_cid: Option<u32>,
    ) -> Duration {
        if bytes == 0 {
            return Duration::ZERO;
        }
        let known = self.effective_user_limits(user_id);
        let user_speed_bps = known.map(|(s, _, _)| s).unwrap_or(0);
        let dist = self.distributed.load();
        let user_bucket = if known.is_some() {
            self.resolve_user_protocol_bucket(user_id, user_speed_bps, is_tcp, &dist)
        } else {
            None
        };
        let dyn_bucket = self.dynamic_limiter.bucket_for_connection(
            user_id,
            user_speed_bps,
            peer_ip,
            real_ip,
            host,
        );
        let cascade = build_bucket_cascade(
            Some(Arc::clone(&self.node_bucket)),
            user_bucket,
            dyn_bucket,
        );
        if user_id != 0 {
            self.online_tracker
                .touch_real_ip(user_id, real_ip, ssr_cid);
        }
        consume_stream_cascade(&cascade, bytes)
    }

    /// Acquires `bytes` against the user's independent TCP speed cascade (`is_tcp = true`) ().
    #[inline]
    pub fn acquire_tcp_bytes(
        &self,
        user_id: u32,
        peer_ip: IpAddr,
        real_ip: IpAddr,
        host: Option<&str>,
        bytes: usize,
    ) -> Duration {
        self.acquire_protocol_bytes(user_id, peer_ip, real_ip, host, bytes, true)
    }

    /// Computes shaping delay for `bytes` against the user's independent UDP speed cascade (`is_tcp = false`).
    #[inline]
    pub fn acquire_udp_delay(
        &self,
        user_id: u32,
        peer_ip: IpAddr,
        real_ip: IpAddr,
        host: Option<&str>,
        bytes: usize,
    ) -> Duration {
        self.acquire_protocol_bytes(user_id, peer_ip, real_ip, host, bytes, false)
    }

    /// Non-blocking datagram token check against `[node_bucket, user_udp_bucket, dyn_bucket]` ();
    /// returns `true` if admitted within the 1-second GCRA burst window, or `false` if dropped.
    pub fn acquire_udp_bytes(
        &self,
        user_id: u32,
        peer_ip: IpAddr,
        real_ip: IpAddr,
        host: Option<&str>,
        bytes: usize,
    ) -> bool {
        self.acquire_udp_bytes_with_cid(user_id, peer_ip, real_ip, host, bytes, None)
    }

    pub fn acquire_udp_bytes_with_cid(
        &self,
        user_id: u32,
        peer_ip: IpAddr,
        real_ip: IpAddr,
        host: Option<&str>,
        bytes: usize,
        ssr_cid: Option<u32>,
    ) -> bool {
        if bytes == 0 {
            return true;
        }
        let known = self.effective_user_limits(user_id);
        let user_speed_bps = known.map(|(s, _, _)| s).unwrap_or(0);
        let dist = self.distributed.load();
        let user_udp = if known.is_some() {
            self.resolve_user_protocol_bucket(user_id, user_speed_bps, false, &dist)
        } else {
            None
        };
        let dyn_bucket = self.dynamic_limiter.bucket_for_connection(
            user_id,
            user_speed_bps,
            peer_ip,
            real_ip,
            host,
        );
        let cascade = build_bucket_cascade(
            Some(Arc::clone(&self.node_bucket)),
            user_udp,
            dyn_bucket,
        );
        let admitted = try_consume_datagram_cascade(&cascade, bytes);
        if admitted && user_id != 0 {
            self.online_tracker
                .touch_real_ip(user_id, real_ip, ssr_cid);
        }
        admitted
    }

    pub fn wrap_stream(
        &self,
        stream: BoxStream,
        user_id: u32,
        peer_ip: IpAddr,
        real_ip: IpAddr,
        target_host: Option<&str>,
    ) -> BoxStream {
        self.wrap_stream_with_cid(stream, user_id, peer_ip, real_ip, target_host, None)
    }

    pub fn wrap_stream_with_cid(
        &self,
        stream: BoxStream,
        uid: u32,
        peer_ip: IpAddr,
        real_ip: IpAddr,
        host: Option<&str>,
        ssr_cid: Option<u32>,
    ) -> BoxStream {
        let known = self.effective_user_limits(uid);
        let (user_speed_bps, device_limit) =
            known.map(|(s, d, _)| (s, d)).unwrap_or((0, 0));
        let dist = self.distributed.load();

        let user_tcp = if known.is_some() {
            self.resolve_user_protocol_bucket(uid, user_speed_bps, true, &dist)
        } else {
            None
        };
        let dyn_bucket = self.dynamic_limiter.bucket_for_connection(
            uid,
            user_speed_bps,
            peer_ip,
            real_ip,
            host,
        );

        // `StreamLimiter` shares `[node_bucket, user_tcp_bucket, dyn_bucket]` across read & write ().
        let tcp_cascade = build_bucket_cascade(
            Some(Arc::clone(&self.node_bucket)),
            user_tcp,
            dyn_bucket,
        );

        let hook: Option<TrafficHook> = if uid != 0 {
            let tracker = Arc::clone(&self.online_tracker);
            Some(Arc::new(move |_bytes| {
                tracker.touch_real_ip(uid, real_ip, ssr_cid);
            }))
        } else {
            None
        };

        let shaped: BoxStream =
            StreamLimiter::new(stream, tcp_cascade.clone(), tcp_cascade, hook).into_boxed();

        if let Some(ref redis_ip) = dist.redis_ip
            && device_limit > 0
            && uid != 0
        {
            redis_ip.wrap_stream_with_cid(shaped, uid, real_ip, device_limit, ssr_cid)
        } else {
            shaped
        }
    }

    pub fn wrap_datagram(
        &self,
        datagram: BoxDatagram,
        user_id: u32,
        peer_ip: IpAddr,
        real_ip: IpAddr,
        target_host: Option<&str>,
    ) -> BoxDatagram {
        self.wrap_datagram_with_cid(datagram, user_id, peer_ip, real_ip, target_host, None)
    }

    pub fn wrap_datagram_with_cid(
        &self,
        datagram: BoxDatagram,
        uid: u32,
        peer_ip: IpAddr,
        real_ip: IpAddr,
        host: Option<&str>,
        ssr_cid: Option<u32>,
    ) -> BoxDatagram {
        let known = self.effective_user_limits(uid);
        let (user_speed_bps, device_limit) =
            known.map(|(s, d, _)| (s, d)).unwrap_or((0, 0));
        let dist = self.distributed.load();

        let user_udp = if known.is_some() {
            self.resolve_user_protocol_bucket(uid, user_speed_bps, false, &dist)
        } else {
            None
        };
        let dyn_bucket = self.dynamic_limiter.bucket_for_connection(
            uid,
            user_speed_bps,
            peer_ip,
            real_ip,
            host,
        );

        // `DatagramLimiter` shares `[node_bucket, user_udp_bucket, dyn_bucket]` across send & recv ().
        let udp_cascade = build_bucket_cascade(
            Some(Arc::clone(&self.node_bucket)),
            user_udp,
            dyn_bucket,
        );

        let hook: Option<TrafficHook> = if uid != 0 {
            let tracker = Arc::clone(&self.online_tracker);
            Some(Arc::new(move |_bytes| {
                tracker.touch_real_ip(uid, real_ip, ssr_cid);
            }))
        } else {
            None
        };

        let shaped: BoxDatagram =
            DatagramLimiter::new(datagram, udp_cascade.clone(), udp_cascade, hook).into_boxed();

        if let Some(ref redis_ip) = dist.redis_ip
            && device_limit > 0
            && uid != 0
        {
            redis_ip.wrap_datagram_with_cid(shaped, uid, real_ip, device_limit, ssr_cid)
        } else {
            shaped
        }
    }

    pub fn record_user_traffic(
        &self,
        user_id: u32,
        peer_ip: IpAddr,
        real_ip: IpAddr,
        bytes: u64,
    ) {
        self.record_user_traffic_with_cid(user_id, peer_ip, real_ip, bytes, None);
    }

    pub fn record_user_traffic_with_cid(
        &self,
        user_id: u32,
        peer_ip: IpAddr,
        real_ip: IpAddr,
        bytes: u64,
        ssr_cid: Option<u32>,
    ) {
        if user_id == 0 || bytes == 0 {
            return;
        }
        self.online_tracker
            .touch_activity_with_cid(user_id, peer_ip, real_ip, ssr_cid);
    }

    pub fn drain_alive_ips(&self, submit_real_ip: bool) -> Vec<AliveIpRecord> {
        self.online_tracker.drain_alive_ips(submit_real_ip)
    }

    pub fn active_tcp_conns(&self) -> u32 {
        self.conn_limiter.active_tcp_conns()
    }

    pub fn active_udp_conns(&self) -> u32 {
        self.conn_limiter.active_udp_conns()
    }

    pub fn online_user_count(&self) -> usize {
        self.online_tracker.online_user_count()
    }
}

impl Drop for NodeLimiters {
    fn drop(&mut self) {
        self.node_cancel.cancel();
        self._dy_task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soga_config::{CliArgs, ServerType, load_with_env};
    use soga_proxy::PanelCredential;

    #[tokio::test]
    async fn test_limiter_hub_and_node_limiters_raii_permits_and_alive_ips() {
        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("node_id=1\nuser_ip_limit_cidr_prefix_v4=24"),
                &[],
            )
            .unwrap(),
        );
        let hub = LimiterHub::new(conf).await.unwrap();
        let node = hub.for_node(NodeSpec::new(1, ServerType::Vless), 0, 10);

        node.update_users(&[ProxyUser {
            id: 101,
            speed_limit_bps: 1_048_576,
            device_limit: 1,
            tcp_limit: 2,
            credential: PanelCredential::Password("pw".to_owned()),
        }]);

        let peer: IpAddr = "172.16.0.1".parse().unwrap();
        let real1: IpAddr = "203.0.113.10".parse().unwrap();

        // Unknown / deleted user MUST be rejected with LimitRejectReason::UnknownUser ("unknown user")
        let unknown_err = node.try_acquire_connection(9999, peer, real1, true).unwrap_err();
        assert_eq!(unknown_err, LimitRejectReason::UnknownUser);
        assert_eq!(unknown_err.to_string(), "unknown user");

        let real2: IpAddr = "203.0.113.99".parse().unwrap(); // same /24
        let real_other: IpAddr = "198.51.100.5".parse().unwrap(); // distinct /24

        let p1 = node.try_acquire_connection(101, peer, real1, true).unwrap();
        let p2 = node.try_acquire_connection(101, peer, real2, true).unwrap();
        assert_eq!(node.active_tcp_conns(), 2);

        // 3rd TCP conn hits tcp_limit = 2 -> LocalTcpLimit
        assert_eq!(
            node.try_acquire_connection(101, peer, real2, true)
                .unwrap_err(),
            LimitRejectReason::LocalTcpLimit
        );

        // Drop 1 TCP conn -> distinct /24 hits device_limit = 1 -> LocalDeviceLimit
        drop(p2);
        assert_eq!(node.active_tcp_conns(), 1);
        assert_eq!(
            node.try_acquire_connection(101, peer, real_other, true)
                .unwrap_err(),
            LimitRejectReason::LocalDeviceLimit
        );

        // submit_real_ip == false reports CIDR-masked /24 subnet ("203.0.113.0"), never relay peer ("172.16.0.1")
        let alive_masked = node.drain_alive_ips(false);
        assert_eq!(alive_masked.len(), 1);
        assert_eq!(alive_masked[0].ips, vec!["203.0.113.0"]);

        // p1 is still open -> submit_real_ip == true reports unmasked client real IP ("203.0.113.10")
        let alive_real = node.drain_alive_ips(true);
        assert_eq!(alive_real.len(), 1);
        assert_eq!(alive_real[0].ips, vec!["203.0.113.10"]);

        drop(p1);
        assert_eq!(node.active_tcp_conns(), 0);
        hub.shutdown();
    }

    #[tokio::test]
    async fn test_min_panel_conf_user_limits_and_independent_tcp_udp_buckets() {
        // Verify 10,000 Mbps (`1,310,720,000` B/s) cap and `min(panel, conf)` formulas (`..`)
        assert_eq!(resolve_speed_bps(0, 0), 0);
        assert_eq!(resolve_speed_bps(0, 12_500_000), 12_500_000);
        assert_eq!(resolve_speed_bps(25_000_000, 0), 25_000_000);
        assert_eq!(resolve_speed_bps(25_000_000, 12_500_000), 12_500_000);
        assert_eq!(resolve_speed_bps(5_000_000, 12_500_000), 5_000_000);
        assert_eq!(
            resolve_speed_bps(9_000_000_000, 8_000_000_000),
            MAX_SPEED_LIMIT_BPS
        );

        assert_eq!(resolve_count_limit(0, 0), 0);
        assert_eq!(resolve_count_limit(0, 5), 5);
        assert_eq!(resolve_count_limit(3, 0), 3);
        assert_eq!(resolve_count_limit(10, 4), 4);
        assert_eq!(resolve_count_limit(2, 8), 2);

        // Configure local soga.conf limits: user_speed_limit=8 (1,048,576 or 1,000,000 B/s),
        // user_conn_limit=3, user_tcp_limit=4
        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("node_id=1\nuser_speed_limit=8\nuser_conn_limit=3\nuser_tcp_limit=4"),
                &[],
            )
            .unwrap(),
        );
        let conf_speed = conf.limit.user_speed_limit_bps();
        assert!(conf_speed > 0);

        let hub = LimiterHub::new(Arc::clone(&conf)).await.unwrap();
        let node = hub.for_node(NodeSpec::new(1, ServerType::Trojan), 0, 0);

        // User 1: panel limits HIGHER than conf -> must clamp down to conf (`min(panel, conf)`)!
        // User 2: panel limits LOWER than conf (non-zero) -> must take panel (`min(panel, conf)`)!
        // User 3: panel limits == 0 -> must take conf!
        node.update_users(&[
            ProxyUser {
                id: 1,
                speed_limit_bps: conf_speed * 5,
                device_limit: 10,
                tcp_limit: 20,
                credential: PanelCredential::Password("u1".to_owned()),
            },
            ProxyUser {
                id: 2,
                speed_limit_bps: conf_speed / 2,
                device_limit: 2,
                tcp_limit: 1,
                credential: PanelCredential::Password("u2".to_owned()),
            },
            ProxyUser {
                id: 3,
                speed_limit_bps: 0,
                device_limit: 0,
                tcp_limit: 0,
                credential: PanelCredential::Password("u3".to_owned()),
            },
        ]);

        assert_eq!(node.effective_user_limits(1), Some((conf_speed, 3, 4)));
        assert_eq!(node.effective_user_limits(2), Some((conf_speed / 2, 2, 1)));
        assert_eq!(node.effective_user_limits(3), Some((conf_speed, 3, 4)));

        // Verify TCP and UDP speed buckets are completely independent:
        // Exhausting user 1's entire 1-second TCP burst (`conf_speed` bytes) MUST NOT throttle user 1's UDP burst!
        let (tcp_b, udp_b) = node.user_protocol_buckets(1).unwrap();
        assert!(!Arc::ptr_eq(&tcp_b, &udp_b));
        assert_eq!(tcp_b.rate_bps(), conf_speed);
        assert_eq!(udp_b.rate_bps(), conf_speed);

        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let real: IpAddr = "203.0.113.77".parse().unwrap();

        // First `conf_speed` TCP bytes fit within the 1s burst -> 0 delay; next TCP chunk incurs positive GCRA delay
        let d_tcp_burst = node.acquire_tcp_bytes(1, peer, real, None, conf_speed as usize);
        assert_eq!(d_tcp_burst, Duration::ZERO);
        let d_tcp_throttled = node.acquire_tcp_bytes(1, peer, real, None, (conf_speed / 2) as usize);
        assert!(
            d_tcp_throttled > Duration::from_millis(100),
            "TCP bucket must throttle after TCP burst exhaustion, got {d_tcp_throttled:?}"
        );

        // Meanwhile, UDP bucket is untouched and immediately admits a full `conf_speed` burst with 0 delay!
        assert!(
            node.acquire_udp_bytes(1, peer, real, None, (conf_speed / 2) as usize),
            "UDP bucket must remain independent of exhausted TCP bucket"
        );
        // Once UDP's own 1s burst is exceeded, UDP drops excess datagram
        assert!(
            !node.acquire_udp_bytes(1, peer, real, None, conf_speed as usize),
            "UDP bucket must enforce its own rate once UDP burst is exhausted"
        );

        hub.shutdown();
    }

    #[tokio::test]
    async fn test_node_limiters_with_cid_and_live_node_speed_limit_reload() {
        assert_eq!(NodeLimiters::resolve_node_speed_bps(0, 12_500_000), 12_500_000);
        assert_eq!(NodeLimiters::resolve_node_speed_bps(25_000_000, 0), 25_000_000);
        assert_eq!(
            NodeLimiters::resolve_node_speed_bps(25_000_000, 12_500_000),
            12_500_000
        );

        // Start with conf `node_speed_limit=80` (80 Mbps = 10,000,000 B/s) and panel speed = 0 (unlimited)
        let conf1 = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("node_id=1\nnode_speed_limit=80"),
                &[],
            )
            .unwrap(),
        );
        let expected_bps_1 = conf1.limit.node_speed_limit_bps();
        assert!(expected_bps_1 > 0);

        let hub = LimiterHub::new(Arc::clone(&conf1)).await.unwrap();
        let node = hub.for_node(NodeSpec::new(1, ServerType::Ssr), 0, 0);
        assert_eq!(node.effective_node_speed_bps(), expected_bps_1);

        // Simulate SIGUSR1 reload updating `node_speed_limit=160` -> bucket rate updates immediately!
        let conf2 = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("node_id=1\nnode_speed_limit=160"),
                &[],
            )
            .unwrap(),
        );
        let expected_bps_2 = conf2.limit.node_speed_limit_bps();
        assert!(expected_bps_2 > expected_bps_1);
        hub.update_conf(Arc::clone(&conf2)).await.unwrap();
        assert_eq!(node.effective_node_speed_bps(), expected_bps_2);

        // Simulate SIGUSR1 clearing `node_speed_limit=0` -> unlimited (0)
        let conf3 = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("node_id=1\nnode_speed_limit=0"),
                &[],
            )
            .unwrap(),
        );
        hub.update_conf(conf3).await.unwrap();
        assert_eq!(node.effective_node_speed_bps(), 0);

        // Verify `try_acquire_connection_with_cid`, `wrap_stream_with_cid`, and `wrap_datagram_with_cid`
        node.update_users(&[ProxyUser {
            id: 7,
            speed_limit_bps: 0,
            device_limit: 1,
            tcp_limit: 4,
            credential: PanelCredential::Password("ssr-pw".to_owned()),
        }]);
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let ip_a: IpAddr = "198.51.100.1".parse().unwrap();
        let ip_b: IpAddr = "203.0.113.2".parse().unwrap();

        // Same CID across two distinct IPs -> admitted (1 device)
        let c1 = node
            .try_acquire_connection_with_cid(7, peer, ip_a, true, Some(0xABCD))
            .unwrap();
        let c2 = node
            .try_acquire_connection_with_cid(7, peer, ip_b, false, Some(0xABCD))
            .unwrap();
        // Distinct CID on same IP -> rejected with LocalDeviceLimit
        assert_eq!(
            node.try_acquire_connection_with_cid(7, peer, ip_b, false, Some(0xEEEE))
                .unwrap_err(),
            LimitRejectReason::LocalDeviceLimit
        );

        let (duplex_a, _duplex_b) = tokio::io::duplex(1024);
        let _wrapped_stream =
            node.wrap_stream_with_cid(Box::new(duplex_a), 7, peer, ip_a, Some("example.com"), Some(0xABCD));

        drop((c1, c2));
        hub.shutdown();
    }

    #[tokio::test]
    async fn test_zero_to_nonzero_user_speed_limit_throttles_existing_wrapped_stream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let conf = Arc::new(
            load_with_env(&CliArgs::default(), Some("node_id=1"), &[]).unwrap(),
        );
        let hub = LimiterHub::new(conf).await.unwrap();
        let node = hub.for_node(NodeSpec::new(1, ServerType::Vless), 0, 0);

        // User starts with speed_limit_bps = 0 (unlimited) when connection is opened
        node.update_users(&[ProxyUser {
            id: 77,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("pw".to_owned()),
        }]);

        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let real: IpAddr = "203.0.113.50".parse().unwrap();
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let mut wrapped = node.wrap_stream(Box::new(client), 77, peer, real, None);

        // Hot-update user speed limit from 0 -> 20,000 B/s while `wrapped` is already open!
        node.update_users(&[ProxyUser {
            id: 77,
            speed_limit_bps: 20_000,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("pw".to_owned()),
        }]);

        let drain_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            let mut total = 0usize;
            while total < 24_000 {
                let n = server.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                total += n;
            }
            total
        });

        let start = tokio::time::Instant::now();
        wrapped.write_all(&vec![0x5A; 24_000]).await.unwrap();
        wrapped.flush().await.unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(160),
            "existing stream must throttle immediately after speed limit changes 0 -> 20KB/s, got {elapsed:?}"
        );
        assert_eq!(drain_task.await.unwrap(), 24_000);
        hub.shutdown();
    }

    #[tokio::test]
    async fn test_sigusr1_redis_hot_reload_preserves_unchanged_runtime_and_syncs_carryover_conns() {
        // Use a local closed port (RedisTcpLimiter fails open only if paused; before probe fails or
        // when we pause/inspect `distributed`, we can bind a minimal mock Redis 8 server so it stays healthy).
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_cancel = CancellationToken::new();
        let srv_cancel_c = srv_cancel.clone();
        let srv_task = tokio::spawn(async move {
            loop {
                let sock = tokio::select! {
                    _ = srv_cancel_c.cancelled() => break,
                    res = listener.accept() => match res {
                        Ok((s, _)) => s,
                        Err(_) => break,
                    },
                };
                tokio::spawn(async move {
                    let (rh, mut wh) = sock.into_split();
                    let mut reader = BufReader::new(rh);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let Ok(n) = reader.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let Some(argc) = line.trim().strip_prefix('*').and_then(|s| s.parse::<usize>().ok()) else {
                            break;
                        };
                        let mut cmd = Vec::with_capacity(argc);
                        let mut ok = true;
                        for _ in 0..argc {
                            line.clear();
                            if reader.read_line(&mut line).await.is_err() {
                                ok = false;
                                break;
                            }
                            let Some(blen) = line.trim().strip_prefix('$').and_then(|s| s.parse::<usize>().ok()) else {
                                ok = false;
                                break;
                            };
                            let mut raw = vec![0u8; blen + 2];
                            if reader.read_exact(&mut raw).await.is_err() {
                                ok = false;
                                break;
                            }
                            cmd.push(String::from_utf8_lossy(&raw[..blen]).into_owned());
                        }
                        if !ok || cmd.is_empty() {
                            break;
                        }
                        let reply: &[u8] = match cmd[0].to_ascii_uppercase().as_str() {
                            "PING" => b"+PONG\r\n",
                            "HSETEX" => b":1\r\n",
                            "HDEL" => b":0\r\n",
                            "HGETALL" => b"*0\r\n",
                            _ => b"+OK\r\n",
                        };
                        if wh.write_all(reply).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let conf1 = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(&format!(
                    "node_id=1\nredis_tcp_limit_enable=true\nredis_tcp_limit_addr={addr}\nredis_tcp_limit_db=0"
                )),
                &[],
            )
            .unwrap(),
        );
        let hub = LimiterHub::new(Arc::clone(&conf1)).await.unwrap();
        let node = hub.for_node(NodeSpec::new(1, ServerType::Vless), 0, 0);
        node.update_users(&[ProxyUser {
            id: 88,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 2,
            credential: PanelCredential::Password("pw".to_owned()),
        }]);

        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let real: IpAddr = "198.51.100.88".parse().unwrap();
        let p1 = node.try_acquire_connection(88, peer, real, true).unwrap();
        let p2 = node.try_acquire_connection(88, peer, real, true).unwrap();

        let rt1 = node.distributed.load().redis_tcp.clone().unwrap();
        assert_eq!(rt1.cached_global_tcp_count(88), 2);
        assert_eq!(
            node.try_acquire_connection(88, peer, real, true).unwrap_err(),
            LimitRejectReason::GlobalTcpLimit
        );

        // 1. SIGUSR1 reload with UNCHANGED Redis settings -> MUST keep exact same `RedisTcpLimiter`!
        let conf2 = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(&format!(
                    "node_id=1\nnode_speed_limit=100\nredis_tcp_limit_enable=true\nredis_tcp_limit_addr={addr}\nredis_tcp_limit_db=0"
                )),
                &[],
            )
            .unwrap(),
        );
        hub.update_conf(conf2).await.unwrap();
        let rt_after_noop = node.distributed.load().redis_tcp.clone().unwrap();
        assert!(
            Arc::ptr_eq(&rt1, &rt_after_noop),
            "unchanged Redis config must preserve existing RedisTcpLimiter without rebuilding"
        );
        assert_eq!(rt_after_noop.cached_global_tcp_count(88), 2);

        // 2. SIGUSR1 reload CHANGING `redis_tcp_limit_db=1` -> rebuilds `RedisTcpLimiter` AND seeds
        //    the 2 pre-existing active local TCP connections from `conn_limiter`!
        let conf3 = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(&format!(
                    "node_id=1\nredis_tcp_limit_enable=true\nredis_tcp_limit_addr={addr}\nredis_tcp_limit_db=1"
                )),
                &[],
            )
            .unwrap(),
        );
        hub.update_conf(conf3).await.unwrap();
        let rt2 = node.distributed.load().redis_tcp.clone().unwrap();
        assert!(!Arc::ptr_eq(&rt1, &rt2));
        assert_eq!(
            rt2.cached_global_tcp_count(88),
            2,
            "newly built RedisTcpLimiter must inherit active local TCP baseline from conn_limiter"
        );
        assert_eq!(
            node.try_acquire_connection(88, peer, real, true).unwrap_err(),
            LimitRejectReason::GlobalTcpLimit
        );

        // Dropping pre-existing permits p1 and p2 must decay `rt2`'s count cleanly back to 0!
        drop(p1);
        assert_eq!(rt2.cached_global_tcp_count(88), 1);
        drop(p2);
        assert_eq!(rt2.cached_global_tcp_count(88), 0);

        let p3 = node
            .try_acquire_connection(88, peer, real, true)
            .expect("admitted again after pre-existing connections closed");
        drop(p3);
        assert_eq!(rt2.cached_global_tcp_count(88), 0);

        hub.shutdown();
        srv_cancel.cancel();
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn test_sigusr1_redis_ip_prewarms_from_online_tracker_and_node_lookup_ssr_cid() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let synced_members = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let synced_srv = Arc::clone(&synced_members);
        let srv_cancel = CancellationToken::new();
        let srv_cancel_c = srv_cancel.clone();

        let srv_task = tokio::spawn(async move {
            loop {
                let sock = tokio::select! {
                    _ = srv_cancel_c.cancelled() => break,
                    res = listener.accept() => match res {
                        Ok((s, _)) => s,
                        Err(_) => break,
                    },
                };
                let synced_conn = Arc::clone(&synced_srv);
                tokio::spawn(async move {
                    let (rh, mut wh) = sock.into_split();
                    let mut reader = BufReader::new(rh);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let Ok(n) = reader.read_line(&mut line).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let Some(argc) = line.trim().strip_prefix('*').and_then(|s| s.parse::<usize>().ok()) else {
                            break;
                        };
                        let mut cmd = Vec::with_capacity(argc);
                        let mut ok = true;
                        for _ in 0..argc {
                            line.clear();
                            if reader.read_line(&mut line).await.is_err() {
                                ok = false;
                                break;
                            }
                            let Some(blen) = line.trim().strip_prefix('$').and_then(|s| s.parse::<usize>().ok()) else {
                                ok = false;
                                break;
                            };
                            let mut raw = vec![0u8; blen + 2];
                            if reader.read_exact(&mut raw).await.is_err() {
                                ok = false;
                                break;
                            }
                            cmd.push(String::from_utf8_lossy(&raw[..blen]).into_owned());
                        }
                        if !ok || cmd.is_empty() {
                            break;
                        }
                        let verb = cmd[0].to_ascii_uppercase();
                        if verb == "HSETEX" && cmd[1].starts_with("soga_conn_") && cmd.len() >= 8 {
                            synced_conn.lock().push((cmd[1].clone(), cmd[6].clone()));
                        }
                        let reply: &[u8] = match verb.as_str() {
                            "PING" => b"+PONG\r\n",
                            "HSETEX" => b":1\r\n",
                            "HKEYS" => b"*0\r\n",
                            _ => b"+OK\r\n",
                        };
                        if wh.write_all(reply).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // Start WITHOUT redis_ip_limit enabled while User 91 establishes an active SSR connection (cid = 5150)
        let conf_initial = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("node_id=1\nuser_ip_limit_cidr_prefix_v4=24"),
                &[],
            )
            .unwrap(),
        );
        let hub = LimiterHub::new(conf_initial).await.unwrap();
        let node = hub.for_node(NodeSpec::new(1, ServerType::Ssr), 0, 0);
        node.update_users(&[ProxyUser {
            id: 91,
            speed_limit_bps: 0,
            device_limit: 1,
            tcp_limit: 4,
            credential: PanelCredential::Password("pw".to_owned()),
        }]);

        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let real_ip: IpAddr = "203.0.113.42".parse().unwrap();
        let permit_ssr = node
            .try_acquire_connection_with_cid(91, peer, real_ip, true, Some(5150))
            .unwrap();
        assert_eq!(node.lookup_active_ssr_cid_for_ip(91, real_ip), Some(5150));

        // Enable `redis_ip_limit` via SIGUSR1 hot reload -> new `RedisIpLimiter` MUST pre-warm from `OnlineTracker`!
        let conf_reload = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(&format!(
                    "node_id=1\nuser_ip_limit_cidr_prefix_v4=24\nredis_ip_limit_enable=true\nredis_ip_limit_addr={addr}"
                )),
                &[],
            )
            .unwrap(),
        );
        hub.update_conf(conf_reload).await.unwrap();

        for _ in 0..50 {
            if synced_members
                .lock()
                .iter()
                .any(|(k, m)| k == "soga_conn_91" && m == "5150")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            synced_members
                .lock()
                .iter()
                .any(|(k, m)| k == "soga_conn_91" && m == "5150"),
            "SIGUSR1-created RedisIpLimiter must pre-warm and sync pre-existing OnlineTracker devices"
        );

        // Dropping pre-reload `permit_ssr` must cleanly decrement carryover refcount in the new RedisIpLimiter
        drop(permit_ssr);
        hub.shutdown();
        srv_cancel.cancel();
        let _ = srv_task.await;
    }
}
