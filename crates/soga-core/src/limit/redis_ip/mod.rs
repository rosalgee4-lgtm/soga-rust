use std::collections::{HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::Result;
use bytes::Bytes;
use dashmap::DashMap;
use soga_config::RedisIpLimitConf;
use soga_proxy::{AsyncDatagram, BoxDatagram, BoxFuture, BoxStream, TargetAddr};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::flight::SingleFlight;

use super::online::normalize_and_mask_subnet;
use super::redis::{REDIS_CMD_TIMEOUT, REDIS_PING_INTERVAL, RedisClient};

const PROBE_KEY_IP: &str = "soga_conn_hsetex_probe";
const GLOBAL_DEVICE_LIMIT_MSG: &str = "global device limit reached";

#[derive(Clone, Copy, Debug)]
struct ActiveSubnetEntry {
    refcount: u32,
    verified: bool,
    needs_sync: bool,
}

#[derive(Clone, Debug)]
struct ShortCacheEntry {
    subnets: HashSet<String>,
    expires_at: Instant,
}

/// Optimistic zero-wait stream wrapper for `RedisIpLimiter`:
/// - Never blocks initial handshake or first-packet relay while `HKEYS soga_conn_{uid}` is in flight.
/// - Immediately cuts off the connection with `io::ErrorKind::PermissionDenied` (`"global device limit reached"`)
///   on the next `poll_read` or `poll_write` if the background `SingleFlight` check trips `cutoff_rx`.
pub struct RedisIpStream {
    inner: BoxStream,
    cutoff_rx: Option<oneshot::Receiver<()>>,
    tripped: bool,
    release_hook: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl RedisIpStream {
    pub fn new(
        inner: BoxStream,
        cutoff_rx: Option<oneshot::Receiver<()>>,
        release_hook: Option<Box<dyn FnOnce() + Send + Sync>>,
    ) -> Self {
        Self {
            inner,
            cutoff_rx,
            tripped: false,
            release_hook,
        }
    }

    pub fn into_boxed(self) -> BoxStream {
        Box::new(self)
    }

    #[inline]
    fn check_cutoff(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.tripped {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                GLOBAL_DEVICE_LIMIT_MSG,
            ));
        }
        if let Some(ref mut rx) = self.cutoff_rx {
            match Pin::new(rx).poll(cx) {
                Poll::Ready(Ok(())) => {
                    self.tripped = true;
                    self.cutoff_rx = None;
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        GLOBAL_DEVICE_LIMIT_MSG,
                    ));
                }
                Poll::Ready(Err(_)) => {
                    // Sender dropped -> global device check succeeded; clear receiver for zero overhead.
                    self.cutoff_rx = None;
                }
                Poll::Pending => {}
            }
        }
        Ok(())
    }
}

impl AsyncRead for RedisIpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Err(err) = self.check_cutoff(cx) {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for RedisIpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Err(err) = self.check_cutoff(cx) {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(err) = self.check_cutoff(cx) {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Drop for RedisIpStream {
    fn drop(&mut self) {
        if let Some(hook) = self.release_hook.take() {
            hook();
        }
    }
}

const DATAGRAM_CUTOFF_PENDING: u8 = 0;
const DATAGRAM_CUTOFF_ALLOWED: u8 = 1;
const DATAGRAM_CUTOFF_TRIPPED: u8 = 2;

#[derive(Debug)]
struct DatagramCutoffState {
    status: AtomicU8,
    cancel: CancellationToken,
}

impl DatagramCutoffState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            status: AtomicU8::new(DATAGRAM_CUTOFF_PENDING),
            cancel: CancellationToken::new(),
        })
    }
}

enum CutoffTrigger {
    Stream(Option<oneshot::Sender<()>>),
    Datagram(Option<Arc<DatagramCutoffState>>),
}

impl CutoffTrigger {
    fn trip(mut self) {
        match &mut self {
            Self::Stream(slot) => {
                if let Some(tx) = slot.take() {
                    let _ = tx.send(());
                }
            }
            Self::Datagram(slot) => {
                if let Some(st) = slot.take() {
                    st.status.store(DATAGRAM_CUTOFF_TRIPPED, Ordering::Release);
                    st.cancel.cancel();
                }
            }
        }
    }
}

impl Drop for CutoffTrigger {
    fn drop(&mut self) {
        if let Self::Datagram(Some(st)) = self {
            st.status.store(DATAGRAM_CUTOFF_ALLOWED, Ordering::Release);
        }
    }
}

/// Optimistic zero-wait UDP datagram wrapper for `RedisIpLimiter`:
/// - Never stalls initial UDP datagrams while `HKEYS soga_conn_{uid}` is in flight.
/// - Immediately cuts off the UDP session with `io::ErrorKind::PermissionDenied` (`"global device limit reached"`)
///   and maintains active device refcounts so `run_heartbeat_batch_once` renews active UDP sessions.
pub struct RedisIpDatagram {
    inner: BoxDatagram,
    cutoff: Option<Arc<DatagramCutoffState>>,
    release_hook: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl RedisIpDatagram {
    fn new(
        inner: BoxDatagram,
        cutoff: Option<Arc<DatagramCutoffState>>,
        release_hook: Option<Box<dyn FnOnce() + Send + Sync>>,
    ) -> Self {
        Self {
            inner,
            cutoff,
            release_hook,
        }
    }

    pub fn into_boxed(self) -> BoxDatagram {
        Box::new(self)
    }
}

impl AsyncDatagram for RedisIpDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if let Some(ref st) = self.cutoff
                && st.status.load(Ordering::Acquire) == DATAGRAM_CUTOFF_TRIPPED
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    GLOBAL_DEVICE_LIMIT_MSG,
                ));
            }
            self.inner.send_to(payload, target).await
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            if let Some(ref st) = self.cutoff {
                match st.status.load(Ordering::Acquire) {
                    DATAGRAM_CUTOFF_ALLOWED => return self.inner.recv_from().await,
                    DATAGRAM_CUTOFF_TRIPPED => {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            GLOBAL_DEVICE_LIMIT_MSG,
                        ));
                    }
                    _ => {
                        tokio::select! {
                            biased;
                            _ = st.cancel.cancelled() => {
                                Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    GLOBAL_DEVICE_LIMIT_MSG,
                                ))
                            }
                            res = self.inner.recv_from() => res,
                        }
                    }
                }
            } else {
                self.inner.recv_from().await
            }
        })
    }
}

impl Drop for RedisIpDatagram {
    fn drop(&mut self) {
        if let Some(hook) = self.release_hook.take() {
            hook();
        }
    }
}

#[derive(Clone, Debug)]
struct SsrIpCidBinding {
    cid: String,
    updated_at: Instant,
}

/// Cross-node Redis 8.0+ (`HSETEX`) global online IP / device limiter (`soga_conn_{uid}`).
///
/// never issues `HDEL` on `soga_conn_*` (only `HKEYS` + single-field `HSETEX` on admission,
/// and batch `HSETEX` renewal relying on field TTL expiry;).
#[derive(Debug)]
pub struct RedisIpLimiter {
    redis: Arc<RedisClient>,
    expiry_secs: AtomicU64,
    v4_prefix: AtomicU8,
    v6_prefix: AtomicU8,
    active_subnets: DashMap<(u32, String), ActiveSubnetEntry>,
    ip_ssr_cids: DashMap<(u32, String), SsrIpCidBinding>,
    ssr_cid_ips: DashMap<(u32, String), String>,
    pending_ephemeral_seeds: DashMap<(u32, String), Instant>,
    short_cache: DashMap<u32, ShortCacheEntry>,
    hkeys_flight: SingleFlight<u32, Vec<String>>,
}

impl RedisIpLimiter {
    pub fn new(conf: &RedisIpLimitConf, v4_prefix: u8, v6_prefix: u8) -> Result<Arc<Self>> {
        let redis = RedisClient::new(&conf.addr, &conf.password, conf.db, conf.tls)?;
        let expiry = conf.expiry.max(2) as u64;
        Ok(Arc::new(Self {
            redis,
            expiry_secs: AtomicU64::new(expiry),
            v4_prefix: AtomicU8::new(v4_prefix.min(32)),
            v6_prefix: AtomicU8::new(v6_prefix.min(128)),
            active_subnets: DashMap::new(),
            ip_ssr_cids: DashMap::new(),
            ssr_cid_ips: DashMap::new(),
            pending_ephemeral_seeds: DashMap::new(),
            short_cache: DashMap::new(),
            hkeys_flight: SingleFlight::new(),
        }))
    }

    pub fn redis(&self) -> &Arc<RedisClient> {
        &self.redis
    }

    pub fn is_paused(&self) -> bool {
        self.redis.is_paused()
    }

    pub fn update_cidr_and_expiry(&self, v4_prefix: u8, v6_prefix: u8, expiry_secs: u64) {
        self.v4_prefix.store(v4_prefix.min(32), Ordering::Relaxed);
        self.v6_prefix.store(v6_prefix.min(128), Ordering::Relaxed);
        self.expiry_secs
            .store(expiry_secs.max(2), Ordering::Relaxed);
    }

    #[inline]
    pub fn mask_subnet_str(&self, client_ip: IpAddr) -> String {
        normalize_and_mask_subnet(
            client_ip,
            self.v4_prefix.load(Ordering::Relaxed),
            self.v6_prefix.load(Ordering::Relaxed),
        )
        .to_string()
    }

    /// Resolves the `soga_conn_{uid}` Hash member string: `cid.to_string()` when `ssr_cid` is `Some(cid)`,
    /// otherwise the CIDR-masked client IP string.
    #[inline]
    pub fn device_member_str(&self, client_ip: IpAddr, ssr_cid: Option<u32>) -> String {
        match ssr_cid {
            Some(cid) => cid.to_string(),
            None => self.mask_subnet_str(client_ip),
        }
    }

    pub(crate) fn seed_active_member(&self, user_id: u32, member: String, count: u32) {
        if user_id == 0 || count == 0 || member.is_empty() {
            return;
        }
        let mut slot = self
            .active_subnets
            .entry((user_id, member))
            .or_insert(ActiveSubnetEntry {
                refcount: 0,
                verified: false,
                needs_sync: true,
            });
        slot.refcount = slot.refcount.saturating_add(count);
        if !slot.verified {
            slot.needs_sync = true;
        }
    }

    pub(crate) fn seed_ephemeral_member(
        &self,
        user_id: u32,
        member: String,
        expires_at: Instant,
    ) {
        if user_id == 0 || member.is_empty() || Instant::now() >= expires_at {
            return;
        }
        self.pending_ephemeral_seeds
            .insert((user_id, member), expires_at);
    }

    fn bind_ip_ssr_cid(&self, user_id: u32, masked_ip: &str, cid_s: &str) {
        let now = Instant::now();
        let ip_key = (user_id, masked_ip.to_owned());
        // `S3`: Fast O(1) path when `(user_id, masked_ip)` is already bound to `cid_s`: skip all map mutations/scans.
        if let Some(mut cur) = self.ip_ssr_cids.get_mut(&ip_key)
            && cur.cid == cid_s
        {
            cur.updated_at = now;
            return;
        }

        // O(1) reverse-index lookup to evict any previous IP bound to the same `(user_id, cid_s)` after roaming (`R2` + `S3`).
        let cid_key = (user_id, cid_s.to_owned());
        if let Some(prev_ip) = self
            .ssr_cid_ips
            .insert(cid_key, masked_ip.to_owned())
            && prev_ip != masked_ip
        {
            self.ip_ssr_cids
                .remove_if(&(user_id, prev_ip), |_, b| b.cid == cid_s);
        }

        // Overwrite `(user_id, masked_ip)` with the new `cid_s` and O(1)-unlink any displaced old `cid`.
        if let Some(displaced) = self.ip_ssr_cids.insert(
            ip_key,
            SsrIpCidBinding {
                cid: cid_s.to_owned(),
                updated_at: now,
            },
        ) && displaced.cid != cid_s
        {
            self.ssr_cid_ips
                .remove_if(&(user_id, displaced.cid), |_, ip| ip == masked_ip);
        }
    }

    #[inline]
    fn is_ssr_binding_alive(
        &self,
        user_id: u32,
        ip: &str,
        binding: &SsrIpCidBinding,
        now: Instant,
        ttl: Duration,
    ) -> bool {
        now.saturating_duration_since(binding.updated_at) < ttl
            || self
                .active_subnets
                .get(&(user_id, ip.to_owned()))
                .is_some_and(|s| s.refcount > 0)
            || self
                .active_subnets
                .get(&(user_id, binding.cid.clone()))
                .is_some_and(|s| s.refcount > 0)
    }

    fn prune_expired_ssr_cids(&self, now: Instant) {
        let ttl = Duration::from_secs(self.expiry_secs.load(Ordering::Relaxed));
        let mut evicted: Vec<(u32, String, String)> = Vec::new();
        self.ip_ssr_cids.retain(|(uid, ip), b| {
            let ip_active = self
                .active_subnets
                .get(&(*uid, ip.clone()))
                .is_some_and(|s| s.refcount > 0);
            let cid_active = self
                .active_subnets
                .get(&(*uid, b.cid.clone()))
                .is_some_and(|s| s.refcount > 0);
            if ip_active || cid_active {
                b.updated_at = now;
                true
            } else if now.saturating_duration_since(b.updated_at) < ttl {
                true
            } else {
                evicted.push((*uid, b.cid.clone(), ip.clone()));
                false
            }
        });
        for (uid, cid, ip) in evicted {
            self.ssr_cid_ips
                .remove_if(&(uid, cid), |_, cur_ip| *cur_ip == ip);
        }
    }

    pub(crate) fn decrement_subnet(&self, user_id: u32, subnet: String) {
        let key = (user_id, subnet);
        let mut became_zero = false;
        if let Some(mut entry) = self.active_subnets.get_mut(&key) {
            entry.refcount = entry.refcount.saturating_sub(1);
            if entry.refcount == 0 {
                became_zero = true;
            }
        }
        if became_zero {
            // relies strictly on HSETEX field TTL expiry; never sends HDEL on soga_conn_*.
            // (`S3`: expired SSR cid mappings are pruned exclusively by the periodic background timer.)
            self.active_subnets.remove_if(&key, |_, v| v.refcount == 0);
        }
    }

    /// Optimistically wraps `stream` in [`RedisIpStream`] while verifying global device count
    /// against `soga_conn_{user_id}`.
    pub fn wrap_stream(
        self: &Arc<Self>,
        stream: BoxStream,
        user_id: u32,
        client_ip: IpAddr,
        device_limit: u32,
    ) -> BoxStream {
        self.wrap_stream_with_cid(stream, user_id, client_ip, device_limit, None)
    }

    /// Optimistically wraps `stream` in [`RedisIpStream`] using `ssr_cid` (when `Some`) or CIDR-masked `client_ip`.
    pub fn wrap_stream_with_cid(
        self: &Arc<Self>,
        stream: BoxStream,
        user_id: u32,
        client_ip: IpAddr,
        device_limit: u32,
        ssr_cid: Option<u32>,
    ) -> BoxStream {
        if user_id == 0 || device_limit == 0 {
            return stream;
        }

        let masked_ip = self.mask_subnet_str(client_ip);
        let member = match ssr_cid {
            Some(cid) => {
                let cid_s = cid.to_string();
                self.bind_ip_ssr_cid(user_id, &masked_ip, &cid_s);
                cid_s
            }
            None => masked_ip.clone(),
        };
        let _ = &masked_ip;
        let map_key = (user_id, member.clone());

        if self.is_paused() {
            let mut slot = self
                .active_subnets
                .entry(map_key)
                .or_insert(ActiveSubnetEntry {
                    refcount: 0,
                    verified: false,
                    needs_sync: true,
                });
            slot.refcount = slot.refcount.saturating_add(1);
            if !slot.verified {
                slot.needs_sync = true;
            }
            let lim = Arc::clone(self);
            return RedisIpStream::new(
                stream,
                None,
                Some(Box::new(move || lim.decrement_subnet(user_id, member))),
            )
            .into_boxed();
        }

        // Fast path 1: already locally active and verified -> O(1) refcount increment, zero Redis I/O!
        {
            let mut slot = self
                .active_subnets
                .entry(map_key.clone())
                .or_insert(ActiveSubnetEntry {
                    refcount: 0,
                    verified: false,
                    needs_sync: false,
                });
            slot.refcount = slot.refcount.saturating_add(1);
            if slot.verified {
                let lim = Arc::clone(self);
                let sub_clone = member;
                return RedisIpStream::new(
                    stream,
                    None,
                    Some(Box::new(move || lim.decrement_subnet(user_id, sub_clone))),
                )
                .into_boxed();
            }
        }

        // Fast path 2: present in 5s short-TTL verified cache -> register in background, zero cutoff needed!
        if let Some(cached) = self.short_cache.get(&user_id)
            && Instant::now() < cached.expires_at
            && cached.subnets.contains(&member)
        {
            if let Some(mut slot) = self.active_subnets.get_mut(&map_key) {
                slot.verified = true;
                slot.needs_sync = false;
            }
            let lim_reg = Arc::clone(self);
            let sub_reg = member.clone();
            tokio::spawn(async move {
                if lim_reg.register_single_subnet(user_id, &sub_reg).await.is_err()
                    && let Some(mut s) = lim_reg.active_subnets.get_mut(&(user_id, sub_reg))
                    && s.refcount > 0
                {
                    s.needs_sync = true;
                }
            });

            let lim_drop = Arc::clone(self);
            return RedisIpStream::new(
                stream,
                None,
                Some(Box::new(move || lim_drop.decrement_subnet(user_id, member))),
            )
            .into_boxed();
        }

        // Slow path: optimistic zero-wait stream + background SingleFlight `HKEYS soga_conn_{user_id}`
        let (cutoff_tx, cutoff_rx) = oneshot::channel();
        let lim_check = Arc::clone(self);
        let sub_check = member.clone();
        tokio::spawn(async move {
            lim_check
                .verify_and_register_background(
                    user_id,
                    sub_check,
                    device_limit,
                    CutoffTrigger::Stream(Some(cutoff_tx)),
                )
                .await;
        });

        let lim_drop = Arc::clone(self);
        RedisIpStream::new(
            stream,
            Some(cutoff_rx),
            Some(Box::new(move || lim_drop.decrement_subnet(user_id, member))),
        )
        .into_boxed()
    }

    /// Optimistically wraps `datagram` in [`RedisIpDatagram`] while verifying global device count
    /// against `soga_conn_{user_id}`.
    pub fn wrap_datagram(
        self: &Arc<Self>,
        datagram: BoxDatagram,
        user_id: u32,
        client_ip: IpAddr,
        device_limit: u32,
    ) -> BoxDatagram {
        self.wrap_datagram_with_cid(datagram, user_id, client_ip, device_limit, None)
    }

    /// Optimistically wraps `datagram` in [`RedisIpDatagram`] using `ssr_cid` (when `Some`) or CIDR-masked `client_ip`.
    pub fn wrap_datagram_with_cid(
        self: &Arc<Self>,
        datagram: BoxDatagram,
        user_id: u32,
        client_ip: IpAddr,
        device_limit: u32,
        ssr_cid: Option<u32>,
    ) -> BoxDatagram {
        if user_id == 0 || device_limit == 0 {
            return datagram;
        }

        let masked_ip = self.mask_subnet_str(client_ip);
        let member = match ssr_cid {
            Some(cid) => {
                let cid_s = cid.to_string();
                self.bind_ip_ssr_cid(user_id, &masked_ip, &cid_s);
                cid_s
            }
            None => masked_ip.clone(),
        };
        let _ = &masked_ip;
        let map_key = (user_id, member.clone());

        if self.is_paused() {
            let mut slot = self
                .active_subnets
                .entry(map_key)
                .or_insert(ActiveSubnetEntry {
                    refcount: 0,
                    verified: false,
                    needs_sync: true,
                });
            slot.refcount = slot.refcount.saturating_add(1);
            if !slot.verified {
                slot.needs_sync = true;
            }
            let lim = Arc::clone(self);
            return RedisIpDatagram::new(
                datagram,
                None,
                Some(Box::new(move || lim.decrement_subnet(user_id, member))),
            )
            .into_boxed();
        }

        // Fast path 1: already locally active and verified -> O(1) refcount increment, zero Redis I/O!
        {
            let mut slot = self
                .active_subnets
                .entry(map_key.clone())
                .or_insert(ActiveSubnetEntry {
                    refcount: 0,
                    verified: false,
                    needs_sync: false,
                });
            slot.refcount = slot.refcount.saturating_add(1);
            if slot.verified {
                let lim = Arc::clone(self);
                let sub_clone = member;
                return RedisIpDatagram::new(
                    datagram,
                    None,
                    Some(Box::new(move || lim.decrement_subnet(user_id, sub_clone))),
                )
                .into_boxed();
            }
        }

        // Fast path 2: present in 5s short-TTL verified cache -> register in background, zero cutoff needed!
        if let Some(cached) = self.short_cache.get(&user_id)
            && Instant::now() < cached.expires_at
            && cached.subnets.contains(&member)
        {
            if let Some(mut slot) = self.active_subnets.get_mut(&map_key) {
                slot.verified = true;
                slot.needs_sync = false;
            }
            let lim_reg = Arc::clone(self);
            let sub_reg = member.clone();
            tokio::spawn(async move {
                if lim_reg.register_single_subnet(user_id, &sub_reg).await.is_err()
                    && let Some(mut s) = lim_reg.active_subnets.get_mut(&(user_id, sub_reg))
                    && s.refcount > 0
                {
                    s.needs_sync = true;
                }
            });

            let lim_drop = Arc::clone(self);
            return RedisIpDatagram::new(
                datagram,
                None,
                Some(Box::new(move || lim_drop.decrement_subnet(user_id, member))),
            )
            .into_boxed();
        }

        // Slow path: optimistic zero-wait datagram + background SingleFlight `HKEYS soga_conn_{user_id}`
        let cutoff_state = DatagramCutoffState::new();
        let lim_check = Arc::clone(self);
        let sub_check = member.clone();
        let cutoff_bg = Arc::clone(&cutoff_state);
        tokio::spawn(async move {
            lim_check
                .verify_and_register_background(
                    user_id,
                    sub_check,
                    device_limit,
                    CutoffTrigger::Datagram(Some(cutoff_bg)),
                )
                .await;
        });

        let lim_drop = Arc::clone(self);
        RedisIpDatagram::new(
            datagram,
            Some(cutoff_state),
            Some(Box::new(move || lim_drop.decrement_subnet(user_id, member))),
        )
        .into_boxed()
    }

    async fn fetch_hkeys(&self, user_id: u32) -> std::result::Result<Vec<String>, String> {
        let mut conn = self
            .redis
            .get_connection()
            .await
            .map_err(|e| e.to_string())?;
        let redis_key = format!("soga_conn_{user_id}");
        let res = tokio::time::timeout(
            REDIS_CMD_TIMEOUT,
            redis::cmd("HKEYS")
                .arg(&redis_key)
                .query_async::<Vec<String>>(&mut conn),
        )
        .await;

        match res {
            Ok(Ok(fields)) => Ok(fields),
            Ok(Err(e)) => {
                self.redis.invalidate_connection().await;
                Err(e.to_string())
            }
            Err(_) => {
                self.redis.invalidate_connection().await;
                Err("redis timeout".to_owned())
            }
        }
    }

    async fn register_single_subnet(&self, user_id: u32, subnet: &str) -> Result<()> {
        let mut conn = self.redis.get_connection().await?;
        let expiry = self.expiry_secs.load(Ordering::Relaxed);
        let redis_key = format!("soga_conn_{user_id}");
        let res = tokio::time::timeout(
            REDIS_CMD_TIMEOUT,
            redis::cmd("HSETEX")
                .arg(&redis_key)
                .arg("EX")
                .arg(expiry)
                .arg("FIELDS")
                .arg(1)
                .arg(subnet)
                .arg(1)
                .query_async::<redis::Value>(&mut conn),
        )
        .await;
        match res {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => {
                self.redis.invalidate_connection().await;
                Err(anyhow::Error::new(e))
            }
            Err(_) => {
                self.redis.invalidate_connection().await;
                anyhow::bail!("redis timeout")
            }
        }
    }

    async fn verify_and_register_background(
        self: Arc<Self>,
        user_id: u32,
        subnet: String,
        device_limit: u32,
        cutoff_tx: CutoffTrigger,
    ) {
        if self.is_paused() {
            if let Some(mut slot) = self.active_subnets.get_mut(&(user_id, subnet))
                && slot.refcount > 0
                && !slot.verified
            {
                slot.needs_sync = true;
            }
            return;
        }

        let hkeys_res = self
            .hkeys_flight
            .work(user_id, || {
                let lim_ref = Arc::clone(&self);
                async move {
                    lim_ref
                        .fetch_hkeys(user_id)
                        .await
                        .map_err(|e| anyhow::anyhow!("{e}"))
                }
            })
            .await;

        let remote_fields = match hkeys_res {
            Ok(fields) => fields,
            Err(err) => {
                // suffix at (xref)
                debug!("user {user_id} get redis alive ip failed: {err}");
                if let Some(mut slot) = self.active_subnets.get_mut(&(user_id, subnet))
                    && slot.refcount > 0
                    && !slot.verified
                {
                    slot.needs_sync = true;
                }
                return;
            }
        };

        let now = Instant::now();
        let mut distinct: HashSet<String> = remote_fields.into_iter().collect();
        for item in self.active_subnets.iter() {
            let (uid, ref sub) = *item.key();
            if uid == user_id
                && (item.value().verified || item.value().needs_sync)
                && item.value().refcount > 0
            {
                distinct.insert(sub.clone());
            }
        }
        self.pending_ephemeral_seeds.retain(|_, &mut exp| now < exp);
        for item in self.pending_ephemeral_seeds.iter() {
            let (uid, ref sub) = *item.key();
            if uid == user_id && now < *item.value() {
                distinct.insert(sub.clone());
            }
        }

        // Deduplicate SSR single-port `(masked_ip)` (from native UDP) and `(ssr_cid)` (from TCP)
        // belonging to the same device so one SSR device never occupies 2 global Redis slots (`#13`),
        // checking per-entry freshness in O(1) without scanning the map (`R2` + `S3`).
        let ttl = Duration::from_secs(self.expiry_secs.load(Ordering::Relaxed));
        let mut covered_cids: HashSet<String> = HashSet::new();
        for field in &distinct {
            if (field.contains('.') || field.contains(':'))
                && let Some(bound) = self.ip_ssr_cids.get(&(user_id, field.clone()))
                && self.is_ssr_binding_alive(user_id, field, bound.value(), now, ttl)
                && (distinct.contains(&bound.cid) || bound.cid == subnet)
            {
                covered_cids.insert(bound.cid.clone());
            }
        }
        if (subnet.contains('.') || subnet.contains(':'))
            && !distinct.contains(&subnet)
            && let Some(bound) = self.ip_ssr_cids.get(&(user_id, subnet.clone()))
            && self.is_ssr_binding_alive(user_id, &subnet, bound.value(), now, ttl)
            && distinct.contains(&bound.cid)
        {
            covered_cids.insert(bound.cid.clone());
        }
        let covered_ip_slots = covered_cids.len();
        let effective_distinct = distinct.len().saturating_sub(covered_ip_slots);

        if !distinct.contains(&subnet) && effective_distinct >= device_limit as usize {
            // suffix at (xref)
            debug!("user {user_id} redis ip full");
            // Exceeded global device limit -> drop verified flag and fire immediate stream/datagram cutoff!
            cutoff_tx.trip();
            return;
        }

        distinct.insert(subnet.clone());
        let expiry = self.expiry_secs.load(Ordering::Relaxed);
        let cache_ttl = Duration::from_secs(expiry.min(5));
        self.short_cache.insert(
            user_id,
            ShortCacheEntry {
                subnets: distinct,
                expires_at: Instant::now() + cache_ttl,
            },
        );

        let key = (user_id, subnet.clone());
        let mut still_active = false;
        if let Some(mut slot) = self.active_subnets.get_mut(&key)
            && slot.refcount > 0
        {
            slot.verified = true;
            slot.needs_sync = false;
            still_active = true;
        }

        if still_active
            && let Err(err) = self.register_single_subnet(user_id, &subnet).await
        {
            if let Some(mut slot) = self.active_subnets.get_mut(&key)
                && slot.refcount > 0
            {
                slot.needs_sync = true;
            }
            // suffix at (xref)
            warn!("user {user_id} register redis alive ip failed: {err}");
        }
    }

    /// Executes one batch `redis::pipe()` heartbeat issuing multi-field `HSETEX soga_conn_{uid} EX {expiry} FIELDS {k}...`
    /// for all active verified/pending-sync subnets (plus any unexpired hot-reload ephemeral seeds).
    /// Never sends `HDEL`; expired fields age out via TTL.
    pub async fn run_heartbeat_batch_once(&self) -> Result<()> {
        if self.is_paused() {
            return Ok(());
        }

        let now = Instant::now();
        self.pending_ephemeral_seeds.retain(|_, &mut exp| now < exp);
        self.prune_expired_ssr_cids(now);

        let mut active_by_user: HashMap<u32, HashSet<String>> = HashMap::new();
        let mut synced_active_keys: Vec<(u32, String)> = Vec::new();
        for item in self.active_subnets.iter() {
            let (uid, ref sub) = *item.key();
            let val = item.value();
            if val.refcount > 0 && (val.verified || val.needs_sync) {
                active_by_user.entry(uid).or_default().insert(sub.clone());
                if val.needs_sync {
                    synced_active_keys.push((uid, sub.clone()));
                }
            }
        }

        let mut synced_ephemeral_keys: Vec<(u32, String)> = Vec::new();
        for item in self.pending_ephemeral_seeds.iter() {
            let (uid, ref sub) = *item.key();
            if now < *item.value() {
                active_by_user.entry(uid).or_default().insert(sub.clone());
                synced_ephemeral_keys.push((uid, sub.clone()));
            }
        }

        if active_by_user.is_empty() {
            return Ok(());
        }

        let mut conn = match self.redis.get_connection().await {
            Ok(c) => c,
            Err(e) => {
                // suffix at (xref)
                warn!("redis ip limit renew failed: {e}");
                return Err(e);
            }
        };
        let expiry = self.expiry_secs.load(Ordering::Relaxed);
        let mut pipe = redis::pipe();

        for (uid, subnets) in &active_by_user {
            let redis_key = format!("soga_conn_{uid}");
            let p = pipe
                .cmd("HSETEX")
                .arg(&redis_key)
                .arg("EX")
                .arg(expiry)
                .arg("FIELDS")
                .arg(subnets.len());
            for sub in subnets {
                p.arg(sub).arg(1);
            }
            p.ignore();
        }

        let res = tokio::time::timeout(
            REDIS_CMD_TIMEOUT,
            pipe.query_async::<redis::Value>(&mut conn),
        )
        .await;

        match res {
            Ok(Ok(_)) => {
                for key in synced_active_keys {
                    if let Some(mut slot) = self.active_subnets.get_mut(&key)
                        && slot.refcount > 0
                    {
                        slot.verified = true;
                        slot.needs_sync = false;
                    }
                }
                for key in synced_ephemeral_keys {
                    self.pending_ephemeral_seeds.remove(&key);
                }
                Ok(())
            }
            Ok(Err(e)) => {
                self.redis.invalidate_connection().await;
                // suffix at (xref)
                warn!("redis ip limit renew failed: {e}");
                Err(anyhow::Error::new(e))
            }
            Err(_) => {
                self.redis.invalidate_connection().await;
                warn!("redis ip limit renew failed: redis timeout");
                anyhow::bail!("redis timeout")
            }
        }
    }

    pub fn spawn_background_loops(
        self: &Arc<Self>,
        cancel: CancellationToken,
    ) -> Vec<JoinHandle<()>> {
        let mut handles = Vec::with_capacity(2);

        // Task 1: Startup HSETEX probe + 5s PING circuit breaker
        let lim_ping = Arc::clone(self);
        let cancel_ping = cancel.clone();
        handles.push(tokio::spawn(async move {
            if lim_ping.redis.probe_hsetex("ip", PROBE_KEY_IP).await.is_ok() {
                let _ = lim_ping.run_heartbeat_batch_once().await;
            }
            let mut ticker = tokio::time::interval(REDIS_PING_INTERVAL);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = cancel_ping.cancelled() => break,
                    _ = ticker.tick() => {
                        let was_paused = lim_ping.is_paused();
                        if lim_ping.redis.health_check_ping("ip", PROBE_KEY_IP).await && was_paused {
                            let _ = lim_ping.run_heartbeat_batch_once().await;
                        }
                    }
                }
            }
        }));

        // Task 2: `expiry / 2` batch HSETEX renewal loop (no HDEL; relies on field TTL)
        let lim_hb = Arc::clone(self);
        let cancel_hb = cancel;
        handles.push(tokio::spawn(async move {
            loop {
                let half_expiry = (lim_hb.expiry_secs.load(Ordering::Relaxed) / 2).max(1);
                tokio::select! {
                    _ = cancel_hb.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(half_expiry)) => {
                        let _ = lim_hb.run_heartbeat_batch_once().await;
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_redis_ip_stream_optimistic_zero_wait_pass_vs_oneshot_cutoff() {
        // Case A: Optimistic immediate pass while background check is still pending, then allowed (tx dropped)
        let (a_client, mut a_server) = tokio::io::duplex(4096);
        let (tx_allow, rx_allow) = oneshot::channel::<()>();
        let mut stream_ok = RedisIpStream::new(Box::new(a_client), Some(rx_allow), None);

        // Before `tx_allow` resolves, zero-wait read/write must succeed immediately!
        a_server.write_all(b"hello-zero-wait").await.unwrap();
        let mut buf = [0u8; 32];
        let n = stream_ok.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello-zero-wait");

        // Drop sender (check succeeded) -> subsequent I/O continues seamlessly
        drop(tx_allow);
        stream_ok.write_all(b"pong").await.unwrap();
        let mut s_buf = [0u8; 16];
        let sn = a_server.read(&mut s_buf).await.unwrap();
        assert_eq!(&s_buf[..sn], b"pong");

        // Case B: Optimistic first packet passes, then background HKEYS detects limit exceeded and fires oneshot!
        let (b_client, mut b_server) = tokio::io::duplex(4096);
        let (tx_reject, rx_reject) = oneshot::channel::<()>();
        let mut stream_cut = RedisIpStream::new(Box::new(b_client), Some(rx_reject), None);

        b_server.write_all(b"first-pkt").await.unwrap();
        let n1 = stream_cut.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], b"first-pkt");

        // Fire background cutoff!
        tx_reject.send(()).unwrap();

        // Next read AND write must immediately fail with PermissionDenied "global device limit reached"!
        let read_err = stream_cut.read(&mut buf).await.unwrap_err();
        assert_eq!(read_err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(read_err.to_string(), "global device limit reached");

        let write_err = stream_cut.write(b"blocked").await.unwrap_err();
        assert_eq!(write_err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(write_err.to_string(), "global device limit reached");
    }

    #[tokio::test]
    async fn test_redis_ip_heartbeat_never_sends_hdel_on_soga_conn() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (rh, mut wh) = sock.into_split();
            let mut reader = BufReader::new(rh);
            let mut seen_hsetex = false;
            let mut line = String::new();
            while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                let Some(argc_str) = line.trim().strip_prefix('*') else {
                    line.clear();
                    continue;
                };
                let argc: usize = argc_str.parse().unwrap();
                let mut cmd = Vec::with_capacity(argc);
                for _ in 0..argc {
                    line.clear();
                    reader.read_line(&mut line).await.unwrap();
                    let blen: usize = line.trim().strip_prefix('$').unwrap().parse().unwrap();
                    let mut raw = vec![0u8; blen + 2];
                    reader.read_exact(&mut raw).await.unwrap();
                    cmd.push(String::from_utf8_lossy(&raw[..blen]).into_owned());
                }
                line.clear();
                let verb = cmd[0].to_ascii_uppercase();
                assert_ne!(verb, "HDEL", "redis_ip must never issue HDEL on soga_conn_*");
                match verb.as_str() {
                    "CLIENT" | "SELECT" => wh.write_all(b"+OK\r\n").await.unwrap(),
                    "HSETEX" => {
                        assert_eq!(cmd[1], "soga_conn_99");
                        seen_hsetex = true;
                        wh.write_all(b":1\r\n").await.unwrap();
                        break;
                    }
                    _ => wh.write_all(b"+OK\r\n").await.unwrap(),
                }
            }
            assert!(seen_hsetex);
        });

        let conf = RedisIpLimitConf {
            enable: true,
            addr: addr.to_string(),
            password: String::new(),
            db: 0,
            tls: false,
            expiry: 60,
        };
        let lim = RedisIpLimiter::new(&conf, 24, 64).unwrap();
        let sub = "203.0.113.0/24".to_owned();
        // Simulate verified active subnet, run renewal (HSETEX), then close and re-run (no HDEL).
        lim.active_subnets.insert(
            (99, sub.clone()),
            ActiveSubnetEntry {
                refcount: 1,
                verified: true,
                needs_sync: false,
            },
        );
        lim.run_heartbeat_batch_once().await.unwrap();
        lim.decrement_subnet(99, sub);
        assert!(lim.active_subnets.is_empty());
        lim.run_heartbeat_batch_once().await.unwrap();

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_redis_ip_datagram_and_ssr_cid_member_keying_and_cutoff() {
        use std::collections::VecDeque;
        use parking_lot::Mutex;
        use tokio::io::{AsyncBufReadExt, BufReader};
        use tokio::net::TcpListener;

        struct EchoDatagram {
            queue: Mutex<VecDeque<(Bytes, TargetAddr)>>,
        }

        impl AsyncDatagram for EchoDatagram {
            fn send_to<'a>(
                &'a self,
                payload: &'a [u8],
                target: &'a TargetAddr,
            ) -> BoxFuture<'a, io::Result<usize>> {
                self.queue
                    .lock()
                    .push_back((Bytes::copy_from_slice(payload), target.clone()));
                let n = payload.len();
                Box::pin(async move { Ok(n) })
            }

            fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
                let next = self.queue.lock().pop_front();
                Box::pin(async move {
                    match next {
                        Some(v) => Ok(v),
                        None => {
                            tokio::time::sleep(Duration::from_secs(10)).await;
                            Err(io::Error::new(io::ErrorKind::TimedOut, "timeout"))
                        }
                    }
                })
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (rh, mut wh) = sock.into_split();
            let mut reader = BufReader::new(rh);
            let mut line = String::new();
            let mut registered_member: Option<String> = None;
            while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                let Some(argc_str) = line.trim().strip_prefix('*') else {
                    line.clear();
                    continue;
                };
                let argc: usize = argc_str.parse().unwrap();
                let mut cmd = Vec::with_capacity(argc);
                for _ in 0..argc {
                    line.clear();
                    reader.read_line(&mut line).await.unwrap();
                    let blen: usize = line.trim().strip_prefix('$').unwrap().parse().unwrap();
                    let mut raw = vec![0u8; blen + 2];
                    reader.read_exact(&mut raw).await.unwrap();
                    cmd.push(String::from_utf8_lossy(&raw[..blen]).into_owned());
                }
                line.clear();
                match cmd[0].to_ascii_uppercase().as_str() {
                    "CLIENT" | "SELECT" => wh.write_all(b"+OK\r\n").await.unwrap(),
                    "HKEYS" => {
                        assert_eq!(cmd[1], "soga_conn_88");
                        if let Some(ref m) = registered_member {
                            let reply = format!("*1\r\n${}\r\n{}\r\n", m.len(), m);
                            wh.write_all(reply.as_bytes()).await.unwrap();
                        } else {
                            wh.write_all(b"*0\r\n").await.unwrap();
                        }
                    }
                    "HSETEX" => {
                        assert_eq!(cmd[1], "soga_conn_88");
                        // cmd: HSETEX soga_conn_88 EX <ttl> FIELDS 1 <member> 1
                        assert_eq!(cmd[6], "424242");
                        registered_member = Some(cmd[6].clone());
                        wh.write_all(b":1\r\n").await.unwrap();
                    }
                    _ => wh.write_all(b"+OK\r\n").await.unwrap(),
                }
            }
        });

        let conf = RedisIpLimitConf {
            enable: true,
            addr: addr.to_string(),
            password: String::new(),
            db: 0,
            tls: false,
            expiry: 60,
        };
        let lim = RedisIpLimiter::new(&conf, 32, 128).unwrap();
        let client_ip: IpAddr = "203.0.113.5".parse().unwrap();
        assert_eq!(lim.device_member_str(client_ip, Some(424_242)), "424242");
        assert_eq!(lim.device_member_str(client_ip, None), "203.0.113.5");

        // 1st UDP datagram session with `ssr_cid = Some(424_242)` and `device_limit = 1` -> registers `"424242"`
        let d1 = lim.wrap_datagram_with_cid(
            Box::new(EchoDatagram {
                queue: Mutex::new(VecDeque::new()),
            }),
            88,
            client_ip,
            1,
            Some(424_242),
        );
        let dst = TargetAddr::new("1.1.1.1", 53);
        assert_eq!(d1.send_to(b"ping", &dst).await.unwrap(), 4);
        let (rx_pkt, _) = d1.recv_from().await.unwrap();
        assert_eq!(&rx_pkt[..], b"ping");

        // Wait briefly for background HKEYS + HSETEX registration of `"424242"` to complete
        for _ in 0..40 {
            if lim
                .active_subnets
                .get(&(88, "424242".to_owned()))
                .is_some_and(|e| e.verified)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            lim.active_subnets
                .get(&(88, "424242".to_owned()))
                .is_some_and(|e| e.verified)
        );

        // Clear short_cache to force HKEYS lookup for 2nd distinct CID `999_999` (from same IP!) -> must trip cutoff!
        lim.short_cache.clear();
        let d2 = lim.wrap_datagram_with_cid(
            Box::new(EchoDatagram {
                queue: Mutex::new(VecDeque::new()),
            }),
            88,
            client_ip,
            1,
            Some(999_999),
        );

        // `recv_from()` on empty queue must wake up immediately when cutoff triggers and return PermissionDenied!
        let err = d2.recv_from().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(err.to_string(), "global device limit reached");
        let send_err = d2.send_to(b"blocked", &dst).await.unwrap_err();
        assert_eq!(send_err.kind(), io::ErrorKind::PermissionDenied);

        drop((d1, d2));
        server.abort();
    }

    #[tokio::test]
    async fn test_redis_ip_tracks_paused_outage_conns_and_backfills_hsetex_on_recovery() {
        use tokio::io::{AsyncBufReadExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (hsetex_tx, hsetex_rx) = tokio::sync::oneshot::channel::<Vec<String>>();
        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (rh, mut wh) = sock.into_split();
            let mut reader = BufReader::new(rh);
            let mut line = String::new();
            let mut tx_opt = Some(hsetex_tx);
            while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                let Some(argc_str) = line.trim().strip_prefix('*') else {
                    line.clear();
                    continue;
                };
                let argc: usize = argc_str.parse().unwrap();
                let mut cmd = Vec::with_capacity(argc);
                for _ in 0..argc {
                    line.clear();
                    reader.read_line(&mut line).await.unwrap();
                    let blen: usize = line.trim().strip_prefix('$').unwrap().parse().unwrap();
                    let mut raw = vec![0u8; blen + 2];
                    reader.read_exact(&mut raw).await.unwrap();
                    cmd.push(String::from_utf8_lossy(&raw[..blen]).into_owned());
                }
                line.clear();
                match cmd[0].to_ascii_uppercase().as_str() {
                    "CLIENT" | "SELECT" => wh.write_all(b"+OK\r\n").await.unwrap(),
                    "PING" => wh.write_all(b"+PONG\r\n").await.unwrap(),
                    "HSETEX" => {
                        if cmd[1] == "soga_conn_77"
                            && let Some(tx) = tx_opt.take()
                        {
                            let _ = tx.send(cmd.clone());
                        }
                        wh.write_all(b":1\r\n").await.unwrap();
                    }
                    _ => wh.write_all(b"+OK\r\n").await.unwrap(),
                }
            }
        });

        let conf = RedisIpLimitConf {
            enable: true,
            addr: addr.to_string(),
            password: String::new(),
            db: 0,
            tls: false,
            expiry: 60,
        };
        let lim = RedisIpLimiter::new(&conf, 24, 64).unwrap();
        lim.redis.set_paused(true);

        // Open two streams while Redis is paused (`203.0.113.10` stays alive; `198.51.100.20` closes before recovery)
        let (c1, _s1) = tokio::io::duplex(1024);
        let (c2, _s2) = tokio::io::duplex(1024);
        let alive_stream =
            lim.wrap_stream(Box::new(c1), 77, "203.0.113.10".parse().unwrap(), 2);
        let closed_stream =
            lim.wrap_stream(Box::new(c2), 77, "198.51.100.20".parse().unwrap(), 2);
        drop(closed_stream);

        assert!(
            lim.active_subnets
                .get(&(77, "203.0.113.0".to_owned()))
                .is_some_and(|e| e.refcount == 1 && e.needs_sync)
        );
        assert!(!lim.active_subnets.contains_key(&(77, "198.51.100.0".to_owned())));

        // Recover Redis and execute heartbeat -> `203.0.113.0` is backfilled via HSETEX!
        assert!(lim.redis.health_check_ping("ip", PROBE_KEY_IP).await);
        lim.run_heartbeat_batch_once().await.unwrap();

        let cmd = hsetex_rx.await.unwrap();
        assert_eq!(cmd[1], "soga_conn_77");
        assert_eq!(cmd[5], "1");
        assert_eq!(cmd[6], "203.0.113.0");
        assert!(
            lim.active_subnets
                .get(&(77, "203.0.113.0".to_owned()))
                .is_some_and(|e| e.verified && !e.needs_sync)
        );

        drop(alive_stream);
        assert!(lim.active_subnets.is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn test_r2_ssr_cid_overwrites_on_client_restart_and_prevents_3_devices_on_limit_2() {
        use parking_lot::Mutex as SyncMutex;
        use tokio::io::BufReader;
        use tokio::io::AsyncBufReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let redis_hash: Arc<SyncMutex<HashSet<String>>> = Arc::new(SyncMutex::new(HashSet::new()));
        let hash_srv = Arc::clone(&redis_hash);

        let server = tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let hash_conn = Arc::clone(&hash_srv);
                tokio::spawn(async move {
                    let (rh, mut wh) = sock.into_split();
                    let mut reader = BufReader::new(rh);
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let Some(argc_str) = line.trim().strip_prefix('*') else {
                            line.clear();
                            continue;
                        };
                        let argc: usize = argc_str.parse().unwrap();
                        let mut cmd = Vec::with_capacity(argc);
                        for _ in 0..argc {
                            line.clear();
                            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                                return;
                            }
                            let blen: usize = line.trim().strip_prefix('$').unwrap().parse().unwrap();
                            let mut raw = vec![0u8; blen + 2];
                            if reader.read_exact(&mut raw).await.is_err() {
                                return;
                            }
                            cmd.push(String::from_utf8_lossy(&raw[..blen]).into_owned());
                        }
                        line.clear();
                        match cmd[0].to_ascii_uppercase().as_str() {
                            "CLIENT" | "SELECT" => {
                                let _ = wh.write_all(b"+OK\r\n").await;
                            }
                            "PING" => {
                                let _ = wh.write_all(b"+PONG\r\n").await;
                            }
                            "HKEYS" => {
                                let keys: Vec<String> = hash_conn.lock().iter().cloned().collect();
                                let mut resp = format!("*{}\r\n", keys.len()).into_bytes();
                                for k in keys {
                                    resp.extend_from_slice(
                                        format!("${}\r\n{}\r\n", k.len(), k).as_bytes(),
                                    );
                                }
                                let _ = wh.write_all(&resp).await;
                            }
                            "HSETEX" => {
                                // HSETEX key EX ttl FIELDS n f1 v1 ...
                                let mut idx = 6;
                                while idx + 1 < cmd.len() {
                                    hash_conn.lock().insert(cmd[idx].clone());
                                    idx += 2;
                                }
                                let _ = wh.write_all(b":1\r\n").await;
                            }
                            _ => {
                                let _ = wh.write_all(b"+OK\r\n").await;
                            }
                        }
                    }
                });
            }
        });

        let conf = RedisIpLimitConf {
            enable: true,
            addr: addr.to_string(),
            password: String::new(),
            db: 0,
            tls: false,
            expiry: 2,
        };
        let lim = RedisIpLimiter::new(&conf, 24, 64).unwrap();

        // 1. Device 1 (`198.51.100.10`) connects SSR TCP (`cid = 1001`) + native UDP (`None`) under `device_limit = 1`,
        //    then restarts SSR client (`cid = 1002`) while `"198.51.100.0"` is still in Redis!
        let ip1: IpAddr = "198.51.100.10".parse().unwrap();
        let (c1, _s1) = tokio::io::duplex(512);
        let tcp_old = lim.wrap_stream_with_cid(Box::new(c1), 88, ip1, 1, Some(1001));
        tokio::time::sleep(Duration::from_millis(40)).await;
        drop(tcp_old);
        // Simulate old TCP cid aged out of Redis while UDP `"198.51.100.0"` remains active in Redis
        {
            let mut h = redis_hash.lock();
            h.clear();
            h.insert("198.51.100.0".to_owned());
        }
        lim.short_cache.clear();

        let (c2, mut s2) = tokio::io::duplex(512);
        let mut tcp_restarted = lim.wrap_stream_with_cid(Box::new(c2), 88, ip1, 1, Some(1002));
        tokio::time::sleep(Duration::from_millis(50)).await;

        // `ip_ssr_cids` MUST have overwritten `1001` -> `1002`, so `tcp_restarted` is NOT cut off (`R2`)!
        s2.write_all(b"still-alive").await.unwrap();
        let mut buf = [0u8; 11];
        tcp_restarted.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"still-alive");

        // 2. Suppose `cid = 1002` roams to `203.0.113.20` under `device_limit = 2`, while a 2nd device stays on
        //    `198.51.100.10` (UDP) and a 3rd device tries from `192.0.2.30`: 3rd device MUST be rejected (`R2`)!
        let ip2: IpAddr = "203.0.113.20".parse().unwrap();
        let ip3: IpAddr = "192.0.2.30".parse().unwrap();
        let (c_roam, _s_roam) = tokio::io::duplex(512);
        let _roamed = lim.wrap_stream_with_cid(Box::new(c_roam), 88, ip2, 2, Some(1002));
        {
            let mut h = redis_hash.lock();
            h.clear();
            h.insert("198.51.100.0".to_owned()); // Device A (UDP on IP1)
            h.insert("203.0.113.0".to_owned());  // Device B (UDP on IP2, paired with cid 1002)
            h.insert("1002".to_owned());         // Device B (TCP cid 1002 on IP2)
        }
        lim.short_cache.clear();

        let (c_third, mut s_third) = tokio::io::duplex(512);
        let mut third_dev = lim.wrap_stream(Box::new(c_third), 88, ip3, 2);
        tokio::time::sleep(Duration::from_millis(60)).await;
        s_third.write_all(b"x").await.unwrap();
        let mut b1 = [0u8; 4];
        assert!(
            third_dev.read(&mut b1).await.is_err(),
            "3rd device must be cut off under device_limit=2 even after cid roamed IPs (R2)"
        );

        // 3. `S3`: Verify O(1) reverse index `ssr_cid_ips` stays strictly synchronized on cid replacement,
        //    IP roaming, and periodic timer `prune_expired_ssr_cids` cleanup without per-disconnect scans!
        assert_eq!(
            lim.ssr_cid_ips
                .get(&(88, "1002".to_owned()))
                .as_deref()
                .map(String::as_str),
            Some("203.0.113.0")
        );
        assert!(
            !lim.ssr_cid_ips.contains_key(&(88, "1001".to_owned())),
            "displaced old cid 1001 must be unlinked in O(1) from ssr_cid_ips"
        );
        drop(_roamed);
        drop(tcp_restarted);
        drop(third_dev);
        // Immediately after disconnect (`decrement_subnet`), periodic timer hasn't run yet (`S3`)
        let future_now = Instant::now() + Duration::from_secs(5);
        lim.prune_expired_ssr_cids(future_now);
        assert!(lim.ip_ssr_cids.is_empty());
        assert!(lim.ssr_cid_ips.is_empty());

        server.abort();
    }
}
