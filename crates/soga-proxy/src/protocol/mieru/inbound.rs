use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use dashmap::DashMap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use soga_crypto::aead::increment_nonce_be;
use soga_crypto::{AeadCipher, ShardedBloomReplayFilter, TimedExactReplayFilter};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::candidates::{
    BanConfig, BanTracker, InflightIpMap, InflightLeaderState, InflightRole,
    TRIAL_CANCEL_POLL_STRIDE, TRIAL_QUEUE_DEADLINE, global_trial_semaphore, is_uid_excluded,
    recv_inflight_leader_state,
};
use crate::drain::drain_until_eof;
use crate::ip_cache::IpUserCache;
use crate::protocol::mieru::entropy::TrafficPattern;
use crate::protocol::mieru::secret::{MIERU_NONCE_LEN, MieruUserEntry};
use crate::protocol::mieru::segment::{MIERU_HEADER_WIRE_LEN, MIERU_MIN_PACKET_LEN, SegmentMetadata};
use crate::protocol::mieru::tcp::{now_unix_secs, spawn_server_tcp_underlay_with_cancel};
use crate::protocol::mieru::udp::{MieruServerUdpSession, spawn_mieru_udp_listener_managed};
use crate::user::ProxyUser;
use crate::{
    BoxFuture, BoxStream, ConnectionMeta, InboundOutcome, InboundProtocolHandler, UserManager,
    canonical_ip,
};

const HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Mieru v3 underlay transport mode (`TCP`, `UDP`, or `Both`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MieruTransport {
    #[default]
    Tcp,
    Udp,
    Both,
}

impl MieruTransport {
    pub fn from_name(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "tcp" | "stream" => Ok(Self::Tcp),
            "udp" | "packet" | "dgram" => Ok(Self::Udp),
            "both" | "tcp+udp" | "all" => Ok(Self::Both),
            other => bail!("unsupported mieru transport '{other}'"),
        }
    }

    pub const fn includes_tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::Both)
    }

    pub const fn includes_udp(self) -> bool {
        matches!(self, Self::Udp | Self::Both)
    }
}

/// Parses Mieru port specifications supporting single ports and ranges (e.g. `"2012-2022,2050"`).
pub fn parse_port_ranges(spec: &str) -> Result<Vec<u16>> {
    let mut ports = Vec::new();
    for raw_part in spec.split([',', ';']) {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = part.split_once('-') {
            let start: u16 = start_s.trim().parse()?;
            let end: u16 = end_s.trim().parse()?;
            if start == 0 || end == 0 || start > end {
                bail!("invalid mieru port range '{part}'");
            }
            for p in start..=end {
                if !ports.contains(&p) {
                    ports.push(p);
                }
            }
        } else {
            let p: u16 = part.parse()?;
            if p == 0 {
                bail!("invalid mieru port 0");
            }
            if !ports.contains(&p) {
                ports.push(p);
            }
        }
    }
    if ports.is_empty() {
        bail!("empty mieru port specification");
    }
    Ok(ports)
}

/// Configuration for [`MieruInbound`].
#[derive(Clone, Debug)]
pub struct MieruInboundConfig {
    /// Port or port-range specification (e.g. `"2012-2022"`).
    pub port_spec: String,
    /// Underlay transport mode (`Tcp`, `Udp`, or `Both`).
    pub transport: MieruTransport,
    /// Require the 4-byte SHA-256 nonce user hint tag (`mieru_force_user_hint`).
    pub force_user_hint: bool,
    /// Optional server `TrafficPattern` (controls server outbound padding & low-entropy mode).
    pub traffic_pattern: Option<Arc<TrafficPattern>>,
    /// First-segment handshake read timeout (defaults to 30 seconds).
    pub handshake_timeout: Duration,
    /// Wrong-password IP ban settings (`invalid_access`).
    pub invalid_access: crate::candidates::BanConfig,
    /// Shared persistent sharded MRU IP->UID hint cache (`IpUserCache`).
    pub ip_cache: Option<Arc<crate::ip_cache::IpUserCache>>,
}

impl Default for MieruInboundConfig {
    fn default() -> Self {
        Self {
            port_spec: "2012".to_string(),
            transport: MieruTransport::Tcp,
            force_user_hint: false,
            traffic_pattern: None,
            handshake_timeout: HANDSHAKE_READ_TIMEOUT,
            invalid_access: BanConfig::default(),
            ip_cache: None,
        }
    }
}

/// Immutable O(1)-indexed Mieru user snapshot shared lock-freely across TCP and UDP listeners.
#[derive(Default)]
pub struct MieruUserSnapshot {
    pub entries: Vec<Arc<MieruUserEntry>>,
    pub by_uid: HashMap<u32, Arc<MieruUserEntry>>,
}

impl MieruUserSnapshot {
    pub fn from_users(list: &[ProxyUser], prev: Option<&Self>) -> Self {
        let mut entries = Vec::with_capacity(list.len());
        let mut by_uid = HashMap::with_capacity(list.len());

        for u in list {
            let entry = if let Some(prev_snap) = prev
                && let Some(existing) = prev_snap.by_uid.get(&u.id)
                && existing.user.as_ref() == u
            {
                Arc::clone(existing)
            } else {
                Arc::new(MieruUserEntry::from_proxy_user(Arc::new(u.clone())))
            };
            by_uid.insert(u.id, Arc::clone(&entry));
            entries.push(entry);
        }

        Self { entries, by_uid }
    }
}

#[inline]
fn try_tcp_user_entry(
    entry: &Arc<MieruUserEntry>,
    force_user_hint: bool,
    nonce: &[u8; MIERU_NONCE_LEN],
    enc_hdr: &[u8; MIERU_HEADER_WIRE_LEN],
    now_secs: u64,
) -> Option<(Arc<AeadCipher>, SegmentMetadata)> {
    if force_user_hint && !entry.matches_nonce_tag(nonce) {
        return None;
    }
    let ciphers = entry.ciphers_for_time(now_secs as i64).ok()?;
    for cipher in ciphers {
        let mut scratch = *enc_hdr;
        if let Ok(plain) = cipher.open_in_place(nonce, &[], &mut scratch)
            && let Ok(meta) = SegmentMetadata::unmarshal_at(plain, now_secs)
        {
            return Some((cipher, meta));
        }
    }
    None
}

/// RAII guard cancelling and aborting all active Mieru multi-port TCP/UDP listener tasks when dropped.
pub struct MieruListenerGuard {
    cancel: CancellationToken,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl MieruListenerGuard {
    pub fn close(&self) {
        self.cancel.cancel();
        for t in &self.tasks {
            t.abort();
        }
    }

    /// Cancels all TCP/UDP listener tasks and awaits their termination so bound sockets
    /// (including child UDP session writer tasks) are guaranteed closed before returning.
    pub async fn shutdown(&mut self) {
        self.cancel.cancel();
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for MieruListenerGuard {
    fn drop(&mut self) {
        self.close();
    }
}

/// Mieru v3 Inbound Handler supporting TCP, v3 native UDP, port ranges (`"2012-2022"`),
/// 4-byte SHA-256 user hint pre-filtering, persistent `IpUserCache`, `InflightIpMap` Singleflight,
/// `spawn_blocking` trial decryption, and automatic low-entropy decoding.
type WeakUdpSessionMap = Weak<DashMap<SocketAddr, Arc<MieruServerUdpSession>>>;

pub struct MieruInbound {
    config: MieruInboundConfig,
    users: Arc<ArcSwap<MieruUserSnapshot>>,
    user_manager: Arc<UserManager>,
    udp_peer_maps: Mutex<Vec<WeakUdpSessionMap>>,
    ip_cache: Arc<IpUserCache>,
    ban_tracker: Arc<BanTracker>,
    inflight: InflightIpMap,
    tcp_replay: Arc<ShardedBloomReplayFilter>,
    udp_replay: Arc<TimedExactReplayFilter>,
}

impl MieruInbound {
    pub fn new(config: MieruInboundConfig, initial_users: &[ProxyUser]) -> Self {
        let snap = MieruUserSnapshot::from_users(initial_users, None);
        let ip_cache = config
            .ip_cache
            .clone()
            .unwrap_or_else(|| Arc::new(IpUserCache::default()));
        let ban_tracker = Arc::new(BanTracker::new(config.invalid_access));
        Self {
            config,
            users: Arc::new(ArcSwap::from_pointee(snap)),
            user_manager: Arc::new(UserManager::from_users(initial_users)),
            udp_peer_maps: Mutex::new(Vec::new()),
            ip_cache,
            ban_tracker,
            inflight: InflightIpMap::new(),
            tcp_replay: Arc::new(ShardedBloomReplayFilter::with_capacity(100_000)),
            udp_replay: Arc::new(TimedExactReplayFilter::new(120)),
        }
    }

    #[inline]
    pub fn ip_cache(&self) -> &Arc<IpUserCache> {
        &self.ip_cache
    }

    #[inline]
    pub fn is_ip_banned(&self, ip: IpAddr) -> bool {
        self.ban_tracker.is_banned(ip)
    }

    /// Authenticates the 72-byte initial TCP segment (`24B Nonce + 48B EncryptedHeader`) using:
    /// 1. `BanTracker` pre-handshake gate,
    /// 2. Read-only Bloom replay pre-check (`check_readonly`),
    /// 3. `IpUserCache::get_hints` 64-UID MRU `O(1)` lookup in `snap.by_uid`,
    /// 4. `InflightIpMap` same-IP Singleflight Leader/Follower coalescing,
    /// 5. No-Timer `global_trial_semaphore()` + `queued_at.elapsed() > 5s` check,
    /// 6. `tokio::task::spawn_blocking` worker scan prioritizing 4-byte `SHA256(username || nonce[0..16])[0..4]` matches.
    async fn authenticate_first_tcp_segment(
        &self,
        client_ip: IpAddr,
        first72: &[u8; MIERU_MIN_PACKET_LEN],
    ) -> Result<(
        Arc<MieruUserEntry>,
        Arc<AeadCipher>,
        [u8; MIERU_NONCE_LEN],
        SegmentMetadata,
    )> {
        if self.ban_tracker.is_banned(client_ip) {
            bail!("mieru client ip banned");
        }

        let mut nonce = [0u8; MIERU_NONCE_LEN];
        nonce.copy_from_slice(&first72[..MIERU_NONCE_LEN]);
        let mut enc_hdr = [0u8; MIERU_HEADER_WIRE_LEN];
        enc_hdr.copy_from_slice(&first72[MIERU_NONCE_LEN..MIERU_MIN_PACKET_LEN]);

        if self.tcp_replay.check_readonly(first72) {
            self.ban_tracker.record_fail(client_ip);
            bail!("mieru replay attack detected");
        }

        let now_secs = now_unix_secs();
        let snap = self.users.load_full();
        let force_user_hint = self.config.force_user_hint;

        // Stage 4: O(1) IpUserCache 64-UID MRU fast path (`snap.by_uid` HashMap lookup!)
        let mut excluded_uids: SmallVec<[u32; 8]> = SmallVec::new();
        for hint_uid in self.ip_cache.get_hints(client_ip) {
            if is_uid_excluded(hint_uid, &excluded_uids) {
                continue;
            }
            if let Some(entry) = snap.by_uid.get(&hint_uid) {
                if let Some((cipher, meta)) =
                    try_tcp_user_entry(entry, force_user_hint, &nonce, &enc_hdr, now_secs)
                {
                    if !self.tcp_replay.insert(first72) {
                        self.ban_tracker.record_fail(client_ip);
                        bail!("mieru replay attack detected");
                    }
                    self.ip_cache.record(client_ip, hint_uid);
                    self.ban_tracker.clear(client_ip);
                    let mut next_nonce = nonce;
                    increment_nonce_be(&mut next_nonce);
                    return Ok((Arc::clone(entry), cipher, next_nonce, meta));
                }
                excluded_uids.push(hint_uid);
            }
        }

        // Stage 5: Same-IP `tokio::sync::watch` Singleflight Leader/Follower election
        let mut leader_guard = match self.inflight.acquire_or_subscribe(client_ip) {
            InflightRole::Leader(guard) => Some(guard),
            InflightRole::Follower(mut rx) => match recv_inflight_leader_state(&mut rx).await {
                InflightLeaderState::Exhausted => bail!("mieru decrypt failed: no matching user"),
                InflightLeaderState::Matched(leader_uid) => {
                    if !is_uid_excluded(leader_uid, &excluded_uids)
                        && let Some(entry) = snap.by_uid.get(&leader_uid)
                    {
                        if let Some((cipher, meta)) = try_tcp_user_entry(
                            entry,
                            force_user_hint,
                            &nonce,
                            &enc_hdr,
                            now_secs,
                        ) {
                            if !self.tcp_replay.insert(first72) {
                                self.ban_tracker.record_fail(client_ip);
                                bail!("mieru replay attack detected");
                            }
                            self.ip_cache.record(client_ip, leader_uid);
                            self.ban_tracker.clear(client_ip);
                            let mut next_nonce = nonce;
                            increment_nonce_be(&mut next_nonce);
                            return Ok((Arc::clone(entry), cipher, next_nonce, meta));
                        }
                        excluded_uids.push(leader_uid);
                    }
                    None
                }
                InflightLeaderState::Aborted | InflightLeaderState::Pending => None,
            },
        };

        if snap.entries.is_empty() {
            if let Some(guard) = leader_guard.take() {
                guard.finish_exhausted();
            }
            self.ban_tracker.record_fail(client_ip);
            bail!("mieru decrypt failed: no matching user");
        }

        // Stage 6 & 7: No-Timer `global_trial_semaphore()` + `queued_at.elapsed() > 5s` check
        let queued_at = Instant::now();
        let permit = match Arc::clone(global_trial_semaphore()).acquire_owned().await {
            Ok(permit) => {
                if queued_at.elapsed() > TRIAL_QUEUE_DEADLINE {
                    drop(permit);
                    if let Some(guard) = leader_guard.take() {
                        guard.finish_aborted();
                    }
                    bail!("mieru tcp trial decryption queue timeout");
                }
                permit
            }
            Err(_) => {
                if let Some(guard) = leader_guard.take() {
                    guard.finish_aborted();
                }
                bail!("mieru tcp trial decryption semaphore closed");
            }
        };

        if self.ban_tracker.is_banned(client_ip) {
            drop(permit);
            if let Some(guard) = leader_guard.take() {
                guard.finish_aborted();
            }
            bail!("mieru client ip banned");
        }

        // Stage 8: Offload 4-byte SHA-256 tag pre-filter + PBKDF2/XChaCha20-Poly1305 scan to `spawn_blocking`
        let (cancel_probe_tx, _cancel_anchor_rx) = oneshot::channel::<()>();
        let ban_for_worker = Arc::clone(&self.ban_tracker);

        enum TcpScanOutcome {
            Matched(Arc<MieruUserEntry>, Arc<AeadCipher>, SegmentMetadata),
            UserHintRequired,
            NoMatch,
            Cancelled,
        }

        let join_res = tokio::task::spawn_blocking(move || {
            let mut failed_trials = 0usize;
            let mut saw_any_tag_match = false;

            // Pass 1: 4-byte SHA-256 nonce user hint tag matches
            for entry in &snap.entries {
                let uid = entry.user.id;
                if is_uid_excluded(uid, &excluded_uids) {
                    continue;
                }
                if !entry.matches_nonce_tag(&nonce) {
                    continue;
                }
                saw_any_tag_match = true;
                if failed_trials != 0
                    && failed_trials % TRIAL_CANCEL_POLL_STRIDE == 0
                    && (cancel_probe_tx.is_closed() || ban_for_worker.is_banned(client_ip))
                {
                    return TcpScanOutcome::Cancelled;
                }
                if let Some((cipher, meta)) =
                    try_tcp_user_entry(entry, false, &nonce, &enc_hdr, now_secs)
                {
                    return TcpScanOutcome::Matched(Arc::clone(entry), cipher, meta);
                }
                failed_trials += 1;
            }

            if force_user_hint {
                return if saw_any_tag_match {
                    TcpScanOutcome::NoMatch
                } else {
                    TcpScanOutcome::UserHintRequired
                };
            }

            // Pass 2: Untagged fallback scan when `force_user_hint == false`
            for entry in &snap.entries {
                let uid = entry.user.id;
                if is_uid_excluded(uid, &excluded_uids) || entry.matches_nonce_tag(&nonce) {
                    continue;
                }
                if failed_trials != 0
                    && failed_trials % TRIAL_CANCEL_POLL_STRIDE == 0
                    && (cancel_probe_tx.is_closed() || ban_for_worker.is_banned(client_ip))
                {
                    return TcpScanOutcome::Cancelled;
                }
                if let Some((cipher, meta)) =
                    try_tcp_user_entry(entry, false, &nonce, &enc_hdr, now_secs)
                {
                    return TcpScanOutcome::Matched(Arc::clone(entry), cipher, meta);
                }
                failed_trials += 1;
            }

            TcpScanOutcome::NoMatch
        })
        .await;

        drop(permit);

        match join_res {
            Ok(TcpScanOutcome::Matched(entry, cipher, meta)) => {
                let uid = entry.user.id;
                if let Some(guard) = leader_guard.take() {
                    guard.finish_matched(uid);
                }
                if !self.tcp_replay.insert(first72) {
                    self.ban_tracker.record_fail(client_ip);
                    bail!("mieru replay attack detected");
                }
                self.ip_cache.record(client_ip, uid);
                self.ban_tracker.clear(client_ip);
                let mut next_nonce = nonce;
                increment_nonce_be(&mut next_nonce);
                Ok((entry, cipher, next_nonce, meta))
            }
            Ok(TcpScanOutcome::UserHintRequired) => {
                if let Some(guard) = leader_guard.take() {
                    guard.finish_exhausted();
                }
                self.ban_tracker.record_fail(client_ip);
                bail!("user hint required but not present")
            }
            Ok(TcpScanOutcome::NoMatch) => {
                if let Some(guard) = leader_guard.take() {
                    guard.finish_exhausted();
                }
                self.ban_tracker.record_fail(client_ip);
                bail!("mieru decrypt failed: no matching user")
            }
            Ok(TcpScanOutcome::Cancelled) | Err(_) => {
                if let Some(guard) = leader_guard.take() {
                    guard.finish_aborted();
                }
                bail!("mieru tcp trial decryption cancelled")
            }
        }
    }

    /// Binds v3 native Mieru UDP listeners across `ports` on `bind_ip` (`MieruTransport::Udp` / `Both`).
    pub async fn start_udp_only_listeners(
        self: &Arc<Self>,
        bind_ip: IpAddr,
        ports: &[u16],
    ) -> Result<(
        Vec<SocketAddr>,
        mpsc::Receiver<InboundOutcome>,
        MieruListenerGuard,
    )> {
        let parsed_fallback;
        let port_list: &[u16] = if ports.is_empty() {
            parsed_fallback = parse_port_ranges(&self.config.port_spec)?;
            &parsed_fallback
        } else {
            ports
        };

        let (outcomes_tx, outcomes_rx) = mpsc::channel::<InboundOutcome>(1024);
        let mut bound_addrs = Vec::new();
        // RAII rollback guard: cancels and aborts any already-spawned port listeners if a subsequent bind fails.
        let mut guard = MieruListenerGuard {
            cancel: CancellationToken::new(),
            tasks: Vec::new(),
        };

        for &port in port_list {
            let bind_sa = SocketAddr::new(bind_ip, port);
            let udp_sock = Arc::new(UdpSocket::bind(bind_sa).await?);
            let local_sa = udp_sock.local_addr()?;
            if !bound_addrs.contains(&local_sa) {
                bound_addrs.push(local_sa);
            }
            let peer_sessions = Arc::new(DashMap::new());
            {
                let mut maps = self.udp_peer_maps.lock();
                maps.retain(|w| w.strong_count() > 0);
                maps.push(Arc::downgrade(&peer_sessions));
            }
            guard.tasks.push(spawn_mieru_udp_listener_managed(
                udp_sock,
                Arc::clone(&self.users),
                Some(Arc::clone(&self.user_manager)),
                peer_sessions,
                guard.cancel.clone(),
                self.config.force_user_hint,
                self.config.traffic_pattern.clone(),
                Arc::clone(&self.udp_replay),
                Arc::clone(&self.ip_cache),
                Arc::clone(&self.ban_tracker),
                self.inflight.clone(),
                outcomes_tx.clone(),
            ));
        }

        Ok((bound_addrs, outcomes_rx, guard))
    }

    /// Binds all configured TCP and/or v3 native UDP port ranges (e.g. `"2012-2022"`) on `bind_ip`
    /// and yields multiplexed TCP streams and UDP datagram outcomes.
    pub async fn start_listeners(
        self: &Arc<Self>,
        bind_ip: IpAddr,
    ) -> Result<(
        Vec<SocketAddr>,
        mpsc::Receiver<InboundOutcome>,
        MieruListenerGuard,
    )> {
        let ports = parse_port_ranges(&self.config.port_spec)?;
        let (outcomes_tx, outcomes_rx) = mpsc::channel::<InboundOutcome>(1024);
        let mut bound_addrs = Vec::new();
        // RAII rollback guard: cancels and aborts any already-spawned TCP/UDP port tasks on mid-loop bind error.
        let mut guard = MieruListenerGuard {
            cancel: CancellationToken::new(),
            tasks: Vec::new(),
        };

        for port in ports {
            let bind_sa = SocketAddr::new(bind_ip, port);

            if self.config.transport.includes_tcp() {
                let listener = TcpListener::bind(bind_sa).await?;
                let local_sa = listener.local_addr()?;
                bound_addrs.push(local_sa);
                let this = Arc::clone(self);
                let tx_tcp = outcomes_tx.clone();
                let cancel_tcp = guard.cancel.clone();

                guard.tasks.push(tokio::spawn(async move {
                    loop {
                        let accept_res = tokio::select! {
                            _ = cancel_tcp.cancelled() => break,
                            res = listener.accept() => res,
                        };
                        match accept_res {
                            Ok((sock, peer_sa)) => {
                                let _ = sock.set_nodelay(true);
                                let handler = Arc::clone(&this);
                                let tx_conn = tx_tcp.clone();
                                tokio::spawn(async move {
                                    let mut meta = ConnectionMeta::new(peer_sa, "tcp");
                                    meta.local_addr = Some(local_sa);
                                    if let Ok(InboundOutcome::MultiplexedSessions {
                                        mut sessions,
                                    }) = handler.handle_stream(Box::new(sock), meta).await
                                    {
                                        while let Some(item) = sessions.recv().await {
                                            if tx_conn.send(item).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                });
                            }
                            Err(_) => {
                                // Resilient EMFILE/ENFILE accept backoff matching `TcpInbound`
                                tokio::select! {
                                    _ = cancel_tcp.cancelled() => break,
                                    _ = tokio::time::sleep(Duration::from_millis(20)) => continue,
                                }
                            }
                        }
                    }
                }));
            }

            if self.config.transport.includes_udp() {
                let udp_sock = Arc::new(UdpSocket::bind(bind_sa).await?);
                let local_sa = udp_sock.local_addr()?;
                if !bound_addrs.contains(&local_sa) {
                    bound_addrs.push(local_sa);
                }
                let peer_sessions = Arc::new(DashMap::new());
                {
                    let mut maps = self.udp_peer_maps.lock();
                    maps.retain(|w| w.strong_count() > 0);
                    maps.push(Arc::downgrade(&peer_sessions));
                }
                guard.tasks.push(spawn_mieru_udp_listener_managed(
                    udp_sock,
                    Arc::clone(&self.users),
                    Some(Arc::clone(&self.user_manager)),
                    peer_sessions,
                    guard.cancel.clone(),
                    self.config.force_user_hint,
                    self.config.traffic_pattern.clone(),
                    Arc::clone(&self.udp_replay),
                    Arc::clone(&self.ip_cache),
                    Arc::clone(&self.ban_tracker),
                    self.inflight.clone(),
                    outcomes_tx.clone(),
                ));
            }
        }

        Ok((bound_addrs, outcomes_rx, guard))
    }
}

impl InboundProtocolHandler for MieruInbound {
    fn protocol_name(&self) -> &'static str {
        "mieru"
    }

    fn update_users(&self, users: &[ProxyUser]) {
        let prev = self.users.load_full();
        let next = Arc::new(MieruUserSnapshot::from_users(users, Some(&prev)));
        self.users.store(Arc::clone(&next));
        self.user_manager.update(users);

        let mut maps = self.udp_peer_maps.lock();
        maps.retain(|weak_map| {
            let Some(peer_sessions) = weak_map.upgrade() else {
                return false;
            };
            peer_sessions.retain(|_, sess| {
                let keep = next
                    .by_uid
                    .get(&sess.user_id())
                    .is_some_and(|entry| {
                        sess.master_secret()
                            .map(|ms| ms == entry.master_secret)
                            .unwrap_or(true)
                    })
                    && !sess.is_user_cancelled()
                    && self
                        .user_manager
                        .user_cancel_token(sess.user_id())
                        .is_some_and(|tok| !tok.is_cancelled());
                if !keep {
                    sess.shutdown();
                }
                keep
            });
            true
        });
    }

    fn handle_stream<'a>(
        &'a self,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundOutcome>> {
        Box::pin(async move {
            meta.vision_direct_control = None;
            let client_ip = canonical_ip(meta.effective_client_ip());

            if self.ban_tracker.is_banned(client_ip) {
                let _ = drain_until_eof(&mut stream).await;
                return Ok(InboundOutcome::Drained);
            }

            let mut first72 = [0u8; MIERU_MIN_PACKET_LEN];
            match tokio::time::timeout(
                self.config.handshake_timeout,
                stream.read_exact(&mut first72),
            )
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(_)) | Err(_) => return Ok(InboundOutcome::Drained),
            }

            let (user_entry, cipher, read_nonce, first_meta) =
                match self.authenticate_first_tcp_segment(client_ip, &first72).await {
                    Ok(ok) => ok,
                    Err(e) => {
                        if e.to_string().contains("user hint required") {
                            return Ok(InboundOutcome::Drained);
                        }
                        let _ = drain_until_eof(&mut stream).await;
                        return Ok(InboundOutcome::Drained);
                    }
                };

            let Some(user_cancel) = self.user_manager.user_cancel_token(user_entry.user.id) else {
                return Ok(InboundOutcome::Drained);
            };
            if user_cancel.is_cancelled() {
                return Ok(InboundOutcome::Drained);
            }

            meta.user_id = Some(user_entry.user.id);
            let (sessions_tx, sessions_rx) = mpsc::channel::<InboundOutcome>(128);

            spawn_server_tcp_underlay_with_cancel(
                stream,
                cipher,
                read_nonce,
                first_meta,
                user_entry.username.clone(),
                self.config.traffic_pattern.clone(),
                meta,
                sessions_tx,
                Some(user_cancel),
            );

            Ok(InboundOutcome::MultiplexedSessions {
                sessions: sessions_rx,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::io::AsyncWriteExt;

    use super::*;
    use crate::protocol::mieru::secret::{
        derive_master_secret, derive_time_bucket_cipher, generate_tagged_nonce,
        round_two_minute_slot,
    };
    use crate::protocol::mieru::segment::{ProtocolType, seal_stream_segment};
    use crate::user::PanelCredential;

    fn make_user(uid: u32) -> ProxyUser {
        ProxyUser {
            id: uid,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::UserPass {
                username: format!("mieru_tcp_u{uid}"),
                password: format!("mieru_tcp_pw{uid}"),
            },
        }
    }

    #[tokio::test]
    async fn test_mieru_tcp_ip_user_cache_o1_singleflight_and_ban_tracker() {
        let users: Vec<ProxyUser> = (1..=80u32).map(make_user).collect();
        let shared_cache = Arc::new(IpUserCache::new(Duration::from_secs(3600)));

        let inbound = Arc::new(MieruInbound::new(
            MieruInboundConfig {
                force_user_hint: false,
                ip_cache: Some(Arc::clone(&shared_cache)),
                invalid_access: BanConfig {
                    enable: true,
                    max_fails: 2,
                    window: Duration::from_secs(60),
                    ban_duration: Duration::from_secs(600),
                },
                ..Default::default()
            },
            &users,
        ));

        let cgnat_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50));
        let slot = round_two_minute_slot(now_unix_secs() as i64);

        // Two different users (`uid = 19` and `uid = 73`) on the same CGNAT IP authenticate & populate `shared_cache`
        for &uid in &[19u32, 73u32, 19u32] {
            let uname = format!("mieru_tcp_u{uid}");
            let pw = format!("mieru_tcp_pw{uid}");
            let master = derive_master_secret(&uname, &pw);
            let cipher = derive_time_bucket_cipher(&master, slot).unwrap();
            let mut nonce = generate_tagged_nonce(Some(uname.as_bytes()), None);
            let open_meta = SegmentMetadata::new_session_ctrl(
                ProtocolType::OpenSessionRequest,
                1,
                0,
                now_unix_secs(),
            );
            let frame =
                seal_stream_segment(&cipher, &mut nonce, true, open_meta, &[], None, false)
                    .unwrap();

            let (mut cli_io, srv_io) = tokio::io::duplex(8192);
            cli_io.write_all(&frame).await.unwrap();
            let meta = ConnectionMeta::new(SocketAddr::new(cgnat_ip, 33000 + uid as u16), "tcp");
            let outcome = inbound.handle_stream(Box::new(srv_io), meta).await.unwrap();
            assert!(matches!(outcome, InboundOutcome::MultiplexedSessions { .. }));
        }

        // MRU order `[19, 73]` stored in `shared_cache` and resolved in O(1) via `snap.by_uid`!
        assert_eq!(shared_cache.get_hints(cgnat_ip).as_slice(), &[19, 73]);

        // 3 consecutive bad handshakes from attacker IP (`count > max_fails == 2`) trigger IP ban
        let attacker_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 66));
        for round in 0..3u8 {
            let (mut cli_io, srv_io) = tokio::io::duplex(4096);
            cli_io
                .write_all(&[0x90 + round; MIERU_MIN_PACKET_LEN])
                .await
                .unwrap();
            cli_io.shutdown().await.unwrap();
            let meta =
                ConnectionMeta::new(SocketAddr::new(attacker_ip, 44000 + u16::from(round)), "tcp");
            let out = inbound.handle_stream(Box::new(srv_io), meta).await.unwrap();
            assert!(matches!(out, InboundOutcome::Drained));
        }
        assert!(inbound.is_ip_banned(attacker_ip));
    }

    #[tokio::test]
    async fn test_mieru_start_listeners_partial_bind_failure_rolls_back_without_port_leak() {
        let users = vec![make_user(1)];

        // Reserve port1 (free after drop) and keep port2 occupied by a live TCP+UDP socket!
        let tmp_tcp1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p1 = tmp_tcp1.local_addr().unwrap().port();
        drop(tmp_tcp1);

        let occupied_tcp2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p2 = occupied_tcp2.local_addr().unwrap().port();
        let occupied_udp2 = UdpSocket::bind(("127.0.0.1", p2)).await.unwrap();

        let inbound = Arc::new(MieruInbound::new(
            MieruInboundConfig {
                port_spec: format!("{p1},{p2}"),
                transport: MieruTransport::Both,
                ..Default::default()
            },
            &users,
        ));

        // 1. `start_listeners` binds `p1` (TCP+UDP), then fails on `p2` -> RAII guard must immediately
        //    cancel and abort `p1`'s spawned tasks so `p1` does not leak!
        assert!(
            inbound
                .start_listeners(IpAddr::V4(Ipv4Addr::LOCALHOST))
                .await
                .is_err()
        );
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        let rebind_tcp1 = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Ok(l) = TcpListener::bind(("127.0.0.1", p1)).await {
                    return l;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("rolled-back TCP port p1 must be released immediately");
        let rebind_udp1 = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Ok(s) = UdpSocket::bind(("127.0.0.1", p1)).await {
                    return s;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("rolled-back UDP port p1 must be released immediately");
        drop(rebind_tcp1);
        drop(rebind_udp1);

        // 2. `start_udp_only_listeners` binds `p1` UDP, then fails on `p2` UDP -> rolls back `p1` UDP!
        assert!(
            inbound
                .start_udp_only_listeners(IpAddr::V4(Ipv4Addr::LOCALHOST), &[p1, p2])
                .await
                .is_err()
        );
        let rebind_udp1_again = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Ok(s) = UdpSocket::bind(("127.0.0.1", p1)).await {
                    return s;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("rolled-back UDP-only port p1 must be released immediately");
        drop(rebind_udp1_again);
        drop(occupied_tcp2);
        drop(occupied_udp2);
    }
}
