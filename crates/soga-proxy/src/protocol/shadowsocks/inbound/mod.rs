pub mod aead;
pub mod aead2022;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use arc_swap::ArcSwap;
use bytes::Bytes;
use dashmap::DashMap;
use parking_lot::Mutex;
use soga_crypto::replay::{ShardedBloomReplayFilter, TimedExactReplayFilter};

use self::aead::{
    SsAeadUserSnapshot, decrypt_aead_udp_packet, decrypt_aead_udp_packet_async,
    encrypt_aead_udp_packet, handle_aead_tcp_stream,
};
use self::aead2022::{
    Ss2022UdpSessionState, Ss2022UserSnapshot, decrypt_ss2022_udp_packet,
    encrypt_ss2022_udp_packet, evict_expired_ss2022_udp_sessions, handle_ss2022_tcp_stream,
};
use super::{ShadowsocksMethod, decode_ss2022_psk};
use crate::candidates::{BanTracker, InflightIpMap};
use crate::ip_cache::IpUserCache;
use crate::{
    AsyncDatagram, BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, InboundOutcome,
    InboundProtocolHandler, ProxyUser, TargetAddr,
};

/// error message for banned Shadowsocks client IPs (, `@`).
pub const ERR_SS_IP_FORBIDDEN: &str = "ip is forbidden for too many invalid shadowsocks accesses";

#[derive(Clone, Debug)]
pub struct ShadowsocksInboundConfig {
    pub method: ShadowsocksMethod,
    /// Optional server-level `iPSK` for Shadowsocks-2022 EIH multi-user mode.
    pub server_psk: Option<String>,
    pub invalid_access: crate::candidates::BanConfig,
    pub ip_cache: Option<Arc<crate::ip_cache::IpUserCache>>,
}

enum InboundEngine {
    Aead {
        kind: soga_crypto::aead::AeadCipherKind,
        users: ArcSwap<SsAeadUserSnapshot>,
        replay_filter: ShardedBloomReplayFilter,
        ip_cache: Arc<IpUserCache>,
        inflight: InflightIpMap,
        ban_tracker: Arc<BanTracker>,
    },
    Aead2022 {
        kind: soga_crypto::aead::AeadCipherKind,
        server_i_psk: Option<Vec<u8>>,
        users: ArcSwap<Ss2022UserSnapshot>,
        replay_filter: TimedExactReplayFilter,
        ban_tracker: Arc<BanTracker>,
        udp_sessions: DashMap<u64, Arc<Mutex<Ss2022UdpSessionState>>>,
        uid_last_session: DashMap<u32, u64>,
        peer_uid_last_session: DashMap<(SocketAddr, u32), u64>,
        last_udp_gc: Mutex<Instant>,
    },
}

impl InboundEngine {
    async fn decrypt_udp_packet_async(
        &self,
        packet: Bytes,
        wire_peer: Option<SocketAddr>,
        client_ip: IpAddr,
    ) -> Result<(u32, TargetAddr, Bytes)> {
        match self {
            Self::Aead {
                kind,
                users,
                ip_cache,
                inflight,
                ban_tracker,
                ..
            } => {
                let snap = users.load_full();
                decrypt_aead_udp_packet_async(
                    *kind,
                    snap,
                    ip_cache,
                    inflight,
                    ban_tracker,
                    client_ip,
                    packet,
                )
                .await
            }
            Self::Aead2022 {
                kind,
                server_i_psk,
                users,
                ban_tracker,
                udp_sessions,
                uid_last_session,
                peer_uid_last_session,
                last_udp_gc,
                ..
            } => {
                let snap = users.load();
                decrypt_ss2022_udp_packet(
                    *kind,
                    server_i_psk.as_deref(),
                    &snap,
                    ban_tracker,
                    udp_sessions,
                    uid_last_session,
                    peer_uid_last_session,
                    last_udp_gc,
                    wire_peer,
                    client_ip,
                    &packet,
                )
            }
        }
    }

    fn decrypt_udp_packet(
        &self,
        packet: &[u8],
        wire_peer: Option<SocketAddr>,
        client_ip: IpAddr,
    ) -> Result<(u32, TargetAddr, Bytes)> {
        match self {
            Self::Aead {
                kind,
                users,
                ip_cache,
                ban_tracker,
                ..
            } => {
                let snap = users.load();
                decrypt_aead_udp_packet(*kind, &snap, ip_cache, ban_tracker, client_ip, packet)
            }
            Self::Aead2022 {
                kind,
                server_i_psk,
                users,
                ban_tracker,
                udp_sessions,
                uid_last_session,
                peer_uid_last_session,
                last_udp_gc,
                ..
            } => {
                let snap = users.load();
                decrypt_ss2022_udp_packet(
                    *kind,
                    server_i_psk.as_deref(),
                    &snap,
                    ban_tracker,
                    udp_sessions,
                    uid_last_session,
                    peer_uid_last_session,
                    last_udp_gc,
                    wire_peer,
                    client_ip,
                    packet,
                )
            }
        }
    }

    fn encrypt_udp_packet(
        &self,
        uid: u32,
        wire_peer: Option<SocketAddr>,
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<Bytes> {
        match self {
            Self::Aead { kind, users, .. } => {
                let snap = users.load();
                let user = snap
                    .by_uid
                    .get(&uid)
                    .ok_or_else(|| anyhow!("unknown shadowsocks aead uid {uid}"))?;
                encrypt_aead_udp_packet(*kind, &user.master_key, target, payload)
            }
            Self::Aead2022 {
                kind,
                users,
                udp_sessions,
                uid_last_session,
                peer_uid_last_session,
                ..
            } => {
                let snap = users.load();
                let user = snap
                    .by_uid
                    .get(&uid)
                    .ok_or_else(|| anyhow!("unknown shadowsocks 2022 uid {uid}"))?;
                encrypt_ss2022_udp_packet(
                    *kind,
                    user,
                    udp_sessions,
                    uid_last_session,
                    peer_uid_last_session,
                    wire_peer,
                    target,
                    payload,
                )
            }
        }
    }

    fn evict_expired_udp_sessions(&self, max_idle: Duration) {
        if let Self::Aead2022 {
            udp_sessions,
            uid_last_session,
            peer_uid_last_session,
            ..
        } = self
        {
            evict_expired_ss2022_udp_sessions(
                udp_sessions,
                uid_last_session,
                peer_uid_last_session,
                max_idle,
            );
        }
    }
}

/// Complete Shadowsocks (Classic AEAD + SIP022 SS2022 + EIH) inbound handler.
pub struct ShadowsocksInbound {
    engine: Arc<InboundEngine>,
}

impl ShadowsocksInbound {
    pub fn new(config: ShadowsocksInboundConfig, initial_users: &[ProxyUser]) -> Result<Self> {
        let ban_tracker = Arc::new(BanTracker::new(config.invalid_access));
        let engine = match config.method {
            ShadowsocksMethod::Aead(kind) => {
                let ip_cache = config
                    .ip_cache
                    .unwrap_or_else(|| Arc::new(IpUserCache::default()));
                InboundEngine::Aead {
                    kind,
                    users: ArcSwap::from_pointee(SsAeadUserSnapshot::from_users(
                        initial_users,
                        kind,
                        None,
                    )),
                    replay_filter: ShardedBloomReplayFilter::with_capacity(65_536),
                    ip_cache,
                    inflight: InflightIpMap::new(),
                    ban_tracker,
                }
            }
            ShadowsocksMethod::Aead2022(kind) => {
                let server_i_psk = match &config.server_psk {
                    Some(s) if !s.trim().is_empty() => Some(decode_ss2022_psk(s, kind.key_len())?),
                    _ => None,
                };
                InboundEngine::Aead2022 {
                    kind,
                    server_i_psk,
                    users: ArcSwap::from_pointee(Ss2022UserSnapshot::from_users(
                        initial_users,
                        kind,
                        None,
                    )),
                    replay_filter: TimedExactReplayFilter::new(60),
                    ban_tracker,
                    udp_sessions: DashMap::new(),
                    uid_last_session: DashMap::new(),
                    peer_uid_last_session: DashMap::new(),
                    last_udp_gc: Mutex::new(Instant::now()),
                }
            }
        };
        Ok(Self {
            engine: Arc::new(engine),
        })
    }

    /// Returns the active [`IpUserCache`] handle for Classic AEAD multi-user engines.
    pub fn ip_cache(&self) -> Option<&Arc<IpUserCache>> {
        match self.engine.as_ref() {
            InboundEngine::Aead { ip_cache, .. } => Some(ip_cache),
            InboundEngine::Aead2022 { .. } => None,
        }
    }

    /// Asynchronously authenticates and decrypts a single Shadowsocks UDP datagram across AEAD and SS2022/EIH,
    /// recording per-`(wire_peer, uid)` SS2022 session mappings so multi-device / multi-socket clients never collide.
    pub async fn decrypt_udp_packet_from_peer(
        &self,
        packet: Bytes,
        wire_peer: SocketAddr,
        client_ip: IpAddr,
    ) -> Result<(u32, TargetAddr, Bytes)> {
        self.engine
            .decrypt_udp_packet_async(packet, Some(wire_peer), client_ip)
            .await
    }

    /// Asynchronously authenticates and decrypts a single Shadowsocks UDP datagram across AEAD and SS2022/EIH,
    /// offloading uncached multi-user AEAD scans onto `spawn_blocking` behind `global_trial_semaphore()`.
    pub async fn decrypt_udp_packet_async(
        &self,
        packet: Bytes,
        client_ip: IpAddr,
    ) -> Result<(u32, TargetAddr, Bytes)> {
        self.engine
            .decrypt_udp_packet_async(packet, None, client_ip)
            .await
    }

    /// Synchronously authenticates and decrypts a single Shadowsocks UDP datagram across AEAD and SS2022/EIH.
    pub fn decrypt_udp_packet(
        &self,
        packet: &[u8],
        client_ip: IpAddr,
    ) -> Result<(u32, TargetAddr, Bytes)> {
        self.engine.decrypt_udp_packet(packet, None, client_ip)
    }

    /// Encrypts a server->client Shadowsocks UDP response datagram for `(wire_peer, uid)`,
    /// looking up `peer_uid_last_session` first before falling back to `uid_last_session`.
    pub fn encrypt_udp_packet_to_peer(
        &self,
        uid: u32,
        wire_peer: SocketAddr,
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<Bytes> {
        self.engine
            .encrypt_udp_packet(uid, Some(wire_peer), target, payload)
    }

    /// Encrypts a server->client Shadowsocks UDP response datagram for user `uid`.
    pub fn encrypt_udp_packet(
        &self,
        uid: u32,
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<Bytes> {
        self.engine.encrypt_udp_packet(uid, None, target, payload)
    }

    /// Evicts idle SIP022 Shadowsocks-2022 UDP sessions and cleans stale `uid_last_session` / `peer_uid_last_session` entries.
    pub fn evict_expired_udp_sessions(&self, max_idle: Duration) {
        self.engine.evict_expired_udp_sessions(max_idle);
    }

    #[cfg(test)]
    pub(crate) fn ss2022_udp_session_counts(&self) -> (usize, usize) {
        match self.engine.as_ref() {
            InboundEngine::Aead2022 {
                udp_sessions,
                uid_last_session,
                ..
            } => (udp_sessions.len(), uid_last_session.len()),
            InboundEngine::Aead { .. } => (0, 0),
        }
    }

    #[cfg(test)]
    pub(crate) fn ss2022_peer_udp_session_count(&self) -> usize {
        match self.engine.as_ref() {
            InboundEngine::Aead2022 {
                peer_uid_last_session,
                ..
            } => peer_uid_last_session.len(),
            InboundEngine::Aead { .. } => 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn force_age_ss2022_udp_sessions_for_test(&self, age: Duration) {
        if let InboundEngine::Aead2022 {
            udp_sessions,
            last_udp_gc,
            ..
        } = self.engine.as_ref()
        {
            let backdated = Instant::now().checked_sub(age).unwrap();
            for entry in udp_sessions.iter() {
                entry.value().lock().last_active = backdated;
            }
            *last_udp_gc.lock() = backdated;
        }
    }
}

struct SsTunnelDatagram {
    inner: BoxDatagram,
    engine: Arc<InboundEngine>,
    wire_peer: SocketAddr,
    client_ip: IpAddr,
    authed_uid: u32,
    first_packet: Mutex<Option<(Bytes, TargetAddr)>>,
}

impl AsyncDatagram for SsTunnelDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let encrypted = self
                .engine
                .encrypt_udp_packet(self.authed_uid, Some(self.wire_peer), target, payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            self.inner.send_to(&encrypted, target).await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            if let Some(first) = self.first_packet.lock().take() {
                return Ok(first);
            }
            let (wire, _outer_target) = self.inner.recv_from().await?;
            let (pkt_uid, target, plain) = self
                .engine
                .decrypt_udp_packet_async(wire, Some(self.wire_peer), self.client_ip)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if pkt_uid != self.authed_uid {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "shadowsocks datagram from another user",
                ));
            }
            Ok((plain, target))
        })
    }
}

impl InboundProtocolHandler for ShadowsocksInbound {
    fn protocol_name(&self) -> &'static str {
        "shadowsocks"
    }

    fn handle_stream<'a>(
        &'a self,
        stream: BoxStream,
        meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundOutcome>> {
        Box::pin(async move {
            match self.engine.as_ref() {
                InboundEngine::Aead {
                    kind,
                    users,
                    replay_filter,
                    ip_cache,
                    inflight,
                    ban_tracker,
                } => {
                    let snap = users.load_full();
                    handle_aead_tcp_stream(
                        *kind,
                        snap,
                        replay_filter,
                        ip_cache,
                        inflight,
                        ban_tracker,
                        stream,
                        meta,
                    )
                    .await
                }
                InboundEngine::Aead2022 {
                    kind,
                    server_i_psk,
                    users,
                    replay_filter,
                    ban_tracker,
                    ..
                } => {
                    let snap = users.load_full();
                    handle_ss2022_tcp_stream(
                        *kind,
                        server_i_psk.as_deref(),
                        &snap,
                        replay_filter,
                        ban_tracker,
                        stream,
                        meta,
                    )
                    .await
                }
            }
        })
    }

    fn accept_tunnel_datagram<'a>(
        &'a self,
        inner: BoxDatagram,
        mut meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundOutcome>> {
        Box::pin(async move {
            let wire_peer = meta.peer_addr;
            let client_ip = meta.effective_client_ip();
            let (first_wire, _outer_target) = inner.recv_from().await?;
            let (authed_uid, first_target, first_plain) = self
                .engine
                .decrypt_udp_packet_async(first_wire, Some(wire_peer), client_ip)
                .await?;

            meta.user_id = Some(authed_uid);
            meta.network = "udp";
            meta.target = Some(first_target.clone());

            let wrapped = SsTunnelDatagram {
                inner,
                engine: Arc::clone(&self.engine),
                wire_peer,
                client_ip,
                authed_uid,
                first_packet: Mutex::new(Some((first_plain, first_target))),
            };
            Ok(InboundOutcome::Datagram {
                datagram: Box::new(wrapped),
                meta,
            })
        })
    }

    fn update_users(&self, list: &[ProxyUser]) {
        match self.engine.as_ref() {
            InboundEngine::Aead { kind, users, .. } => {
                let prev = users.load_full();
                let next = SsAeadUserSnapshot::from_users(list, *kind, Some(&prev));
                users.store(Arc::new(next));
            }
            InboundEngine::Aead2022 { kind, users, .. } => {
                let prev = users.load_full();
                let next = Ss2022UserSnapshot::from_users(list, *kind, Some(&prev));
                users.store(Arc::new(next));
            }
        }
    }
}
