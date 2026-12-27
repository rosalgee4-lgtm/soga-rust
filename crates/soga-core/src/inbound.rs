use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context as StdTaskContext, Poll as StdPoll};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use dashmap::DashMap;
use futures_util::task::noop_waker_ref;
use parking_lot::Mutex as SyncMutex;
use soga_config::{Conf, FallbackAddr, NodeSpec, ServerType};
use soga_crypto::aead::evp_bytes_to_key_md5;
use soga_panel::{MieruTransport as PanelMieruTransport, PanelNodeConfig, SimpleObfsMode as PanelSimpleObfsMode};
use soga_proxy::candidates::BanConfig;
use soga_proxy::chain::InboundChain;
use soga_proxy::ip_cache::IpUserCache;
use soga_proxy::protocol::anytls::padding::PaddingScheme;
use soga_proxy::protocol::anytls::{AnyTlsInbound, AnyTlsInboundConfig};
use soga_proxy::protocol::hysteria2::{
    Hysteria2Inbound, Hysteria2InboundConfig, Hysteria2ListenerGuard, MasqueradeConfig,
};
use soga_proxy::protocol::mieru::{
    MieruInbound, MieruInboundConfig, MieruListenerGuard, MieruTransport, TrafficPattern,
};
use soga_proxy::protocol::shadowsocks::{
    ShadowsocksInbound, ShadowsocksInboundConfig, ShadowsocksMethod,
};
use soga_proxy::protocol::socks::{Socks5BanConfig, Socks5Inbound, Socks5InboundConfig};
use soga_proxy::protocol::ssr::{SsrCipher, SsrInbound, SsrInboundConfig, SsrProtocol};
use soga_proxy::protocol::trojan::{TrojanInbound, TrojanInboundConfig};
use soga_proxy::protocol::vless::VlessInbound;
use soga_proxy::protocol::vmess::{VmessAuthMode, VmessInbound, VmessInboundConfig};
use soga_proxy::transport::grpc::{GrpcInboundConfig, accept_grpc_multiplexed};
use soga_proxy::transport::h2::{H2InboundConfig, accept_h2_multiplexed};
use soga_proxy::transport::http::{HttpInbound, HttpInboundConfig};
use soga_proxy::transport::proxy_protocol::{ParseStatus, ProxyProtocolInbound, try_parse_proxy_header};
use soga_proxy::transport::reality::{RealityInbound, RealityInboundConfig};
use soga_proxy::transport::simple_obfs::{
    SimpleObfsInbound, SimpleObfsInboundConfig, SimpleObfsMode,
};
use soga_proxy::transport::ssr_obfs::{SsrObfsInbound, SsrObfsInboundConfig, SsrObfsKind};
use soga_proxy::transport::tcp::{TcpInboundListener, TcpSocketOptions};
use soga_proxy::transport::tls::{
    EchServerInterceptor, EchTls13Credentials, TlsInbound, TlsInboundConfig,
    ensure_rustls_crypto_provider, register_ech_server_credentials, ring_crypto_provider,
};
use soga_proxy::transport::tunnel::{
    DEFAULT_QUIC_TUNNEL_ALPNS, TunnelAccepted, TunnelCipherMethod, TunnelInbound,
    TunnelInboundConfig, TunnelMuxKind, TunnelType, spawn_quic_tunnel_listener,
};
use soga_proxy::transport::udp::{UdpSocketOptions, ZeroIdleUdpListener};
use soga_proxy::transport::ws::{WsInbound, WsInboundConfig};
use soga_proxy::transport::xhttp::accept_xhttp_multiplexed;
use soga_proxy::{
    BoxStream, ConnectionMeta, InboundOutcome, InboundProtocolHandler, InboundTransportLayer,
    ProxyUser, RealityConfig, TargetAddr, TlsMode, TransportKind, XhttpConfig, canonical_ip,
};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info};

use crate::cert::ResolvedTlsMaterial;
use crate::dispatch::Dispatcher;
use crate::udp::{ChannelInboundDatagram, UdpNatTable};

const INBOUND_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ActivePortClaim {
    id: u64,
    spec: NodeSpec,
    ip: IpAddr,
}

static NEXT_PORT_CLAIM_ID: AtomicU64 = AtomicU64::new(1);
static ACTIVE_NODE_PORTS: LazyLock<DashMap<(u16, &'static str), Vec<ActivePortClaim>>> =
    LazyLock::new(DashMap::new);

fn normalize_bound_ip(ip: IpAddr) -> IpAddr {
    if ip.is_unspecified() {
        ip
    } else {
        canonical_ip(ip)
    }
}

fn bound_ips_overlap(a: IpAddr, b: IpAddr) -> bool {
    if a == b {
        return true;
    }
    match (a, b) {
        (IpAddr::V4(v4_a), IpAddr::V4(v4_b)) => v4_a.is_unspecified() || v4_b.is_unspecified(),
        (IpAddr::V6(v6_a), IpAddr::V6(v6_b)) => v6_a.is_unspecified() || v6_b.is_unspecified(),
        _ => false,
    }
}

#[derive(Default)]
struct PortClaimsGuard {
    claims: Vec<(u16, &'static str, u64)>,
}

impl PortClaimsGuard {
    fn register(&mut self, spec: NodeSpec, bound_addr: SocketAddr, proto: &'static str) {
        let port = bound_addr.port();
        if port == 0 {
            return;
        }
        let ip = normalize_bound_ip(bound_addr.ip());
        let id = NEXT_PORT_CLAIM_ID.fetch_add(1, Ordering::Relaxed);
        let mut conflicts = Vec::new();
        {
            let mut entry = ACTIVE_NODE_PORTS.entry((port, proto)).or_default();
            for existing in entry.iter() {
                if existing.spec != spec
                    && bound_ips_overlap(existing.ip, ip)
                    && !conflicts
                        .iter()
                        .any(|(s, i)| *s == existing.spec && *i == existing.ip)
                {
                    conflicts.push((existing.spec, existing.ip));
                }
            }
            entry.push(ActivePortClaim { id, spec, ip });
        }
        for (other_spec, other_ip) in conflicts {
            error!(
                node = %spec,
                conflicting_node = %other_spec,
                protocol = proto,
                addr = %bound_addr,
                "{spec} bound {proto} {bound_addr} conflicts with active node {other_spec} on {other_ip}:{port} (SO_REUSEPORT sharing across distinct nodes causes traffic misrouting)"
            );
        }
        self.claims.push((port, proto, id));
    }

    fn release_all(&mut self) {
        for (port, proto, id) in self.claims.drain(..) {
            let mut should_remove_key = false;
            if let Some(mut list) = ACTIVE_NODE_PORTS.get_mut(&(port, proto)) {
                list.retain(|c| c.id != id);
                should_remove_key = list.is_empty();
            }
            if should_remove_key {
                ACTIVE_NODE_PORTS.remove_if(&(port, proto), |_, list| list.is_empty());
            }
        }
    }

    fn ports(&self) -> Vec<u16> {
        let mut out = Vec::with_capacity(self.claims.len());
        for &(port, _, _) in &self.claims {
            if !out.contains(&port) {
                out.push(port);
            }
        }
        out
    }
}

impl Drop for PortClaimsGuard {
    fn drop(&mut self) {
        self.release_all();
    }
}

#[cfg(test)]
pub(crate) fn has_active_port_conflict(port: u16, proto: &'static str) -> bool {
    let Some(list) = ACTIVE_NODE_PORTS.get(&(port, proto)) else {
        return false;
    };
    for (idx, a) in list.iter().enumerate() {
        for b in list.iter().skip(idx + 1) {
            if a.spec != b.spec && bound_ips_overlap(a.ip, b.ip) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
pub(crate) fn active_port_claim_specs(port: u16, proto: &'static str) -> Vec<NodeSpec> {
    ACTIVE_NODE_PORTS
        .get(&(port, proto))
        .map(|list| list.iter().map(|c| c.spec).collect())
        .unwrap_or_default()
}

#[derive(Default)]
struct UdpListenerHolderTracker {
    active: AtomicUsize,
    idle_notify: tokio::sync::Notify,
}

impl UdpListenerHolderTracker {
    fn track(self: &Arc<Self>) -> UdpListenerHolderGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        UdpListenerHolderGuard(Arc::clone(self))
    }

    async fn wait_all_released(&self) {
        loop {
            let notified = self.idle_notify.notified();
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

struct UdpListenerHolderGuard(Arc<UdpListenerHolderTracker>);

impl Drop for UdpListenerHolderGuard {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.idle_notify.notify_waiters();
        }
    }
}

/// Live handle controlling all bound TCP/UDP/QUIC listeners and hot-updatable user/TLS state for a single node.
pub struct RunningInbound {
    protocol_handler: Option<Arc<dyn InboundProtocolHandler>>,
    hy2_handler: Option<Arc<Hysteria2Inbound>>,
    socks_inbound: Option<Arc<Socks5Inbound>>,
    tls_layer: Option<Arc<TlsInbound>>,
    _hy2_guards: Vec<Hysteria2ListenerGuard>,
    _mieru_guards: Vec<MieruListenerGuard>,
    tasks: Vec<JoinHandle<()>>,
    udp_holder_tracker: Arc<UdpListenerHolderTracker>,
    port_claims: PortClaimsGuard,
    cancel: CancellationToken,
}

impl std::fmt::Debug for RunningInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunningInbound")
            .field("task_count", &self.tasks.len())
            .finish()
    }
}

impl RunningInbound {
    /// Returns the active stream/multiplexed protocol handler (if any) so `NodeRuntime` can
    /// propagate user updates to surviving multiplexed connections after listener rebinds.
    #[inline]
    pub(crate) fn protocol_handler(&self) -> Option<Arc<dyn InboundProtocolHandler>> {
        self.protocol_handler.clone()
    }

    /// Returns `true` when this inbound owns an in-place hot-reloadable [`TlsInbound`] or Hysteria2 QUIC TLS layer.
    #[inline]
    pub fn has_reloadable_tls_layer(&self) -> bool {
        self.tls_layer.is_some() || !self._hy2_guards.is_empty()
    }

    /// Returns the distinct host ports currently claimed by this running inbound.
    pub(crate) fn claimed_ports(&self) -> Vec<u16> {
        self.port_claims.ports()
    }

    /// Propagates updated active users to the running inbound protocol handler without dropping sockets.
    pub fn update_users(&self, users: &[ProxyUser]) {
        if let Some(ref proto) = self.protocol_handler {
            proto.update_users(users);
        }
        if let Some(ref hy2) = self.hy2_handler {
            hy2.user_manager().update(users);
        }
    }

    /// Hot-swaps renewed TLS certificates into the running `TlsInbound` or `Hysteria2ListenerGuard`s.
    pub fn reload_tls_material(&self, conf: &Conf, panel_node: &PanelNodeConfig, mat: &ResolvedTlsMaterial) -> Result<()> {
        if self.tls_layer.is_none() && self._hy2_guards.is_empty() {
            return Ok(());
        }
        let server_cfg = build_rustls_server_config(conf, panel_node, mat)?;
        if let Some(ref tls_in) = self.tls_layer {
            tls_in.reload_server_config(Arc::clone(&server_cfg));
        }
        for guard in &self._hy2_guards {
            guard.reload_tls_config(Arc::clone(&server_cfg))?;
        }
        Ok(())
    }

    pub async fn shutdown(&mut self) {
        self.cancel.cancel();
        self.port_claims.release_all();
        if let Some(ref socks) = self.socks_inbound {
            socks.cancel_associations();
        }
        for mut guard in self._hy2_guards.drain(..) {
            guard.shutdown().await;
        }
        for mut guard in self._mieru_guards.drain(..) {
            guard.shutdown().await;
        }
        for task in self.tasks.drain(..) {
            task.abort();
            let _ = task.await;
        }
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            self.udp_holder_tracker.wait_all_released(),
        )
        .await;
    }
}

impl Drop for RunningInbound {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.port_claims.release_all();
        if let Some(ref socks) = self.socks_inbound {
            socks.cancel_associations();
        }
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Rollback guard ensuring that if any multi-port, dual-stack, or TCP+UDP listener bind fails
/// mid-way through [`start_node_inbound`], all previously spawned listener tasks and QUIC/UDP guards
/// are immediately cancelled and aborted on `Drop` instead of leaking detached listeners.
struct InboundBindRollbackGuard {
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
    hy2_guards: Vec<Hysteria2ListenerGuard>,
    mieru_guards: Vec<MieruListenerGuard>,
    socks_inbound: Option<Arc<Socks5Inbound>>,
    udp_holder_tracker: Arc<UdpListenerHolderTracker>,
    port_claims: PortClaimsGuard,
    armed: bool,
}

impl InboundBindRollbackGuard {
    fn new(cancel: CancellationToken, socks_inbound: Option<Arc<Socks5Inbound>>) -> Self {
        Self {
            cancel,
            tasks: Vec::new(),
            hy2_guards: Vec::new(),
            mieru_guards: Vec::new(),
            socks_inbound,
            udp_holder_tracker: Arc::new(UdpListenerHolderTracker::default()),
            port_claims: PortClaimsGuard::default(),
            armed: true,
        }
    }

    fn register_bound_port(&mut self, spec: NodeSpec, bound_addr: SocketAddr, proto: &'static str) {
        self.port_claims.register(spec, bound_addr, proto);
    }

    fn commit(
        mut self,
        protocol_handler: Option<Arc<dyn InboundProtocolHandler>>,
        hy2_handler: Option<Arc<Hysteria2Inbound>>,
        tls_layer: Option<Arc<TlsInbound>>,
    ) -> RunningInbound {
        self.armed = false;
        RunningInbound {
            protocol_handler,
            hy2_handler,
            socks_inbound: self.socks_inbound.take(),
            tls_layer,
            _hy2_guards: std::mem::take(&mut self.hy2_guards),
            _mieru_guards: std::mem::take(&mut self.mieru_guards),
            tasks: std::mem::take(&mut self.tasks),
            udp_holder_tracker: Arc::clone(&self.udp_holder_tracker),
            port_claims: std::mem::take(&mut self.port_claims),
            cancel: self.cancel.clone(),
        }
    }
}

impl Drop for InboundBindRollbackGuard {
    fn drop(&mut self) {
        if self.armed {
            self.cancel.cancel();
            self.port_claims.release_all();
            if let Some(ref socks) = self.socks_inbound {
                socks.cancel_associations();
            }
            for task in self.tasks.drain(..) {
                task.abort();
            }
            self.hy2_guards.clear();
            self.mieru_guards.clear();
        }
    }
}

#[derive(Clone)]
enum NativeUdpCodec {
    Shadowsocks(Arc<ShadowsocksInbound>),
    Ssr(Arc<SsrInbound>),
    Socks(Arc<Socks5Inbound>),
}

impl NativeUdpCodec {
    async fn decrypt_async(
        &self,
        packet: Bytes,
        wire_peer: SocketAddr,
        client_ip: IpAddr,
    ) -> Result<(Option<u32>, TargetAddr, Bytes, bool)> {
        match self {
            Self::Shadowsocks(ss) => {
                let (uid, target, payload) = ss
                    .decrypt_udp_packet_from_peer(packet, wire_peer, client_ip)
                    .await?;
                Ok((Some(uid), target, payload, false))
            }
            Self::Ssr(ssr) => {
                let (uid_opt, target, payload) = ssr.decrypt_udp_packet_opt(&packet)?;
                let skip_accounting = uid_opt.is_none();
                Ok((uid_opt, target, payload, skip_accounting))
            }
            Self::Socks(socks) => {
                let (target, payload, uid_opt) = socks.decode_udp_packet(&packet, client_ip)?;
                Ok((uid_opt, target, payload, true))
            }
        }
    }

    fn encrypt(
        &self,
        uid: Option<u32>,
        wire_peer: SocketAddr,
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<Bytes> {
        match self {
            Self::Shadowsocks(ss) => {
                let uid = uid.ok_or_else(|| anyhow!("missing shadowsocks user id for udp reply"))?;
                ss.encrypt_udp_packet_to_peer(uid, wire_peer, target, payload)
            }
            Self::Ssr(ssr) => ssr.encrypt_udp_packet_opt(uid, target, payload),
            Self::Socks(socks) => socks.encode_udp_packet(target, payload),
        }
    }

    fn evict_expired(&self, max_idle: Duration) {
        if let Self::Shadowsocks(ss) = self {
            ss.evict_expired_udp_sessions(max_idle);
        }
    }
}

/// Resolves all listener ports for `panel_node` (`port` plus inclusive `port_range` if configured).
pub fn expand_node_ports(panel_node: &PanelNodeConfig) -> Result<Vec<u16>> {
    let mut ports = Vec::new();
    if panel_node.port > 0 {
        ports.push(panel_node.port);
    }
    if let Some((start, end)) = panel_node.port_range
        && start > 0
        && end >= start
    {
        for p in start..=end {
            if !ports.contains(&p) {
                ports.push(p);
            }
        }
    }
    if ports.is_empty() {
        bail!("panel node configured with invalid port 0 and no port_range");
    }
    Ok(ports)
}

/// Builds a `rustls::ServerConfig` honoring `conf.tls` (`tls_alpn`, `tls_min_version`, `tls_max_version`,
/// `tls_cipher_suites`, `tls_prefer_server_cipher_suites`) and transport/tunnel-specific ALPN requirements.
pub fn build_rustls_server_config(
    conf: &Conf,
    panel_node: &PanelNodeConfig,
    material: &ResolvedTlsMaterial,
) -> Result<Arc<rustls::ServerConfig>> {
    ensure_rustls_crypto_provider();
    let versions: Vec<&'static rustls::SupportedProtocolVersion> =
        select_tls_versions(&conf.tls.tls_min_version, &conf.tls.tls_max_version)?;
    let provider = select_tls_crypto_provider(&conf.tls.tls_cipher_suites);

    let supported_versions: Vec<&'static rustls::SupportedProtocolVersion> = versions
        .iter()
        .copied()
        .filter(|v| provider.cipher_suites.iter().any(|cs| cs.version() == *v))
        .collect();
    let effective_versions = if supported_versions.is_empty() {
        versions
    } else {
        supported_versions
    };

    let key_der = material.private_key_der()?;
    let signing_key = provider
        .key_provider
        .load_private_key(key_der.clone_key())
        .map_err(|e| anyhow!("invalid server TLS private key: {e}"))?;
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&effective_versions)
        .map_err(|e| anyhow!("invalid TLS protocol version configuration: {e}"))?
        .with_no_client_auth()
        .with_single_cert(material.certs.clone(), key_der)
        .map_err(|e| anyhow!("invalid server TLS certificate/private key: {e}"))?;

    server_cfg.ignore_client_order = conf.tls.tls_prefer_server_cipher_suites;

    let alpn_list: Vec<String> = if conf.tunnel.enable
        && panel_node.server_type != ServerType::Hysteria
    {
        match TunnelType::from_name(&conf.tunnel.tunnel_type) {
            Ok(TunnelType::QuicTunnel) => {
                let mut alpns: Vec<String> = DEFAULT_QUIC_TUNNEL_ALPNS
                    .iter()
                    .filter_map(|p| std::str::from_utf8(p).ok().map(ToOwned::to_owned))
                    .collect();
                for custom in &conf.tls.tls_alpn {
                    let trimmed = custom.trim();
                    if !trimmed.is_empty() && !alpns.iter().any(|a| a == trimmed) {
                        alpns.push(trimmed.to_owned());
                    }
                }
                alpns
            }
            Ok(TunnelType::WsTlsTunnel) => vec!["http/1.1".to_string()],
            _ if !conf.tls.tls_alpn.is_empty() => conf.tls.tls_alpn.clone(),
            _ => vec!["h2".to_string(), "http/1.1".to_string()],
        }
    } else if panel_node.server_type == ServerType::Hysteria
        || panel_node.transport == TransportKind::Quic
    {
        vec!["h3".to_string()]
    } else if matches!(panel_node.transport, TransportKind::H2 | TransportKind::Grpc) {
        vec!["h2".to_string()]
    } else if matches!(panel_node.transport, TransportKind::Ws | TransportKind::Http) {
        vec!["http/1.1".to_string()]
    } else if !conf.tls.tls_alpn.is_empty() {
        conf.tls.tls_alpn.clone()
    } else {
        vec!["h2".to_string(), "http/1.1".to_string()]
    };

    server_cfg.alpn_protocols = alpn_list
        .into_iter()
        .filter(|a| !a.trim().is_empty())
        .map(|a| a.trim().as_bytes().to_vec())
        .collect();

    let arc_cfg = Arc::new(server_cfg);
    register_ech_server_credentials(
        &arc_cfg,
        EchTls13Credentials {
            cert_chain: material.certs.clone(),
            signing_key,
        },
    );

    Ok(arc_cfg)
}

fn parse_tls_version_bound(raw: &str, default_ver: u8, field_name: &str) -> Result<u8> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(default_ver);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "1.2" | "tls1.2" => Ok(12),
        "1.3" | "tls1.3" => Ok(13),
        "1.0" | "tls1.0" | "1.1" | "tls1.1" => {
            bail!("unsupported {field_name} '{trimmed}': only TLS 1.2 and TLS 1.3 are supported")
        }
        _ => bail!("invalid {field_name} '{trimmed}'"),
    }
}

fn select_tls_versions(
    min_ver: &str,
    max_ver: &str,
) -> Result<Vec<&'static rustls::SupportedProtocolVersion>> {
    let min_v = parse_tls_version_bound(min_ver, 12, "tls_min_version")?;
    let max_v = parse_tls_version_bound(max_ver, 13, "tls_max_version")?;
    if min_v > max_v {
        bail!(
            "invalid TLS version range: tls_min_version '{}' > tls_max_version '{}'",
            min_ver.trim(),
            max_ver.trim()
        );
    }

    Ok(match (min_v, max_v) {
        (12, 13) => vec![&rustls::version::TLS13, &rustls::version::TLS12],
        (12, 12) => vec![&rustls::version::TLS12],
        (13, 13) => vec![&rustls::version::TLS13],
        _ => unreachable!(),
    })
}

fn normalize_cipher_suite_alias(token: &str) -> String {
    let upper = token.trim().to_ascii_uppercase();
    match upper.as_str() {
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305" => {
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256".to_string()
        }
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305" => {
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".to_string()
        }
        "TLS_AES_128_GCM_SHA256" => "TLS13_AES_128_GCM_SHA256".to_string(),
        "TLS_AES_256_GCM_SHA384" => "TLS13_AES_256_GCM_SHA384".to_string(),
        "TLS_CHACHA20_POLY1305_SHA256" => "TLS13_CHACHA20_POLY1305_SHA256".to_string(),
        _ => upper,
    }
}

fn match_supported_cipher_suite(
    suites: &[rustls::SupportedCipherSuite],
    token: &str,
) -> Option<rustls::SupportedCipherSuite> {
    let trimmed = token.trim();
    if let Some(hex_part) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        && let Ok(code) = u16::from_str_radix(hex_part, 16)
    {
        return suites
            .iter()
            .copied()
            .find(|cs| u16::from(cs.suite()) == code);
    }

    let normalized = normalize_cipher_suite_alias(trimmed);
    suites.iter().copied().find(|cs| {
        let suite_name = format!("{:?}", cs.suite());
        suite_name.eq_ignore_ascii_case(&normalized) || suite_name.eq_ignore_ascii_case(trimmed)
    })
}

fn select_tls_crypto_provider(raw_suites: &str) -> Arc<rustls::crypto::CryptoProvider> {
    let base = ring_crypto_provider();
    let trimmed = raw_suites.trim();
    if trimmed.is_empty() {
        return base;
    }

    let mut filtered = Vec::new();
    for raw_tok in trimmed.split([':', ',']) {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        match match_supported_cipher_suite(&base.cipher_suites, tok) {
            Some(cs) => {
                if !filtered.contains(&cs) {
                    filtered.push(cs);
                }
            }
            None => {
                tracing::warn!("unknown or unsupported TLS cipher suite '{}', ignoring", tok);
            }
        }
    }

    if filtered.is_empty() {
        return base;
    }

    let mut custom = (*base).clone();
    custom.cipher_suites = filtered;
    Arc::new(custom)
}

fn resolve_fallback_addr(fb: &FallbackAddr) -> Option<TargetAddr> {
    if fb.is_configured()
        && let Some(port) = fb.port_u16()
    {
        return Some(TargetAddr::new(fb.addr.trim(), port));
    }
    None
}

fn is_expected_dual_stack_v4_bind_err(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        if let Some(ioe) = cause.downcast_ref::<std::io::Error>() {
            if matches!(
                ioe.kind(),
                std::io::ErrorKind::AddrInUse | std::io::ErrorKind::AddrNotAvailable
            ) {
                return true;
            }
            #[cfg(unix)]
            if let Some(code) = ioe.raw_os_error()
                && matches!(
                    code,
                    libc::EADDRINUSE | libc::EADDRNOTAVAIL | libc::EAFNOSUPPORT
                )
            {
                return true;
            }
        }
        false
    })
}

fn build_mieru_inbound(
    conf: &Conf,
    panel_node: &PanelNodeConfig,
    initial_users: &[ProxyUser],
    ip_cache: &Arc<IpUserCache>,
) -> Result<Arc<MieruInbound>> {
    let port_spec = match panel_node.port_range {
        Some((lo, hi)) if lo > 0 && hi >= lo => {
            if panel_node.port > 0 && (panel_node.port < lo || panel_node.port > hi) {
                format!("{},{lo}-{hi}", panel_node.port)
            } else {
                format!("{lo}-{hi}")
            }
        }
        _ => panel_node.port.to_string(),
    };
    let mieru_transport = match panel_node.mieru_transport {
        PanelMieruTransport::Tcp => MieruTransport::Tcp,
        PanelMieruTransport::Udp => MieruTransport::Udp,
    };
    let traffic_pattern = if panel_node.traffic_pattern.trim().is_empty() {
        None
    } else {
        Some(Arc::new(TrafficPattern::parse_base64(
            &panel_node.traffic_pattern,
        )?))
    };

    let m_cfg = MieruInboundConfig {
        port_spec,
        transport: mieru_transport,
        force_user_hint: panel_node.force_user_hint || conf.fallback.mieru_force_user_hint,
        traffic_pattern,
        ip_cache: Some(Arc::clone(ip_cache)),
        ..MieruInboundConfig::default()
    };
    Ok(Arc::new(MieruInbound::new(m_cfg, initial_users)))
}

fn build_tls_inbound_layer(
    conf: &Conf,
    panel_node: &PanelNodeConfig,
    mat: &ResolvedTlsMaterial,
) -> Result<Arc<TlsInbound>> {
    let rustls_cfg = build_rustls_server_config(conf, panel_node, mat)?;
    let ech = if !panel_node.ech_key.trim().is_empty() {
        Some(EchServerInterceptor::from_pem_or_base64(&panel_node.ech_key)?)
    } else {
        None
    };
    Ok(Arc::new(TlsInbound::new(
        TlsInboundConfig::new(rustls_cfg).with_ech(ech),
    )))
}

/// Returns `true` when `(spec, conf, panel_node)` requires TLS certificate material to build its inbound listener.
pub(crate) fn inbound_requires_tls_material(
    spec: NodeSpec,
    conf: &Conf,
    panel_node: &PanelNodeConfig,
) -> bool {
    if spec.server_type == ServerType::Hysteria
        || (!conf.tunnel.enable && panel_node.transport == TransportKind::Quic)
    {
        return true;
    }
    if conf.tunnel.enable {
        return matches!(
            TunnelType::from_name(&conf.tunnel.tunnel_type),
            Ok(TunnelType::QuicTunnel | TunnelType::TlsTunnel | TunnelType::WsTlsTunnel)
        );
    }
    !conf.tls.force_close_ssl
        && (panel_node.tls_mode == TlsMode::Tls
            || (panel_node.tls_mode == TlsMode::None && spec.server_type == ServerType::Anytls))
}

enum PreparedNodeInbound {
    Hysteria2 {
        ports: Vec<u16>,
        hy_inbound: Arc<Hysteria2Inbound>,
    },
    MieruUdp {
        ports: Vec<u16>,
        mieru_in: Arc<MieruInbound>,
    },
    QuicTunnel {
        ports: Vec<u16>,
        protocol_handler: Arc<dyn InboundProtocolHandler>,
        socks_inbound: Option<Arc<Socks5Inbound>>,
        rustls_cfg: Arc<rustls::ServerConfig>,
        pipeline: TunnelPipeline,
    },
    StreamTunnel {
        ports: Vec<u16>,
        protocol_handler: Arc<dyn InboundProtocolHandler>,
        socks_inbound: Option<Arc<Socks5Inbound>>,
        tls_layer_handle: Option<Arc<TlsInbound>>,
        pipeline: TunnelPipeline,
    },
    Standard {
        ports: Vec<u16>,
        protocol_handler: Arc<dyn InboundProtocolHandler>,
        socks_inbound: Option<Arc<Socks5Inbound>>,
        native_udp_codec: Option<NativeUdpCodec>,
        tls_layer_handle: Option<Arc<TlsInbound>>,
        framing_mode: FramingMode,
    },
}

pub(crate) fn expand_target_ports(panel_node: &PanelNodeConfig) -> Result<Vec<u16>> {
    expand_node_ports(panel_node)
}

/// Validates and constructs all protocol/transport layers in pure memory without binding any sockets.
fn prepare_node_inbound_plan(
    spec: NodeSpec,
    conf: &Conf,
    panel_node: &PanelNodeConfig,
    initial_users: &[ProxyUser],
    tls_material: Option<&Arc<ResolvedTlsMaterial>>,
    ip_cache: Arc<IpUserCache>,
) -> Result<PreparedNodeInbound> {
    let ports = expand_node_ports(panel_node)?;

    let is_quic_inbound = spec.server_type == ServerType::Hysteria
        || (!conf.tunnel.enable && panel_node.transport == TransportKind::Quic)
        || (conf.tunnel.enable && conf.tunnel.tunnel_type.trim().eq_ignore_ascii_case("quic"));
    if is_quic_inbound
        && parse_tls_version_bound(&conf.tls.tls_max_version, 13, "tls_max_version")? < 13
    {
        bail!(
            "QUIC / Hysteria2 requires TLS 1.3, incompatible with tls_max_version={}",
            conf.tls.tls_max_version.trim()
        );
    }

    // Branch 1: Hysteria2 QUIC + HTTP/3 + Salamander Inbound
    if spec.server_type == ServerType::Hysteria
        || (!conf.tunnel.enable && panel_node.transport == TransportKind::Quic)
    {
        let mat = tls_material.ok_or_else(|| anyhow!("hysteria needs tls"))?;
        let rustls_cfg = build_rustls_server_config(conf, panel_node, mat)?;

        let ech = if !panel_node.ech_key.trim().is_empty() {
            Some(Arc::new(EchServerInterceptor::from_pem_or_base64(
                &panel_node.ech_key,
            )?))
        } else {
            None
        };

        let mut hy_cfg = Hysteria2InboundConfig::new(rustls_cfg);
        if (panel_node.obfs.eq_ignore_ascii_case("salamander")
            || !panel_node.obfs_password.trim().is_empty())
            && !panel_node.obfs_password.trim().is_empty()
        {
            hy_cfg.obfs_password = Some(panel_node.obfs_password.trim().to_string());
        } else if panel_node.obfs.eq_ignore_ascii_case("salamander")
            && !panel_node.password.trim().is_empty()
        {
            hy_cfg.obfs_password = Some(panel_node.password.trim().to_string());
        }
        hy_cfg.server_rx_bps = panel_node.down_bps;
        hy_cfg.ignore_client_bandwidth = panel_node.up_bps == 0 && panel_node.down_bps == 0;
        hy_cfg.masquerade = MasqueradeConfig::NotFound;
        hy_cfg = hy_cfg
            .with_ech(ech)
            .with_server_tx_bps(panel_node.up_bps)
            .with_udp_proxy_protocol(
                conf.listen.udp_proxy_protocol,
                conf.listen.force_proxy_protocol,
            );

        let hy_inbound = Arc::new(Hysteria2Inbound::new(hy_cfg, initial_users));
        return Ok(PreparedNodeInbound::Hysteria2 { ports, hy_inbound });
    }

    // Branch 2: Mieru v3 Native UDP Multi-Port Inbound
    if spec.server_type == ServerType::Mieru && panel_node.mieru_transport == PanelMieruTransport::Udp
    {
        let mieru_in = build_mieru_inbound(conf, panel_node, initial_users, &ip_cache)?;
        return Ok(PreparedNodeInbound::MieruUdp { ports, mieru_in });
    }

    // Branch 3: Composable Stream Pipeline (`InboundChain` / `Tunnel`) + Optional Native UDP Listeners
    let (protocol_handler, native_udp_codec, socks_inbound): (
        Arc<dyn InboundProtocolHandler>,
        Option<NativeUdpCodec>,
        Option<Arc<Socks5Inbound>>,
    ) = match spec.server_type {
        ServerType::Vmess => {
            let cfg = VmessInboundConfig {
                auth_mode: VmessAuthMode::from_str_loose(&conf.vmess.auth_mode),
                fallback: resolve_fallback_addr(&conf.vmess.fallback),
                reduce_memory: conf.vmess.reduce_memory,
                max_alter_id: panel_node.alter_id,
                invalid_access: BanConfig::from(&conf.vmess.aead_invalid_access),
                ip_cache: Some(Arc::clone(&ip_cache)),
                ..VmessInboundConfig::default()
            };
            (Arc::new(VmessInbound::new(cfg, initial_users)), None, None)
        }
        ServerType::Vless => {
            let mut vless = VlessInbound::from_decryption_str(
                None,
                &panel_node.decryption,
                initial_users,
            )?;
            if !(panel_node.flow.trim().is_empty() && panel_node.allow_any_vless_flow) {
                vless = vless.with_flow(&panel_node.flow)?;
            }
            (Arc::new(vless), None, None)
        }
        ServerType::Trojan => {
            let cfg = TrojanInboundConfig {
                fallback: resolve_fallback_addr(&conf.fallback.trojan_remote),
            };
            (Arc::new(TrojanInbound::new(cfg, initial_users)), None, None)
        }
        ServerType::Anytls => {
            let padding_scheme = if panel_node.padding_scheme.is_empty() {
                None
            } else {
                let joined = panel_node.padding_scheme.join("\n");
                Some(Arc::new(PaddingScheme::parse(joined.as_bytes())?))
            };
            let cfg = AnyTlsInboundConfig {
                padding_scheme,
                fallback_target: resolve_fallback_addr(&conf.fallback.anytls_fallback),
                ..AnyTlsInboundConfig::default()
            };
            (Arc::new(AnyTlsInbound::new(cfg, initial_users)), None, None)
        }
        ServerType::Ss => {
            let cipher_str = if !panel_node.cipher.trim().is_empty() {
                panel_node.cipher.trim()
            } else if !panel_node.method.trim().is_empty() {
                panel_node.method.trim()
            } else {
                "aes-256-gcm"
            };
            let method = ShadowsocksMethod::from_name(cipher_str)?;
            let server_psk = (!panel_node.password.trim().is_empty())
                .then(|| panel_node.password.trim().to_string());
            let ss_in = Arc::new(ShadowsocksInbound::new(
                ShadowsocksInboundConfig {
                    method,
                    server_psk,
                    invalid_access: BanConfig::from(&conf.ss_ssr.ss_invalid_access),
                    ip_cache: Some(Arc::clone(&ip_cache)),
                },
                initial_users,
            )?);
            let udp_codec = NativeUdpCodec::Shadowsocks(Arc::clone(&ss_in));
            (ss_in, Some(udp_codec), None)
        }
        ServerType::Ssr => {
            let cipher_str = if !panel_node.method.trim().is_empty() {
                panel_node.method.trim()
            } else if !panel_node.cipher.trim().is_empty() {
                panel_node.cipher.trim()
            } else {
                "aes-256-cfb"
            };
            let cipher = SsrCipher::from_name(cipher_str)?;
            let protocol = SsrProtocol::from_name(&panel_node.protocol)?;
            let cfg = SsrInboundConfig::new(cipher, panel_node.password.clone(), protocol)
                .with_single_port_mu(
                    panel_node.single_port_mode,
                    conf.ss_ssr.mu_suffix.clone(),
                    conf.ss_ssr.mu_regex.clone(),
                )
                .with_cid_limit(conf.ss_ssr.ssr_cid_limit);
            let ssr_in = Arc::new(SsrInbound::new(cfg, initial_users)?);
            let udp_codec = NativeUdpCodec::Ssr(Arc::clone(&ssr_in));
            (ssr_in, Some(udp_codec), None)
        }
        ServerType::Socks => {
            let cfg = Socks5InboundConfig {
                udp_bind_ip: None,
                udp_enabled: true,
                ban: Socks5BanConfig::default(),
            };
            let socks_in = Arc::new(Socks5Inbound::new(cfg, initial_users));
            let udp_codec = NativeUdpCodec::Socks(Arc::clone(&socks_in));
            (Arc::clone(&socks_in) as Arc<dyn InboundProtocolHandler>, Some(udp_codec), Some(socks_in))
        }
        ServerType::Mieru => {
            let mieru_in = build_mieru_inbound(conf, panel_node, initial_users, &ip_cache)?;
            (mieru_in, None, None)
        }
        ServerType::Hysteria => unreachable!(),
    };

    // Branch 3A: Encrypted Relay Tunnel Mode (`conf.tunnel.enable == true`)
    if conf.tunnel.enable {
        let tun_type = TunnelType::from_name(&conf.tunnel.tunnel_type)?;
        let method = TunnelCipherMethod::from_name(&conf.tunnel.method)?;
        let mux_ver = if conf.tunnel.mux_version == "v2" { 2 } else { 1 };
        let mux_kind = if conf.tunnel.mux {
            TunnelMuxKind::from_config("smux", mux_ver)?
        } else {
            TunnelMuxKind::None
        };
        let t_cfg = TunnelInboundConfig::new(&conf.tunnel.password, method, mux_kind, true)?;
        let tun_inbound = Arc::new(TunnelInbound::new(t_cfg));
        let inner_chain = Arc::new(InboundChain::new(
            Vec::new(),
            Arc::clone(&protocol_handler),
        ));

        if tun_type == TunnelType::QuicTunnel {
            let Some(mat) = tls_material else {
                bail!("tls tunnel needs a certificate");
            };
            let rustls_cfg = build_rustls_server_config(conf, panel_node, mat)?;
            let pipeline = TunnelPipeline {
                outer_layers: Arc::new(Vec::new()),
                tunnel: tun_inbound,
                inner_chain,
            };
            return Ok(PreparedNodeInbound::QuicTunnel {
                ports,
                protocol_handler,
                socks_inbound,
                rustls_cfg,
                pipeline,
            });
        }

        let mut outer_layers: Vec<Arc<dyn InboundTransportLayer>> = Vec::new();
        let mut tls_layer_handle: Option<Arc<TlsInbound>> = None;

        if conf.listen.proxy_protocol || conf.listen.force_proxy_protocol {
            outer_layers.push(Arc::new(ProxyProtocolInbound::new(
                conf.listen.force_proxy_protocol,
            )));
        }

        match tun_type {
            TunnelType::TcpTunnel => {}
            TunnelType::TlsTunnel => {
                let Some(mat) = tls_material else {
                    bail!("tls tunnel needs a certificate");
                };
                let tls_in = build_tls_inbound_layer(conf, panel_node, mat)?;
                tls_layer_handle = Some(Arc::clone(&tls_in));
                outer_layers.push(tls_in);
            }
            TunnelType::WsTunnel => {
                outer_layers.push(Arc::new(WsInbound::new(WsInboundConfig {
                    path: conf.tunnel.ws_path.clone(),
                    host: None,
                    accept_proxy_headers: false,
                })));
            }
            TunnelType::WsTlsTunnel => {
                let Some(mat) = tls_material else {
                    bail!("tls tunnel needs a certificate");
                };
                let tls_in = build_tls_inbound_layer(conf, panel_node, mat)?;
                tls_layer_handle = Some(Arc::clone(&tls_in));
                outer_layers.push(tls_in);
                outer_layers.push(Arc::new(WsInbound::new(WsInboundConfig {
                    path: conf.tunnel.ws_path.clone(),
                    host: None,
                    accept_proxy_headers: false,
                })));
            }
            TunnelType::QuicTunnel => unreachable!(),
        }

        let pipeline = TunnelPipeline {
            outer_layers: Arc::new(outer_layers),
            tunnel: tun_inbound,
            inner_chain,
        };
        return Ok(PreparedNodeInbound::StreamTunnel {
            ports,
            protocol_handler,
            socks_inbound,
            tls_layer_handle,
            pipeline,
        });
    }

    // Branch 3B: Standard Non-Tunnel Outer Transport Assembly
    let mut pre_mux_layers: Vec<Arc<dyn InboundTransportLayer>> = Vec::new();
    let mut tls_layer_handle: Option<Arc<TlsInbound>> = None;

    if conf.listen.proxy_protocol || conf.listen.force_proxy_protocol {
        pre_mux_layers.push(Arc::new(ProxyProtocolInbound::new(
            conf.listen.force_proxy_protocol,
        )));
    }

    if !conf.tls.force_close_ssl {
        match panel_node.tls_mode {
            TlsMode::Reality => {
                let reality_raw = RealityConfig {
                    dest: if panel_node.dest.trim().is_empty() {
                        "www.microsoft.com:443".to_string()
                    } else {
                        panel_node.dest.trim().to_string()
                    },
                    server_names: panel_node.server_names.clone(),
                    private_key: panel_node.private_key.clone(),
                    public_key: String::new(),
                    short_ids: panel_node.short_ids.clone(),
                    spider_x: String::new(),
                    fingerprint: String::new(),
                };
                let r_cfg = RealityInboundConfig::from_reality_config(&reality_raw)?;
                pre_mux_layers.push(Arc::new(RealityInbound::new(r_cfg)));
            }
            TlsMode::Tls => {
                let mat = tls_material.ok_or_else(|| anyhow!("tls needs a certificate"))?;
                let tls_in = build_tls_inbound_layer(conf, panel_node, mat)?;
                tls_layer_handle = Some(Arc::clone(&tls_in));
                pre_mux_layers.push(tls_in);
            }
            TlsMode::None if spec.server_type == ServerType::Anytls => {
                if let Some(mat) = tls_material {
                    let tls_in = build_tls_inbound_layer(conf, panel_node, mat)?;
                    tls_layer_handle = Some(Arc::clone(&tls_in));
                    pre_mux_layers.push(tls_in);
                }
            }
            TlsMode::None => {}
        }
    }

    let framing_mode = match panel_node.transport {
        TransportKind::H2 => FramingMode::H2Multiplexed {
            pre_layers: pre_mux_layers,
            h2_cfg: H2InboundConfig {
                path: panel_node.path.clone(),
                host: (!panel_node.host.trim().is_empty()).then(|| panel_node.host.clone()),
                accept_proxy_headers: true,
            },
            proto: Arc::clone(&protocol_handler),
        },
        TransportKind::Grpc => FramingMode::GrpcMultiplexed {
            pre_layers: pre_mux_layers,
            grpc_cfg: GrpcInboundConfig {
                service_name: panel_node.service_name.clone(),
                accept_proxy_headers: true,
            },
            proto: Arc::clone(&protocol_handler),
        },
        TransportKind::Xhttp => {
            let mut xhttp_cfg = panel_node.xhttp.clone().unwrap_or_default();
            if xhttp_cfg.path.is_empty() && !panel_node.path.is_empty() {
                xhttp_cfg.path = panel_node.path.clone();
            }
            if xhttp_cfg.host.is_empty() && !panel_node.host.is_empty() {
                xhttp_cfg.host = panel_node.host.clone();
            }
            xhttp_cfg.accept_proxy_headers = true;
            FramingMode::XhttpMultiplexed {
                pre_layers: pre_mux_layers,
                xhttp_cfg,
                proto: Arc::clone(&protocol_handler),
            }
        }
        other_transport => {
            let mut layers = pre_mux_layers;
            match other_transport {
                TransportKind::Ws => {
                    layers.push(Arc::new(WsInbound::new(WsInboundConfig {
                        path: panel_node.path.clone(),
                        host: (!panel_node.host.trim().is_empty())
                            .then(|| panel_node.host.clone()),
                        accept_proxy_headers: false,
                    })));
                }
                TransportKind::Http => {
                    layers.push(Arc::new(HttpInbound::new(HttpInboundConfig {
                        path: panel_node.path.clone(),
                        host: (!panel_node.host.trim().is_empty())
                            .then(|| panel_node.host.clone()),
                        accept_proxy_headers: false,
                    })));
                }
                TransportKind::Tcp | TransportKind::Udp | TransportKind::Quic => {
                    if spec.server_type == ServerType::Ss
                        && panel_node.ss_simple_obfs != PanelSimpleObfsMode::None
                    {
                        let mode = match panel_node.ss_simple_obfs {
                            PanelSimpleObfsMode::Http => SimpleObfsMode::Http,
                            PanelSimpleObfsMode::Tls => SimpleObfsMode::Tls,
                            PanelSimpleObfsMode::None => unreachable!(),
                        };
                        let strict_mode = conf.ss_ssr.ss_obfs_mode.as_str();
                        let compatible = strict_mode == "relaxed";
                        let check_host = matches!(strict_mode, "strict" | "strict_host")
                            && !panel_node.host.trim().is_empty();
                        let check_path = matches!(strict_mode, "strict" | "strict_path")
                            && !panel_node.path.trim().is_empty();

                        layers.push(Arc::new(SimpleObfsInbound::new(SimpleObfsInboundConfig {
                            mode,
                            host: check_host.then(|| panel_node.host.clone()),
                            path: check_path.then(|| panel_node.path.clone()),
                            compatible,
                        })));
                    } else if spec.server_type == ServerType::Ssr
                        && !panel_node.obfs.trim().is_empty()
                    {
                        let (kind, compat) = SsrObfsKind::parse_name(&panel_node.obfs)?;
                        if kind != SsrObfsKind::Plain {
                            let cipher_str = if !panel_node.method.trim().is_empty() {
                                panel_node.method.trim()
                            } else if !panel_node.cipher.trim().is_empty() {
                                panel_node.cipher.trim()
                            } else {
                                "aes-256-cfb"
                            };
                            let key_len = SsrCipher::from_name(cipher_str)
                                .map(SsrCipher::node_key_len)
                                .unwrap_or(16)
                                .max(16);
                            let master_key =
                                evp_bytes_to_key_md5(panel_node.password.as_bytes(), key_len);
                            layers.push(Arc::new(SsrObfsInbound::new(SsrObfsInboundConfig {
                                kind,
                                compatible: compat,
                                master_key,
                                obfs_param_host: (!panel_node.host.trim().is_empty())
                                    .then(|| panel_node.host.clone()),
                            })));
                        }
                    }
                }
                TransportKind::H2 | TransportKind::Grpc | TransportKind::Xhttp => unreachable!(),
            }

            let chain = InboundChain::new(layers, Arc::clone(&protocol_handler));
            FramingMode::StandardChain(Arc::new(chain))
        }
    };

    Ok(PreparedNodeInbound::Standard {
        ports,
        protocol_handler,
        socks_inbound,
        native_udp_codec,
        tls_layer_handle,
        framing_mode,
    })
}

/// Validates all protocol, cipher, TLS/ECH/REALITY, and transport parameters in memory without binding ports.
pub(crate) fn prevalidate_node_inbound_config(
    spec: NodeSpec,
    conf: &Conf,
    panel_node: &PanelNodeConfig,
    users: &[ProxyUser],
    tls_material: Option<&Arc<ResolvedTlsMaterial>>,
) -> Result<()> {
    prepare_node_inbound_plan(
        spec,
        conf,
        panel_node,
        users,
        tls_material,
        Arc::new(IpUserCache::default()),
    )
    .map(|_| ())
}

/// Builds and binds all TCP, UDP, and QUIC listeners for `(spec, panel_node)` across `listen_ips`.
#[allow(clippy::too_many_arguments)]
pub async fn start_node_inbound(
    spec: NodeSpec,
    conf: &Conf,
    panel_node: &PanelNodeConfig,
    initial_users: &[ProxyUser],
    tls_material: Option<&Arc<ResolvedTlsMaterial>>,
    listen_ips: &[IpAddr],
    ip_cache: Arc<IpUserCache>,
    dispatcher: Arc<Dispatcher>,
    parent_cancel: CancellationToken,
) -> Result<RunningInbound> {
    let plan = prepare_node_inbound_plan(
        spec,
        conf,
        panel_node,
        initial_users,
        tls_material,
        Arc::clone(&ip_cache),
    )?;
    let cancel = parent_cancel.child_token();

    match plan {
        PreparedNodeInbound::Hysteria2 { ports, hy_inbound } => {
            let mut bind_guard = InboundBindRollbackGuard::new(cancel, None);
            let mut quic_addrs = Vec::new();
            let has_explicit_unspec_v6 = listen_ips.contains(&IpAddr::V6(Ipv6Addr::UNSPECIFIED));

            let register_hy2_listener =
                |bg: &mut InboundBindRollbackGuard,
                 quic_addrs: &mut Vec<String>,
                 (bound_addr, mut rx, guard): (
                     SocketAddr,
                     mpsc::Receiver<InboundOutcome>,
                     Hysteria2ListenerGuard,
                 )| {
                    bg.register_bound_port(spec, bound_addr, "udp");
                    quic_addrs.push(bound_addr.to_string());
                    bg.hy2_guards.push(guard);

                    let disp = Arc::clone(&dispatcher);
                    let c_tok = bg.cancel.child_token();
                    bg.tasks.push(tokio::spawn(async move {
                        loop {
                            let maybe_out = tokio::select! {
                                _ = c_tok.cancelled() => None,
                                item = rx.recv() => item,
                            };
                            let Some(outcome) = maybe_out else {
                                break;
                            };
                            let d = Arc::clone(&disp);
                            tokio::spawn(async move {
                                d.dispatch(outcome).await;
                            });
                        }
                    }));
                };

            for &ip in listen_ips {
                for &port in &ports {
                    if ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED) && !has_explicit_unspec_v6 {
                        let v6_sa = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
                        let v4_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
                        match hy_inbound.start_listener(v6_sa) {
                            Ok(v6_started) => {
                                register_hy2_listener(&mut bind_guard, &mut quic_addrs, v6_started);
                                match hy_inbound.start_listener(v4_sa) {
                                    Ok(v4_started) => {
                                        register_hy2_listener(
                                            &mut bind_guard,
                                            &mut quic_addrs,
                                            v4_started,
                                        )
                                    }
                                    Err(err) if is_expected_dual_stack_v4_bind_err(&err) => {}
                                    Err(err) => {
                                        return Err(err).with_context(|| {
                                            format!("{spec} bind hysteria2 quic on {v4_sa} failed")
                                        });
                                    }
                                }
                            }
                            Err(_) => {
                                let v4_started =
                                    hy_inbound.start_listener(v4_sa).with_context(|| {
                                        format!("{spec} bind hysteria2 quic on {v4_sa} failed")
                                    })?;
                                register_hy2_listener(&mut bind_guard, &mut quic_addrs, v4_started);
                            }
                        }
                    } else {
                        let bind_sa = SocketAddr::new(ip, port);
                        let started = hy_inbound.start_listener(bind_sa).with_context(|| {
                            format!("{spec} bind hysteria2 quic on {bind_sa} failed")
                        })?;
                        register_hy2_listener(&mut bind_guard, &mut quic_addrs, started);
                    }
                }
            }
            if !quic_addrs.is_empty() {
                info!("{spec} listen quic on {}", quic_addrs.join(", "));
            }

            Ok(bind_guard.commit(None, Some(hy_inbound), None))
        }

        PreparedNodeInbound::MieruUdp { ports, mieru_in } => {
            let mut bind_guard = InboundBindRollbackGuard::new(cancel, None);
            let mut udp_addrs = Vec::new();
            let has_explicit_unspec_v6 = listen_ips.contains(&IpAddr::V6(Ipv6Addr::UNSPECIFIED));

            let register_mieru_listener =
                |bg: &mut InboundBindRollbackGuard,
                 udp_addrs: &mut Vec<String>,
                 (bound_addrs, mut rx, guard): (
                     Vec<SocketAddr>,
                     mpsc::Receiver<InboundOutcome>,
                     MieruListenerGuard,
                 )| {
                    for addr in bound_addrs {
                        bg.register_bound_port(spec, addr, "udp");
                        udp_addrs.push(addr.to_string());
                    }
                    bg.mieru_guards.push(guard);

                    let disp = Arc::clone(&dispatcher);
                    let c_tok = bg.cancel.child_token();
                    bg.tasks.push(tokio::spawn(async move {
                        loop {
                            let maybe_out = tokio::select! {
                                _ = c_tok.cancelled() => None,
                                item = rx.recv() => item,
                            };
                            let Some(outcome) = maybe_out else {
                                break;
                            };
                            let d = Arc::clone(&disp);
                            tokio::spawn(async move {
                                d.dispatch(outcome).await;
                            });
                        }
                    }));
                };

            for &ip in listen_ips {
                if ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED) && !has_explicit_unspec_v6 {
                    match mieru_in
                        .start_udp_only_listeners(IpAddr::V6(Ipv6Addr::UNSPECIFIED), &ports)
                        .await
                    {
                        Ok(v6_started) => {
                            register_mieru_listener(&mut bind_guard, &mut udp_addrs, v6_started);
                            match mieru_in
                                .start_udp_only_listeners(
                                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                                    &ports,
                                )
                                .await
                            {
                                Ok(v4_started) => register_mieru_listener(
                                    &mut bind_guard,
                                    &mut udp_addrs,
                                    v4_started,
                                ),
                                Err(err) if is_expected_dual_stack_v4_bind_err(&err) => {}
                                Err(err) => return Err(err),
                            }
                        }
                        Err(_) => {
                            let v4_started = mieru_in
                                .start_udp_only_listeners(
                                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                                    &ports,
                                )
                                .await?;
                            register_mieru_listener(&mut bind_guard, &mut udp_addrs, v4_started);
                        }
                    }
                } else {
                    let started = mieru_in.start_udp_only_listeners(ip, &ports).await?;
                    register_mieru_listener(&mut bind_guard, &mut udp_addrs, started);
                }
            }
            if !udp_addrs.is_empty() {
                info!("{spec} listen udp on {}", udp_addrs.join(", "));
            }

            Ok(bind_guard.commit(Some(mieru_in), None, None))
        }

        PreparedNodeInbound::QuicTunnel {
            ports,
            protocol_handler,
            socks_inbound,
            rustls_cfg,
            pipeline,
        } => {
            let mut bind_guard = InboundBindRollbackGuard::new(cancel, socks_inbound);
            let mut quic_addrs = Vec::new();
            let has_explicit_unspec_v6 = listen_ips.contains(&IpAddr::V6(Ipv6Addr::UNSPECIFIED));

            let register_quic_tunnel =
                |bg: &mut InboundBindRollbackGuard,
                 quic_addrs: &mut Vec<String>,
                 (bound_addr, mut rx, quic_task): (
                     SocketAddr,
                     mpsc::Receiver<(BoxStream, ConnectionMeta)>,
                     JoinHandle<()>,
                 )| {
                    bg.register_bound_port(spec, bound_addr, "udp");
                    quic_addrs.push(bound_addr.to_string());
                    bg.tasks.push(quic_task);

                    let pipe = pipeline.clone();
                    let disp = Arc::clone(&dispatcher);
                    let c_tok = bg.cancel.child_token();
                    bg.tasks.push(tokio::spawn(async move {
                        loop {
                            let maybe_pair = tokio::select! {
                                _ = c_tok.cancelled() => None,
                                item = rx.recv() => item,
                            };
                            let Some((quic_stream, quic_meta)) = maybe_pair else {
                                break;
                            };
                            let pipe_c = pipe.clone();
                            let disp_c = Arc::clone(&disp);
                            tokio::spawn(async move {
                                handle_accepted_tunnel_stream(
                                    quic_stream,
                                    quic_meta,
                                    pipe_c,
                                    disp_c,
                                )
                                .await;
                            });
                        }
                    }));
                };

            for &ip in listen_ips {
                for &port in &ports {
                    if ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED) && !has_explicit_unspec_v6 {
                        let v6_sa = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
                        let v4_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
                        match spawn_quic_tunnel_listener(
                            v6_sa,
                            Arc::clone(&rustls_cfg),
                            bind_guard.cancel.child_token(),
                        ) {
                            Ok(v6_started) => {
                                register_quic_tunnel(&mut bind_guard, &mut quic_addrs, v6_started);
                                match spawn_quic_tunnel_listener(
                                    v4_sa,
                                    Arc::clone(&rustls_cfg),
                                    bind_guard.cancel.child_token(),
                                ) {
                                    Ok(v4_started) => register_quic_tunnel(
                                        &mut bind_guard,
                                        &mut quic_addrs,
                                        v4_started,
                                    ),
                                    Err(err) if is_expected_dual_stack_v4_bind_err(&err) => {}
                                    Err(err) => {
                                        return Err(err).with_context(|| {
                                            format!("{spec} bind quic tunnel on {v4_sa} failed")
                                        });
                                    }
                                }
                            }
                            Err(_) => {
                                let v4_started = spawn_quic_tunnel_listener(
                                    v4_sa,
                                    Arc::clone(&rustls_cfg),
                                    bind_guard.cancel.child_token(),
                                )
                                .with_context(|| {
                                    format!("{spec} bind quic tunnel on {v4_sa} failed")
                                })?;
                                register_quic_tunnel(&mut bind_guard, &mut quic_addrs, v4_started);
                            }
                        }
                    } else {
                        let bind_sa = SocketAddr::new(ip, port);
                        let started = spawn_quic_tunnel_listener(
                            bind_sa,
                            Arc::clone(&rustls_cfg),
                            bind_guard.cancel.child_token(),
                        )
                        .with_context(|| format!("{spec} bind quic tunnel on {bind_sa} failed"))?;
                        register_quic_tunnel(&mut bind_guard, &mut quic_addrs, started);
                    }
                }
            }
            if !quic_addrs.is_empty() {
                info!("{spec} listen quic on {}", quic_addrs.join(", "));
            }

            Ok(bind_guard.commit(Some(protocol_handler), None, None))
        }

        PreparedNodeInbound::StreamTunnel {
            ports,
            protocol_handler,
            socks_inbound,
            tls_layer_handle,
            pipeline,
        } => {
            let mut bind_guard = InboundBindRollbackGuard::new(cancel, socks_inbound);
            let mut tcp_opts = TcpSocketOptions::default();
            tcp_opts.tfo = conf.listen.tfo;
            tcp_opts.mptcp = conf.listen.mptcp;
            let mut tcp_addrs = Vec::new();

            for &ip in listen_ips {
                for &port in &ports {
                    let bind_sa = SocketAddr::new(ip, port);
                    let tcp_listeners = if ip.is_unspecified() {
                        TcpInboundListener::bind_dual_stack(bind_sa, &tcp_opts)
                            .with_context(|| format!("{spec} bind TCP on {bind_sa} failed"))?
                    } else {
                        vec![
                            TcpInboundListener::bind(bind_sa, &tcp_opts)
                                .with_context(|| format!("{spec} bind TCP on {bind_sa} failed"))?,
                        ]
                    };

                    for tcp_listener in tcp_listeners {
                        let actual_addr = tcp_listener.local_addr();
                        bind_guard.register_bound_port(spec, actual_addr, "tcp");
                        tcp_addrs.push(actual_addr.to_string());
                        let pipe = pipeline.clone();
                        let disp = Arc::clone(&dispatcher);
                        let c_tok = bind_guard.cancel.child_token();

                        bind_guard.tasks.push(tokio::spawn(async move {
                            loop {
                                let accepted = tokio::select! {
                                    _ = c_tok.cancelled() => break,
                                    res = tcp_listener.accept_boxed() => res,
                                };
                                let (stream, meta) = match accepted {
                                    Ok(pair) => pair,
                                    Err(err) => {
                                        debug!(error = %err, "TCP listener accept transient error");
                                        tokio::time::sleep(Duration::from_millis(20)).await;
                                        continue;
                                    }
                                };

                                let pipe_c = pipe.clone();
                                let disp_c = Arc::clone(&disp);
                                tokio::spawn(async move {
                                    handle_accepted_tunnel_stream(stream, meta, pipe_c, disp_c)
                                        .await;
                                });
                            }
                        }));
                    }
                }
            }
            if !tcp_addrs.is_empty() {
                info!("{spec} listen tcp on {}", tcp_addrs.join(", "));
            }

            Ok(bind_guard.commit(Some(protocol_handler), None, tls_layer_handle))
        }

        PreparedNodeInbound::Standard {
            ports,
            protocol_handler,
            socks_inbound,
            native_udp_codec,
            tls_layer_handle,
            framing_mode,
        } => {
            let mut bind_guard = InboundBindRollbackGuard::new(cancel, socks_inbound);
            let mut tcp_opts = TcpSocketOptions::default();
            tcp_opts.tfo = conf.listen.tfo;
            tcp_opts.mptcp = conf.listen.mptcp;

            let udp_opts = UdpSocketOptions::default();
            let mut tcp_addrs = Vec::new();
            let mut udp_addrs = Vec::new();

            let allow_native_udp = match spec.server_type {
                ServerType::Socks => true,
                ServerType::Ss => {
                    conf.ss_ssr.ss_obfs_udp
                        || panel_node.ss_simple_obfs == PanelSimpleObfsMode::None
                }
                ServerType::Ssr => conf.ss_ssr.ss_obfs_udp || !panel_node.single_port_mode,
                _ => false,
            };

            for &ip in listen_ips {
                for &port in &ports {
                    let bind_sa = SocketAddr::new(ip, port);

                    // 1. Bind TCP listener(s)
                    let tcp_listeners = if ip.is_unspecified() {
                        TcpInboundListener::bind_dual_stack(bind_sa, &tcp_opts)
                            .with_context(|| format!("{spec} bind TCP on {bind_sa} failed"))?
                    } else {
                        vec![
                            TcpInboundListener::bind(bind_sa, &tcp_opts)
                                .with_context(|| format!("{spec} bind TCP on {bind_sa} failed"))?,
                        ]
                    };

                    for tcp_listener in tcp_listeners {
                        let actual_addr = tcp_listener.local_addr();
                        bind_guard.register_bound_port(spec, actual_addr, "tcp");
                        tcp_addrs.push(actual_addr.to_string());
                        let mode = framing_mode.clone();
                        let disp = Arc::clone(&dispatcher);
                        let c_tok = bind_guard.cancel.child_token();

                        bind_guard.tasks.push(tokio::spawn(async move {
                            loop {
                                let accepted = tokio::select! {
                                    _ = c_tok.cancelled() => break,
                                    res = tcp_listener.accept_boxed() => res,
                                };
                                let (stream, meta) = match accepted {
                                    Ok(pair) => pair,
                                    Err(err) => {
                                        debug!(error = %err, "TCP listener accept transient error");
                                        tokio::time::sleep(Duration::from_millis(20)).await;
                                        continue;
                                    }
                                };

                                let mode_c = mode.clone();
                                let disp_c = Arc::clone(&disp);

                                tokio::spawn(async move {
                                    handle_accepted_tcp_stream(
                                        stream,
                                        meta,
                                        Some(mode_c),
                                        None,
                                        disp_c,
                                    )
                                    .await;
                                });
                            }
                        }));
                    }

                    // 2. Bind Zero-Idle Native UDP Listener(s) for Shadowsocks, ShadowsocksR & SOCKS5
                    if allow_native_udp
                        && let Some(ref udp_codec) = native_udp_codec
                        && panel_node.transport == TransportKind::Tcp
                        && panel_node.tls_mode == TlsMode::None
                    {
                        let udp_listeners = if ip.is_unspecified() {
                            ZeroIdleUdpListener::bind_dual_stack(bind_sa, &udp_opts)
                                .with_context(|| format!("{spec} bind UDP on {bind_sa} failed"))?
                        } else {
                            vec![
                                ZeroIdleUdpListener::bind(bind_sa, &udp_opts).with_context(
                                    || format!("{spec} bind UDP on {bind_sa} failed"),
                                )?,
                            ]
                        };

                        for udp_listener in udp_listeners {
                            let actual_addr = udp_listener.local_addr();
                            bind_guard.register_bound_port(spec, actual_addr, "udp");
                            udp_addrs.push(actual_addr.to_string());
                            bind_guard.tasks.push(spawn_native_udp_nat_loop(
                                udp_listener,
                                udp_codec.clone(),
                                Arc::clone(&ip_cache),
                                conf.listen.udp_proxy_protocol,
                                conf.listen.force_proxy_protocol,
                                Duration::from_secs((conf.listen.udp_timeout.max(1) as u64) * 60),
                                Arc::clone(&dispatcher),
                                Arc::clone(&bind_guard.udp_holder_tracker),
                                bind_guard.cancel.child_token(),
                            ));
                        }
                    }
                }
            }

            if !tcp_addrs.is_empty() && !udp_addrs.is_empty() {
                info!("{spec} listen tcp+udp on {}", tcp_addrs.join(", "));
            } else if !tcp_addrs.is_empty() {
                info!("{spec} listen tcp on {}", tcp_addrs.join(", "));
            } else if !udp_addrs.is_empty() {
                info!("{spec} listen udp on {}", udp_addrs.join(", "));
            }

            Ok(bind_guard.commit(Some(protocol_handler), None, tls_layer_handle))
        }
    }
}

#[derive(Clone)]
struct TunnelPipeline {
    outer_layers: Arc<Vec<Arc<dyn InboundTransportLayer>>>,
    tunnel: Arc<TunnelInbound>,
    inner_chain: Arc<InboundChain>,
}

#[derive(Clone)]
enum FramingMode {
    StandardChain(Arc<InboundChain>),
    H2Multiplexed {
        pre_layers: Vec<Arc<dyn InboundTransportLayer>>,
        h2_cfg: H2InboundConfig,
        proto: Arc<dyn InboundProtocolHandler>,
    },
    GrpcMultiplexed {
        pre_layers: Vec<Arc<dyn InboundTransportLayer>>,
        grpc_cfg: GrpcInboundConfig,
        proto: Arc<dyn InboundProtocolHandler>,
    },
    XhttpMultiplexed {
        pre_layers: Vec<Arc<dyn InboundTransportLayer>>,
        xhttp_cfg: XhttpConfig,
        proto: Arc<dyn InboundProtocolHandler>,
    },
}

impl FramingMode {
    async fn run_stream(
        self,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
        dispatcher: Arc<Dispatcher>,
    ) {
        match self {
            Self::StandardChain(chain) => {
                if let Ok(outcome) = chain.accept(stream, meta).await {
                    dispatcher.dispatch(outcome).await;
                }
            }
            Self::H2Multiplexed {
                pre_layers,
                h2_cfg,
                proto,
            } => {
                let hs_res = tokio::time::timeout(INBOUND_HANDSHAKE_TIMEOUT, async move {
                    for layer in &pre_layers {
                        let (next_s, next_m) = layer.upgrade(stream, meta).await?;
                        stream = next_s;
                        meta = next_m;
                    }
                    accept_h2_multiplexed(stream, meta, h2_cfg).await
                })
                .await;

                if let Ok(Ok(mut rx)) = hs_res {
                    let sub_chain = Arc::new(InboundChain::new(Vec::new(), proto));
                    while let Some((sub_stream, sub_meta)) = rx.recv().await {
                        let sc = Arc::clone(&sub_chain);
                        let d = Arc::clone(&dispatcher);
                        tokio::spawn(async move {
                            if let Ok(outcome) = sc.accept(sub_stream, sub_meta).await {
                                d.dispatch(outcome).await;
                            }
                        });
                    }
                }
            }
            Self::GrpcMultiplexed {
                pre_layers,
                grpc_cfg,
                proto,
            } => {
                let hs_res = tokio::time::timeout(INBOUND_HANDSHAKE_TIMEOUT, async move {
                    for layer in &pre_layers {
                        let (next_s, next_m) = layer.upgrade(stream, meta).await?;
                        stream = next_s;
                        meta = next_m;
                    }
                    accept_grpc_multiplexed(stream, meta, grpc_cfg).await
                })
                .await;

                if let Ok(Ok(mut rx)) = hs_res {
                    let sub_chain = Arc::new(InboundChain::new(Vec::new(), proto));
                    while let Some((sub_stream, sub_meta)) = rx.recv().await {
                        let sc = Arc::clone(&sub_chain);
                        let d = Arc::clone(&dispatcher);
                        tokio::spawn(async move {
                            if let Ok(outcome) = sc.accept(sub_stream, sub_meta).await {
                                d.dispatch(outcome).await;
                            }
                        });
                    }
                }
            }
            Self::XhttpMultiplexed {
                pre_layers,
                xhttp_cfg,
                proto,
            } => {
                let hs_res = tokio::time::timeout(INBOUND_HANDSHAKE_TIMEOUT, async move {
                    for layer in &pre_layers {
                        let (next_s, next_m) = layer.upgrade(stream, meta).await?;
                        stream = next_s;
                        meta = next_m;
                    }
                    accept_xhttp_multiplexed(stream, meta, xhttp_cfg).await
                })
                .await;

                if let Ok(Ok(mut rx)) = hs_res {
                    let sub_chain = Arc::new(InboundChain::new(Vec::new(), proto));
                    while let Some((sub_stream, sub_meta)) = rx.recv().await {
                        let sc = Arc::clone(&sub_chain);
                        let d = Arc::clone(&dispatcher);
                        tokio::spawn(async move {
                            if let Ok(outcome) = sc.accept(sub_stream, sub_meta).await {
                                d.dispatch(outcome).await;
                            }
                        });
                    }
                }
            }
        }
    }
}

async fn handle_accepted_tunnel_stream(
    mut stream: BoxStream,
    mut meta: ConnectionMeta,
    pipeline: TunnelPipeline,
    dispatcher: Arc<Dispatcher>,
) {
    let outer_layers = Arc::clone(&pipeline.outer_layers);
    let tun = Arc::clone(&pipeline.tunnel);

    let accepted = tokio::time::timeout(INBOUND_HANDSHAKE_TIMEOUT, async move {
        for layer in outer_layers.iter() {
            let (next_s, next_m) = layer.upgrade(stream, meta).await?;
            stream = next_s;
            meta = next_m;
        }
        let acc = tun.accept_tunnel(stream).await?;
        Ok::<(TunnelAccepted, ConnectionMeta), anyhow::Error>((acc, meta))
    })
    .await;

    let Ok(Ok((tun_acc, mut meta))) = accepted else {
        return;
    };

    let proto_chain = pipeline.inner_chain;
    match tun_acc {
        TunnelAccepted::SingleStream(s) => {
            if let Ok(outcome) = proto_chain.accept(s, meta).await {
                dispatcher.dispatch(outcome).await;
            }
        }
        TunnelAccepted::MultiplexedStreams(mut rx) => {
            while let Some(sub_s) = rx.recv().await {
                let pc = Arc::clone(&proto_chain);
                let d = Arc::clone(&dispatcher);
                let m = meta.clone();
                tokio::spawn(async move {
                    if let Ok(outcome) = pc.accept(sub_s, m).await {
                        d.dispatch(outcome).await;
                    }
                });
            }
        }
        TunnelAccepted::Datagram(dgram) => {
            meta.network = "udp";
            if let Ok(outcome) = tokio::time::timeout(
                Duration::from_secs(60),
                proto_chain.protocol().accept_tunnel_datagram(dgram, meta),
            )
            .await
            .unwrap_or_else(|_| Err(anyhow!("tunnel udp handshake timed out")))
            {
                dispatcher.dispatch(outcome).await;
            }
        }
    }
}

async fn handle_accepted_tcp_stream(
    stream: BoxStream,
    meta: ConnectionMeta,
    mode: Option<FramingMode>,
    tunnel: Option<TunnelPipeline>,
    dispatcher: Arc<Dispatcher>,
) {
    if let Some(tun_pipe) = tunnel {
        handle_accepted_tunnel_stream(stream, meta, tun_pipe, dispatcher).await;
        return;
    }

    if let Some(framing) = mode {
        framing.run_stream(stream, meta, dispatcher).await;
    }
}

const MAX_CONCURRENT_UDP_SLOW_DECRYPT: usize = 256;
const MAX_CONCURRENT_UDP_CACHED_IP_DECRYPT: usize = 1024;
const UDP_PP_CACHE_CAPACITY: usize = 8192;
const UDP_PP_CACHE_TTL: Duration = Duration::from_secs(300);

#[derive(Default)]
struct UdpPpPeerCacheInner {
    seq: u64,
    entries: HashMap<SocketAddr, (SocketAddr, Instant, u64)>,
    order: std::collections::VecDeque<(u64, SocketAddr)>,
}

#[derive(Default)]
struct UdpPpPeerCache {
    inner: SyncMutex<UdpPpPeerCacheInner>,
}

impl UdpPpPeerCache {
    fn record(
        &self,
        wire_peer: SocketAddr,
        real_peer: SocketAddr,
        now: Instant,
        active_peers: &DashMap<SocketAddr, usize>,
    ) {
        let mut g = self.inner.lock();
        g.seq = g.seq.wrapping_add(1);
        let seq = g.seq;
        g.entries.insert(wire_peer, (real_peer, now, seq));
        g.order.push_back((seq, wire_peer));

        let mut budget = 16usize;
        while g.entries.len() > UDP_PP_CACHE_CAPACITY && budget > 0 {
            budget -= 1;
            let Some((old_seq, old_peer)) = g.order.pop_front() else {
                break;
            };
            let matches_seq = g
                .entries
                .get(&old_peer)
                .is_some_and(|&(_, _, cur_seq)| cur_seq == old_seq);
            if !matches_seq {
                continue;
            }
            if active_peers.contains_key(&old_peer) {
                g.seq = g.seq.wrapping_add(1);
                let refreshed_seq = g.seq;
                if let Some(slot) = g.entries.get_mut(&old_peer) {
                    slot.1 = now;
                    slot.2 = refreshed_seq;
                }
                g.order.push_back((refreshed_seq, old_peer));
            } else {
                g.entries.remove(&old_peer);
            }
        }

        if g.order.len() > UDP_PP_CACHE_CAPACITY * 4 {
            let entries_ref = &g.entries;
            let filtered: std::collections::VecDeque<(u64, SocketAddr)> = g
                .order
                .iter()
                .copied()
                .filter(|&(s, k)| entries_ref.get(&k).is_some_and(|&(_, _, cs)| cs == s))
                .collect();
            g.order = filtered;
        }
    }

    fn lookup(
        &self,
        wire_peer: &SocketAddr,
        now: Instant,
        active_peers: &DashMap<SocketAddr, usize>,
    ) -> Option<SocketAddr> {
        let mut g = self.inner.lock();
        let is_active = active_peers.contains_key(wire_peer);
        if let Some(&(real_peer, ts, _)) = g.entries.get(wire_peer) {
            if is_active || now.saturating_duration_since(ts) <= UDP_PP_CACHE_TTL {
                if now.saturating_duration_since(ts) >= Duration::from_secs(30) {
                    g.seq = g.seq.wrapping_add(1);
                    let new_seq = g.seq;
                    if let Some(slot) = g.entries.get_mut(wire_peer) {
                        slot.1 = now;
                        slot.2 = new_seq;
                    }
                    g.order.push_back((new_seq, *wire_peer));
                } else if let Some(slot) = g.entries.get_mut(wire_peer) {
                    slot.1 = now;
                }
                return Some(real_peer);
            }
            g.entries.remove(wire_peer);
        }
        None
    }

    fn evict_expired(&self, now: Instant, active_peers: &DashMap<SocketAddr, usize>) {
        let mut g = self.inner.lock();
        g.entries.retain(|k, (_, ts, _)| {
            active_peers.contains_key(k) || now.saturating_duration_since(*ts) <= UDP_PP_CACHE_TTL
        });
        let entries_ref = &g.entries;
        let filtered: std::collections::VecDeque<(u64, SocketAddr)> = g
            .order
            .iter()
            .copied()
            .filter(|&(s, k)| entries_ref.get(&k).is_some_and(|&(_, _, cs)| cs == s))
            .collect();
        g.order = filtered;
    }
}

type NativeNatKey = (SocketAddr, Option<u32>);
type NativeNatVal = (u64, mpsc::Sender<(Bytes, TargetAddr)>);

#[allow(clippy::too_many_arguments)]
fn deliver_or_spawn_udp_nat_session(
    nat_table: &Arc<UdpNatTable<NativeNatKey, NativeNatVal>>,
    peer_sessions: &Arc<DashMap<SocketAddr, usize>>,
    next_gen: &Arc<AtomicU64>,
    listener: &ZeroIdleUdpListener,
    codec: &NativeUdpCodec,
    dispatcher: &Arc<Dispatcher>,
    holder_tracker: &Arc<UdpListenerHolderTracker>,
    listener_cancel: &CancellationToken,
    local_addr: SocketAddr,
    wire_peer: SocketAddr,
    real_peer: SocketAddr,
    uid: Option<u32>,
    target: TargetAddr,
    plain_payload: Bytes,
    skip_accounting: bool,
) {
    if listener_cancel.is_cancelled() {
        return;
    }

    let key: NativeNatKey = (wire_peer, uid);
    let (plain_payload, target) = if let Some(((sess_gen, tx), _)) = nat_table.get_and_touch(&key) {
        match tx.try_send((plain_payload, target)) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => return,
            Err(mpsc::error::TrySendError::Closed(returned)) => {
                let _ = nat_table.remove_if(&key, |(g, _)| *g == sess_gen);
                returned
            }
        }
    } else {
        (plain_payload, target)
    };

    let mut created_rx = None;
    let mut created_gen = 0u64;
    let ((_g, tx), activity, inserted) = nat_table.get_or_insert_with(key, |_| {
        let g = next_gen.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel::<(Bytes, TargetAddr)>(128);
        created_rx = Some(rx);
        created_gen = g;
        ((g, tx), None)
    });

    let _ = tx.try_send((plain_payload, target.clone()));
    if !inserted {
        return;
    }

    let rx = created_rx.expect("receiver created when inserted is true");
    let my_gen = created_gen;
    {
        let mut count = peer_sessions.entry(wire_peer).or_insert(0);
        *count = count.saturating_add(1);
    }

    let holder_guard = holder_tracker.track();
    let session_cancel = listener_cancel.child_token();
    let listener_reply = listener.clone();
    let codec_reply = codec.clone();
    let activity_reply = Arc::clone(&activity);
    let channel_dgram = ChannelInboundDatagram::new(rx, move |down_bytes, src_target| {
        let l = listener_reply.clone();
        let c = codec_reply.clone();
        let act = Arc::clone(&activity_reply);
        async move {
            let encrypted = c
                .encrypt(uid, wire_peer, &src_target, &down_bytes)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            let _ = l.send_to(&encrypted, wire_peer).await?;
            act.touch();
            Ok(down_bytes.len())
        }
    });

    let mut meta = ConnectionMeta::new(wire_peer, "udp");
    meta.real_peer_addr = real_peer;
    meta.local_addr = Some(local_addr);
    meta.user_id = uid;
    meta.target = Some(target);
    meta.skip_traffic_accounting = skip_accounting;

    let disp = Arc::clone(dispatcher);
    let nat_cleanup = Arc::clone(nat_table);
    let peers_cleanup = Arc::clone(peer_sessions);
    tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = session_cancel.cancelled() => {}
            _ = disp.dispatch(InboundOutcome::Datagram {
                datagram: Box::new(channel_dgram),
                meta,
            }) => {}
        }
        let _ = nat_cleanup.remove_if(&key, |(g, _)| *g == my_gen);
        let mut remove_peer = false;
        if let Some(mut c) = peers_cleanup.get_mut(&wire_peer) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                remove_peer = true;
            }
        }
        if remove_peer {
            peers_cleanup.remove_if(&wire_peer, |_, c| *c == 0);
        }
        drop(holder_guard);
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_native_udp_nat_loop(
    listener: ZeroIdleUdpListener,
    codec: NativeUdpCodec,
    ip_cache: Arc<IpUserCache>,
    udp_pp_enabled: bool,
    force_pp: bool,
    udp_timeout: Duration,
    dispatcher: Arc<Dispatcher>,
    holder_tracker: Arc<UdpListenerHolderTracker>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    let nat_table = Arc::new(UdpNatTable::<NativeNatKey, NativeNatVal>::new());
    let peer_sessions = Arc::new(DashMap::<SocketAddr, usize>::new());
    let pp_wire_to_peer = Arc::new(UdpPpPeerCache::default());
    let next_gen = Arc::new(AtomicU64::new(1));
    let slow_decrypt_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_UDP_SLOW_DECRYPT));
    let cached_ip_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_UDP_CACHED_IP_DECRYPT));

    // Periodic SwissTable, SS2022 UDP session, and UDP Proxy Protocol peer cache eviction sweep
    let nat_gc = Arc::clone(&nat_table);
    let pp_gc = Arc::clone(&pp_wire_to_peer);
    let codec_gc = codec.clone();
    let cancel_gc = cancel.child_token();
    let peers_gc = Arc::clone(&peer_sessions);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = cancel_gc.cancelled() => break,
                _ = ticker.tick() => {
                    let _ = nat_gc.evict_expired(udp_timeout);
                    codec_gc.evict_expired(udp_timeout);
                    pp_gc.evict_expired(Instant::now(), &peers_gc);
                }
            }
        }
    });

    tokio::spawn(async move {
        let local_addr = listener.local_addr();
        loop {
            let recv_res = tokio::select! {
                _ = cancel.cancelled() => break,
                r = listener.recv_datagram() => r,
            };
            let (raw_pkt, wire_peer) = match recv_res {
                Ok(pair) => pair,
                Err(_) => continue,
            };

            let mut real_peer = wire_peer;
            let mut pkt_slice: &[u8] = &raw_pkt;
            if udp_pp_enabled || force_pp {
                let now = Instant::now();
                match try_parse_proxy_header(pkt_slice) {
                    Ok(ParseStatus::Complete { header, consumed }) => {
                        if let Some(src) = header.source {
                            real_peer = src;
                        }
                        pp_wire_to_peer.record(wire_peer, real_peer, now, &peer_sessions);
                        pkt_slice = &pkt_slice[consumed..];
                        if pkt_slice.is_empty() {
                            continue;
                        }
                    }
                    _ => {
                        if let Some(cached_peer) =
                            pp_wire_to_peer.lookup(&wire_peer, now, &peer_sessions)
                        {
                            real_peer = cached_peer;
                        } else if force_pp {
                            continue;
                        }
                    }
                }
            }

            let pkt_bytes = if pkt_slice.len() == raw_pkt.len() {
                raw_pkt
            } else {
                raw_pkt.slice_ref(pkt_slice)
            };

            // 3-tier UDP authentication dispatch (`Q3` + `#28` + bounded tasks):
            // 1. Known active NAT `(ip, port)` (`peer_sessions` hit): fast inline poll in the recv loop.
            // 2. New port from an already-authenticated IP (`ip_cache` hit, e.g. CGNAT / relay):
            //    spawn onto Tokio multi-core pool using `cached_ip_sem` (1024) so up to 64 CGNAT
            //    trial decryptions never stall `recv_datagram()` (`Q3`), while staying isolated
            //    from random-IP UDP floods (`#28`) and strictly bounded.
            // 3. Unknown IP + new port: spawn gated by `slow_decrypt_sem` (256).
            if peer_sessions.contains_key(&wire_peer) {
                let codec_inline = codec.clone();
                let pkt_inline = pkt_bytes.clone();
                let mut dec_fut: Pin<
                    Box<dyn Future<Output = Result<(Option<u32>, TargetAddr, Bytes, bool)>> + Send>,
                > = Box::pin(async move {
                    codec_inline
                        .decrypt_async(pkt_inline, wire_peer, real_peer.ip())
                        .await
                });

                let mut cx = StdTaskContext::from_waker(noop_waker_ref());
                match dec_fut.as_mut().poll(&mut cx) {
                    StdPoll::Ready(Ok((uid, target, plain_payload, skip_accounting))) => {
                        deliver_or_spawn_udp_nat_session(
                            &nat_table,
                            &peer_sessions,
                            &next_gen,
                            &listener,
                            &codec,
                            &dispatcher,
                            &holder_tracker,
                            &cancel,
                            local_addr,
                            wire_peer,
                            real_peer,
                            uid,
                            target,
                            plain_payload,
                            skip_accounting,
                        );
                        continue;
                    }
                    StdPoll::Ready(Err(_)) => continue,
                    StdPoll::Pending => {}
                }
            }

            let is_cached_ip = !ip_cache.get_hints(real_peer.ip()).is_empty();
            let permit = if is_cached_ip {
                match Arc::clone(&cached_ip_sem).try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => continue,
                }
            } else {
                match Arc::clone(&slow_decrypt_sem).try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => continue,
                }
            };

            let holder_guard = holder_tracker.track();
            let tracker_c = Arc::clone(&holder_tracker);
            let decrypt_cancel = cancel.child_token();
            let nat_c = Arc::clone(&nat_table);
            let peers_c = Arc::clone(&peer_sessions);
            let gen_c = Arc::clone(&next_gen);
            let listener_c = listener.clone();
            let codec_c = codec.clone();
            let codec_dec = codec.clone();
            let disp_c = Arc::clone(&dispatcher);
            tokio::spawn(async move {
                let res = tokio::select! {
                    biased;
                    _ = decrypt_cancel.cancelled() => {
                        drop(permit);
                        drop(listener_c);
                        drop(holder_guard);
                        return;
                    }
                    r = codec_dec.decrypt_async(pkt_bytes, wire_peer, real_peer.ip()) => r,
                };
                drop(permit);
                if !decrypt_cancel.is_cancelled()
                    && let Ok((uid, target, plain_payload, skip_accounting)) = res
                {
                    deliver_or_spawn_udp_nat_session(
                        &nat_c,
                        &peers_c,
                        &gen_c,
                        &listener_c,
                        &codec_c,
                        &disp_c,
                        &tracker_c,
                        &decrypt_cancel,
                        local_addr,
                        wire_peer,
                        real_peer,
                        uid,
                        target,
                        plain_payload,
                        skip_accounting,
                    );
                }
                drop(listener_c);
                drop(holder_guard);
            });
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::Services;
    use crate::user::CoreUserStore;
    use crate::audit::AuditEngine;
    use crate::ip_cache::IpCacheManager;
    use soga_config::{CliArgs, load_with_env};

    async fn make_test_dispatcher(conf: &Arc<Conf>, spec: NodeSpec) -> (Arc<Services>, Arc<Dispatcher>) {
        let services = Services::new(Arc::clone(conf)).await.unwrap();
        let cancel = services.cancel.child_token();
        let user_store = Arc::new(CoreUserStore::new());
        let ip_cache = IpCacheManager::load_and_spawn(conf, spec, cancel.clone()).await;
        let limiters = services.limiters.for_node(spec, 0, 0);
        let audit = AuditEngine::new(
            conf,
            Some(Arc::clone(&services.geo)),
            Arc::clone(&services.dns),
            Arc::clone(&services.global_block_list),
            Arc::clone(&services.global_white_list),
        );
        let disp = Dispatcher::new(
            spec,
            conf,
            false,
            user_store,
            ip_cache,
            limiters,
            audit,
            Arc::clone(&services.router),
            Arc::clone(&services.access_log),
            cancel,
        );
        (services, disp)
    }

    #[tokio::test]
    async fn test_ssr_origin_rejected_and_tls_tunnels_require_certificate() {
        let listen_ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];

        // 1. SSR `origin` protocol rejected with error
        let ssr_conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=ssr:1\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let ssr_spec = NodeSpec::new(1, ServerType::Ssr);
        let (services1, disp1) = make_test_dispatcher(&ssr_conf, ssr_spec).await;
        let mut ssr_node = PanelNodeConfig::new(ServerType::Ssr, 18388);
        ssr_node.protocol = "origin".to_string();
        ssr_node.method = "aes-256-cfb".to_string();
        ssr_node.password = "mukey".to_string();

        let ssr_err = start_node_inbound(
            ssr_spec,
            &ssr_conf,
            &ssr_node,
            &[],
            None,
            &listen_ips,
            Arc::new(IpUserCache::default()),
            disp1,
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(ssr_err.to_string(), "ssr protocol origin can not identify users");
        services1.shutdown().await;

        // 2. TLS-based tunnel modes (`tls-tunnel`, `ws-tls-tunnel`, `quic-tunnel`) without certificate
        //    must return `"tls tunnel needs a certificate"`
        for tun_type in ["tls-tunnel", "ws-tls-tunnel", "quic-tunnel"] {
            let conf_str = format!(
                "nodes=ss:2\nip_user_cache_save_enable=false\ntunnel_enable=true\ntunnel_password=secret\ntunnel_type={tun_type}\n"
            );
            let conf = Arc::new(load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap());
            let spec = NodeSpec::new(2, ServerType::Ss);
            let (services, disp) = make_test_dispatcher(&conf, spec).await;
            let mut ss_node = PanelNodeConfig::new(ServerType::Ss, 19388);
            ss_node.cipher = "aes-256-gcm".to_string();

            let err = start_node_inbound(
                spec,
                &conf,
                &ss_node,
                &[],
                None,
                &listen_ips,
                Arc::new(IpUserCache::default()),
                disp,
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
            assert_eq!(
                err.to_string(),
                "tls tunnel needs a certificate",
                "unexpected error for {tun_type}"
            );
            services.shutdown().await;
        }
    }

    #[tokio::test]
    async fn test_xhttp_multiplexed_inbound_framing_relays_vless_stream() {
        use crate::node::NodeRuntime;
        use soga_panel::PanelData;
        use soga_proxy::{PanelCredential, TransportKind};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            let (mut sock, _) = target_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_port = probe.local_addr().unwrap().port();
        drop(probe);

        let conf_str = "nodes=vless:21\nlisten=127.0.0.1\nban_private_ip=false\nip_user_cache_save_enable=false\n";
        let conf = Arc::new(load_with_env(&CliArgs::default(), Some(conf_str), &[]).unwrap());
        let services = Services::new(Arc::clone(&conf)).await.unwrap();

        let spec = NodeSpec::new(21, ServerType::Vless);
        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let mut panel_node = PanelNodeConfig::new(ServerType::Vless, node_port);
        panel_node.transport = TransportKind::Xhttp;
        panel_node.path = "/xhttp-mux".to_string();

        let panel_data = PanelData {
            node: panel_node,
            users: vec![ProxyUser {
                id: 301,
                speed_limit_bps: 0,
                device_limit: 0,
                tcp_limit: 0,
                credential: PanelCredential::Uuid(uuid_str.to_string()),
            }],
            audit_rules: Vec::new(),
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        };

        let runtime = NodeRuntime::spawn_or_reconcile(None, spec, &panel_data, &services)
            .await
            .unwrap();

        let client_routes_toml = format!(
            r#"
[[routes]]
health_check = false
rules = ["port:1-65535"]
  [[routes.outs]]
  name = "vless-xhttp-client"
  type = "vless"
  server = "127.0.0.1"
  port = {node_port}
  uuid = "{uuid_str}"
  network = "xhttp"
  ws_path = "/xhttp-mux"
"#
        );
        let client_router = crate::route::Router::new(
            &conf,
            Arc::clone(&services.geo),
            Arc::clone(&services.dns),
            CancellationToken::new(),
        )
        .unwrap();
        client_router
            .reload_routes_toml_bytes(client_routes_toml.as_bytes())
            .unwrap();

        let dest = TargetAddr::from(target_addr);
        let selected = client_router.select_outbound(&dest, None, None, None, None, None, false);
        let dummy_meta = ConnectionMeta::new("127.0.0.1:57777".parse().unwrap(), "tcp");
        let mut stream = selected
            .connector
            .connect_stream(&dest, &dummy_meta)
            .await
            .unwrap();
        stream.write_all(b"xhttp-mux-f06-payload").await.unwrap();
        stream.shutdown().await.unwrap();

        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"xhttp-mux-f06-payload");

        target_task.await.unwrap();
        runtime.shutdown().await;
        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_tls_version_validation_cipher_suites_and_prefer_server_order() {
        let base_conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=trojan:31\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(Arc::clone(&base_conf)).await.unwrap();
        let spec = NodeSpec::new(31, ServerType::Trojan);
        let mut panel_node = PanelNodeConfig::new(ServerType::Trojan, 20443);
        panel_node.tls_mode = TlsMode::Tls;
        panel_node.host = "example.com".to_string();

        // Generate self-signed cert material via CertManager
        let cert_conf = load_with_env(
            &CliArgs::default(),
            Some("nodes=trojan:31\ncert_mode=self_signed\nip_user_cache_save_enable=false"),
            &[],
        )
        .unwrap();
        let cert_services = Services::new(Arc::new(cert_conf)).await.unwrap();
        let mat = cert_services
            .cert
            .resolve_for_node(spec, &panel_node)
            .await
            .unwrap()
            .expect("self_signed must yield TLS material");

        // 1. Default TLS 1.2..=1.3 & ignore_client_order mirrors conf.tls.tls_prefer_server_cipher_suites
        let cfg_default = build_rustls_server_config(&base_conf, &panel_node, &mat).unwrap();
        assert_eq!(
            cfg_default.ignore_client_order,
            base_conf.tls.tls_prefer_server_cipher_suites
        );

        let mut client_order_conf = (*base_conf).clone();
        client_order_conf.tls.tls_prefer_server_cipher_suites = false;
        let cfg_client_order =
            build_rustls_server_config(&client_order_conf, &panel_node, &mat).unwrap();
        assert!(!cfg_client_order.ignore_client_order);

        // 2. Valid explicit versions (case-insensitive) + prefer server cipher suites + custom suites (hex + Go legacy aliases + unknown ignored)
        let mut custom_conf = (*base_conf).clone();
        custom_conf.tls.tls_min_version = "tls1.2".to_string();
        custom_conf.tls.tls_max_version = "TLS1.3".to_string();
        custom_conf.tls.tls_prefer_server_cipher_suites = true;
        custom_conf.tls.tls_cipher_suites =
            "0x1301:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305:UNKNOWN_FAKE_SUITE"
                .to_string();
        let cfg_custom = build_rustls_server_config(&custom_conf, &panel_node, &mat).unwrap();
        assert!(cfg_custom.ignore_client_order);

        // 3. Invalid / unsupported TLS versions and inverted range must error strictly
        for (min_v, max_v) in [
            ("1.3", "1.2"),
            ("1.0", "1.3"),
            ("1.1", "1.2"),
            ("tls1.0", ""),
            ("", "tls1.1"),
            ("ssl3.0", ""),
            ("", "invalid"),
        ] {
            let mut bad = (*base_conf).clone();
            bad.tls.tls_min_version = min_v.to_string();
            bad.tls.tls_max_version = max_v.to_string();
            assert!(
                build_rustls_server_config(&bad, &panel_node, &mat).is_err(),
                "expected error for min='{min_v}', max='{max_v}'"
            );
        }

        // 4. TLS 1.3-only version with TLS 1.2-only cipher suite must fail
        let mut mismatch = (*base_conf).clone();
        mismatch.tls.tls_min_version = "1.3".to_string();
        mismatch.tls.tls_max_version = "1.3".to_string();
        mismatch.tls.tls_cipher_suites = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string();
        assert!(build_rustls_server_config(&mismatch, &panel_node, &mat).is_err());

        cert_services.shutdown().await;
        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_resolve_fallback_addr_ignores_panel_dest_and_force_close_ssl_skips_tls() {
        use soga_proxy::protocol::vless::{VlessOutbound, VlessOutboundConfig};
        use soga_proxy::{OutboundConnector, PanelCredential};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. Unconfigured FallbackAddr returns None (never falls back to panel_node.dest)
        assert_eq!(resolve_fallback_addr(&FallbackAddr::default()), None);

        // 2. force_close_ssl = true skips TlsInbound even when panel_node.tls_mode == TlsMode::Tls and tls_material == None
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            let (mut sock, _) = target_listener.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_port = probe.local_addr().unwrap().port();
        drop(probe);

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=vless:32\nforce_close_ssl=true\nban_private_ip=false\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let spec = NodeSpec::new(32, ServerType::Vless);
        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let users = vec![ProxyUser {
            id: 401,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Uuid(uuid_str.to_string()),
        }];

        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let cancel = services.cancel.child_token();
        let user_store = Arc::new(CoreUserStore::from_users(&users));
        let ip_cache = IpCacheManager::load_and_spawn(&conf, spec, cancel.clone()).await;
        let limiters = services.limiters.for_node(spec, 0, 0);
        limiters.update_users(&users);
        let audit = AuditEngine::new(
            &conf,
            Some(Arc::clone(&services.geo)),
            Arc::clone(&services.dns),
            Arc::clone(&services.global_block_list),
            Arc::clone(&services.global_white_list),
        );
        let disp = Dispatcher::new(
            spec,
            &conf,
            false,
            user_store,
            ip_cache,
            limiters,
            audit,
            Arc::clone(&services.router),
            Arc::clone(&services.access_log),
            cancel.clone(),
        );

        let mut panel_node = PanelNodeConfig::new(ServerType::Vless, node_port);
        panel_node.tls_mode = TlsMode::Tls;
        panel_node.dest = "www.microsoft.com:443".to_string();

        let listen_ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        let mut running = start_node_inbound(
            spec,
            &conf,
            &panel_node,
            &users,
            None,
            &listen_ips,
            Arc::new(IpUserCache::default()),
            disp,
            cancel,
        )
        .await
        .expect("force_close_ssl=true must not require TLS certificate");
        assert!(!running.has_reloadable_tls_layer());

        let uuid_bytes = users[0].credential.parse_uuid_bytes().unwrap();
        let client_out = VlessOutbound::new(VlessOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", node_port),
            uuid: uuid_bytes,
            flow: None,
            encryption: None,
        })
        .unwrap();
        let dummy_meta = ConnectionMeta::new("127.0.0.1:51234".parse().unwrap(), "tcp");
        let mut stream = client_out
            .connect_stream(&TargetAddr::from(target_addr), &dummy_meta)
            .await
            .unwrap();
        stream.write_all(b"plain-after-nginx").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"plain-after-nginx");

        target_task.await.unwrap();
        running.shutdown().await;
        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_ss_obfs_udp_controls_native_udp_binding_when_obfs_enabled() {
        use tokio::net::{TcpListener, UdpSocket};

        let listen_ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port1 = probe.local_addr().unwrap().port();
        drop(probe);

        // 1. ss_simple_obfs = Http + default ss_obfs_udp = false -> native UDP NOT bound
        let conf_no_udp = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=ss:41\nss_obfs_udp=false\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let spec1 = NodeSpec::new(41, ServerType::Ss);
        let (services1, disp1) = make_test_dispatcher(&conf_no_udp, spec1).await;
        let mut ss_obfs_node = PanelNodeConfig::new(ServerType::Ss, port1);
        ss_obfs_node.cipher = "aes-256-gcm".to_string();
        ss_obfs_node.ss_simple_obfs = PanelSimpleObfsMode::Http;

        let mut running1 = start_node_inbound(
            spec1,
            &conf_no_udp,
            &ss_obfs_node,
            &[],
            None,
            &listen_ips,
            Arc::new(IpUserCache::default()),
            disp1,
            CancellationToken::new(),
        )
        .await
        .unwrap();

        let udp_probe = UdpSocket::bind(("127.0.0.1", port1)).await;
        assert!(
            udp_probe.is_ok(),
            "native UDP must NOT be bound when has_obfs=true and ss_obfs_udp=false"
        );
        drop(udp_probe);
        running1.shutdown().await;
        services1.shutdown().await;

        // 2. ss_simple_obfs = Http + ss_obfs_udp = true -> native UDP IS bound
        let probe2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = probe2.local_addr().unwrap().port();
        drop(probe2);

        let conf_with_udp = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=ss:42\nss_obfs_udp=true\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let spec2 = NodeSpec::new(42, ServerType::Ss);
        let (services2, disp2) = make_test_dispatcher(&conf_with_udp, spec2).await;
        let mut ss_obfs_node2 = PanelNodeConfig::new(ServerType::Ss, port2);
        ss_obfs_node2.cipher = "aes-256-gcm".to_string();
        ss_obfs_node2.ss_simple_obfs = PanelSimpleObfsMode::Http;

        let mut running2 = start_node_inbound(
            spec2,
            &conf_with_udp,
            &ss_obfs_node2,
            &[],
            None,
            &listen_ips,
            Arc::new(IpUserCache::default()),
            disp2,
            CancellationToken::new(),
        )
        .await
        .unwrap();

        assert!(
            UdpSocket::bind(("127.0.0.1", port2)).await.is_err(),
            "native UDP MUST be bound when ss_obfs_udp=true"
        );
        running2.shutdown().await;
        services2.shutdown().await;
    }

    #[tokio::test]
    async fn test_socks5_shared_port_udp_associate_skip_accounting_and_ssr_aead_plus_hy2_ech() {
        use crate::route::out::{CompiledOutbound, PortField, RawOut};
        use soga_proxy::protocol::socks::Socks5UdpHeader;
        use soga_proxy::transport::tls::inbound::ech::generate_ech_keypair;
        use soga_proxy::{OutboundConnector, PanelCredential};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, UdpSocket};

        let listen_ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];

        // 1. SOCKS5 shared-port `UDP_ASSOCIATE` ( case 8 +):
        //    reuses node port (no ephemeral port 0), relays UDP, and skips `CoreUserStore` billing (`*(meta+168)=1`)
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_echo_addr = udp_echo.local_addr().unwrap();
        let udp_echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let (n, peer) = udp_echo.recv_from(&mut buf).await.unwrap();
            udp_echo.send_to(&buf[..n], peer).await.unwrap();
        });

        let probe_socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = probe_socks.local_addr().unwrap().port();
        drop(probe_socks);

        let socks_conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=socks:51\nban_private_ip=false\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let socks_spec = NodeSpec::new(51, ServerType::Socks);
        let socks_users = vec![ProxyUser {
            id: 501,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::UserPass {
                username: "u501".to_string(),
                password: "p501".to_string(),
            },
        }];
        let socks_services = Services::new(Arc::clone(&socks_conf)).await.unwrap();
        let socks_user_store = Arc::new(CoreUserStore::from_users(&socks_users));
        let socks_ip_cache = IpCacheManager::load_and_spawn(
            &socks_conf,
            socks_spec,
            socks_services.cancel.child_token(),
        )
        .await;
        let socks_limiters = socks_services.limiters.for_node(socks_spec, 0, 0);
        socks_limiters.update_users(&socks_users);
        let socks_audit = AuditEngine::new(
            &socks_conf,
            Some(Arc::clone(&socks_services.geo)),
            Arc::clone(&socks_services.dns),
            Arc::clone(&socks_services.global_block_list),
            Arc::clone(&socks_services.global_white_list),
        );
        let socks_disp = Dispatcher::new(
            socks_spec,
            &socks_conf,
            false,
            Arc::clone(&socks_user_store),
            socks_ip_cache,
            socks_limiters,
            socks_audit,
            Arc::clone(&socks_services.router),
            Arc::clone(&socks_services.access_log),
            socks_services.cancel.child_token(),
        );
        let socks_node = PanelNodeConfig::new(ServerType::Socks, socks_port);
        let mut socks_running = start_node_inbound(
            socks_spec,
            &socks_conf,
            &socks_node,
            &socks_users,
            None,
            &listen_ips,
            Arc::new(IpUserCache::default()),
            socks_disp,
            socks_services.cancel.child_token(),
        )
        .await
        .unwrap();

        // Native UDP listener MUST already own `127.0.0.1:socks_port`
        assert!(UdpSocket::bind(("127.0.0.1", socks_port)).await.is_err());

        let socks_out_raw = RawOut {
            name: "socks-client".to_string(),
            out_type: "socks".to_string(),
            server: "127.0.0.1".to_string(),
            port: PortField::Single(socks_port),
            username: "u501".to_string(),
            password: "p501".to_string(),
            ..RawOut::default()
        };
        let socks_out = CompiledOutbound::build(&socks_out_raw, 0, &socks_conf).unwrap();
        let client_meta = ConnectionMeta::new("127.0.0.1:50001".parse().unwrap(), "udp");
        let socks_dgram = socks_out.connect_datagram(&client_meta).await.unwrap();
        socks_dgram
            .send_to(b"shared-port-udp", &TargetAddr::from(udp_echo_addr))
            .await
            .unwrap();
        let (reply_bytes, reply_src) = socks_dgram.recv_from().await.unwrap();
        assert_eq!(reply_bytes.as_ref(), b"shared-port-udp");
        assert_eq!(reply_src, TargetAddr::from(udp_echo_addr));
        drop(socks_dgram);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            socks_user_store.drain_traffic().is_empty(),
            "SOCKS5 UDP traffic must not be billed to user traffic store"
        );
        let _ = Socks5UdpHeader::encode(&TargetAddr::from(udp_echo_addr), b"x").unwrap();
        udp_echo_task.await.unwrap();
        socks_running.shutdown().await;
        socks_services.shutdown().await;

        // 2. SSR AEAD (`aes-256-gcm`) + `simple_obfs_http` end-to-end TCP relay ( +)
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_echo_addr = tcp_echo.local_addr().unwrap();
        let tcp_echo_task = tokio::spawn(async move {
            let (mut sock, _) = tcp_echo.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let probe_ssr = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssr_port = probe_ssr.local_addr().unwrap().port();
        drop(probe_ssr);

        let ssr_conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=ssr:52\nban_private_ip=false\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let ssr_spec = NodeSpec::new(52, ServerType::Ssr);
        let ssr_users = vec![ProxyUser {
            id: 502,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("userpass502".to_string()),
        }];
        let ssr_services = Services::new(Arc::clone(&ssr_conf)).await.unwrap();
        let ssr_user_store = Arc::new(CoreUserStore::from_users(&ssr_users));
        let ssr_ip_cache =
            IpCacheManager::load_and_spawn(&ssr_conf, ssr_spec, ssr_services.cancel.child_token())
                .await;
        let ssr_limiters = ssr_services.limiters.for_node(ssr_spec, 0, 0);
        ssr_limiters.update_users(&ssr_users);
        let ssr_audit = AuditEngine::new(
            &ssr_conf,
            Some(Arc::clone(&ssr_services.geo)),
            Arc::clone(&ssr_services.dns),
            Arc::clone(&ssr_services.global_block_list),
            Arc::clone(&ssr_services.global_white_list),
        );
        let ssr_disp = Dispatcher::new(
            ssr_spec,
            &ssr_conf,
            false,
            Arc::clone(&ssr_user_store),
            ssr_ip_cache,
            ssr_limiters,
            ssr_audit,
            Arc::clone(&ssr_services.router),
            Arc::clone(&ssr_services.access_log),
            ssr_services.cancel.child_token(),
        );
        let mut ssr_node = PanelNodeConfig::new(ServerType::Ssr, ssr_port);
        ssr_node.method = "aes-256-gcm".to_string();
        ssr_node.password = "node-master-pw".to_string();
        ssr_node.protocol = "auth_aes128_md5".to_string();
        ssr_node.obfs = "simple_obfs_http".to_string();

        let mut ssr_running = start_node_inbound(
            ssr_spec,
            &ssr_conf,
            &ssr_node,
            &ssr_users,
            None,
            &listen_ips,
            Arc::new(IpUserCache::default()),
            ssr_disp,
            ssr_services.cancel.child_token(),
        )
        .await
        .unwrap();

        let ssr_out_raw = RawOut {
            name: "ssr-aead-client".to_string(),
            out_type: "ssr".to_string(),
            server: "127.0.0.1".to_string(),
            port: PortField::Single(ssr_port),
            cipher: "aes-256-gcm".to_string(),
            password: "node-master-pw".to_string(),
            protocol: "auth_aes128_md5".to_string(),
            protocol_param: "502:userpass502".to_string(),
            obfs: "simple_obfs_http".to_string(),
            obfs_param: "cloudflare.com".to_string(),
            ..RawOut::default()
        };
        let ssr_out = CompiledOutbound::build(&ssr_out_raw, 0, &ssr_conf).unwrap();
        let mut ssr_stream = ssr_out
            .connect_stream(&TargetAddr::from(tcp_echo_addr), &client_meta)
            .await
            .unwrap();
        ssr_stream.write_all(b"ssr-aead-gcm-ok").await.unwrap();
        ssr_stream.shutdown().await.unwrap();
        let mut ssr_echoed = Vec::new();
        ssr_stream.read_to_end(&mut ssr_echoed).await.unwrap();
        assert_eq!(ssr_echoed, b"ssr-aead-gcm-ok");
        tcp_echo_task.await.unwrap();
        ssr_running.shutdown().await;
        ssr_services.shutdown().await;

        // 3. VLESS `panel_node.flow` validation ( case 1)
        let vless_conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=vless:53\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let vless_spec = NodeSpec::new(53, ServerType::Vless);
        let (vless_services, vless_disp) = make_test_dispatcher(&vless_conf, vless_spec).await;
        let mut bad_vless_node = PanelNodeConfig::new(ServerType::Vless, 25443);
        bad_vless_node.flow = "xtls-rprx-direct".to_string();
        let flow_err = start_node_inbound(
            vless_spec,
            &vless_conf,
            &bad_vless_node,
            &[],
            None,
            &listen_ips,
            Arc::new(IpUserCache::default()),
            vless_disp,
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert!(
            flow_err.to_string().contains("unknown vless flow"),
            "unexpected vless flow error: {flow_err}"
        );
        vless_services.shutdown().await;

        // 4. Hysteria2 QUIC ECH (`ech_key`) + `0 Mbps` BBR ( case 5)
        let hy_conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=hysteria:54\ncert_mode=self_signed\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let hy_spec = NodeSpec::new(54, ServerType::Hysteria);
        let (hy_services, hy_disp) = make_test_dispatcher(&hy_conf, hy_spec).await;
        let probe_hy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let hy_port = probe_hy.local_addr().unwrap().port();
        drop(probe_hy);

        let (_ech_entry, ech_pem) = generate_ech_keypair(9, "ech-public.example.com");
        let mut hy_node = PanelNodeConfig::new(ServerType::Hysteria, hy_port);
        hy_node.tls_mode = TlsMode::Tls;
        hy_node.host = "hy2.example.com".to_string();
        hy_node.ech_key = ech_pem;
        hy_node.up_bps = 0;
        hy_node.down_bps = 0;

        let hy_mat = hy_services
            .cert
            .resolve_for_node(hy_spec, &hy_node)
            .await
            .unwrap()
            .expect("self_signed cert for hy2");
        let mut hy_running = start_node_inbound(
            hy_spec,
            &hy_conf,
            &hy_node,
            &[],
            Some(&hy_mat),
            &listen_ips,
            Arc::new(IpUserCache::default()),
            hy_disp,
            hy_services.cancel.child_token(),
        )
        .await
        .expect("Hysteria2 QUIC with ECH + 0 Mbps BBR must start cleanly");
        assert!(hy_running.has_reloadable_tls_layer());
        hy_running.reload_tls_material(&hy_conf, &hy_node, &hy_mat).unwrap();
        hy_running.shutdown().await;
        hy_services.shutdown().await;
    }

    #[tokio::test]
    async fn test_partial_port_bind_failure_aborts_already_spawned_listeners() {
        use tokio::net::{TcpListener, UdpSocket};

        // Reserve two consecutive ports `p1` and `p2`, then occupy ONLY `p2`'s UDP socket so
        // `start_node_inbound` binds TCP+UDP on `p1` and TCP on `p2`, then fails on `p2` UDP!
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p1 = l1.local_addr().unwrap().port();
        drop(l1);

        let mut p2 = p1.saturating_add(1);
        let occupied_udp = loop {
            if p2 == 0 {
                p2 = 20_000;
            }
            if let Ok(tl) = TcpListener::bind(("127.0.0.1", p2)).await {
                drop(tl);
                if let Ok(ul) = UdpSocket::bind(("127.0.0.1", p2)).await {
                    break ul;
                }
            }
            p2 = p2.wrapping_add(1);
        };

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=ss:61\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let spec = NodeSpec::new(61, ServerType::Ss);
        let (services, disp) = make_test_dispatcher(&conf, spec).await;

        let mut ss_node = PanelNodeConfig::new(ServerType::Ss, p1);
        ss_node.cipher = "aes-256-gcm".to_string();
        if p2 > p1 {
            ss_node.port_range = Some((p2, p2));
        } else {
            ss_node.port_range = Some((p1, p1));
            ss_node.port = p2;
        }

        let listen_ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        let res = start_node_inbound(
            spec,
            &conf,
            &ss_node,
            &[],
            None,
            &listen_ips,
            Arc::new(IpUserCache::default()),
            disp,
            CancellationToken::new(),
        )
        .await;
        assert!(res.is_err(), "partial bind failure on p2 UDP must fail start_node_inbound");

        // Give aborted tasks a brief yield to release sockets, then verify `p1` TCP & UDP are BOTH free!
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        let rebind_tcp = TcpListener::bind(("127.0.0.1", p1)).await;
        assert!(
            rebind_tcp.is_ok(),
            "rollback guard must abort p1 TCP listener so port {p1} is not leaked"
        );
        let rebind_udp = UdpSocket::bind(("127.0.0.1", p1)).await;
        assert!(
            rebind_udp.is_ok(),
            "rollback guard must abort p1 UDP listener so port {p1} is not leaked"
        );

        drop(occupied_udp);
        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_native_udp_nat_loop_nonblocking_under_garbage_flood_and_downlink_touches_activity() {
        use crate::route::out::{CompiledOutbound, PortField, RawOut};
        use soga_proxy::{OutboundConnector, PanelCredential};
        use tokio::net::UdpSocket;

        // Upstream UDP server that sends 3 spaced downlink packets over 160ms in response to 1 initial uplink packet!
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (_n, peer) = upstream.recv_from(&mut buf).await.unwrap();
            for seq in 0..3u8 {
                tokio::time::sleep(Duration::from_millis(35)).await;
                upstream.send_to(&[b'D', seq], peer).await.unwrap();
            }
        });

        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ss_port = probe.local_addr().unwrap().port();
        drop(probe);

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(
                    "nodes=ss:62\nban_private_ip=false\nip_user_cache_save_enable=false\nudp_proxy_protocol=true",
                ),
                &[],
            )
            .unwrap(),
        );
        let spec = NodeSpec::new(62, ServerType::Ss);

        // Populate 80 users (> 64 trial-decryption threshold) so unknown garbage packets take slow path!
        let mut users = Vec::with_capacity(80);
        for id in 1..=80u32 {
            users.push(ProxyUser {
                id,
                speed_limit_bps: 0,
                device_limit: 0,
                tcp_limit: 0,
                credential: PanelCredential::Password(format!("secret-pw-{id}")),
            });
        }

        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let cancel = services.cancel.child_token();
        let user_store = Arc::new(CoreUserStore::from_users(&users));
        let ip_cache = IpCacheManager::load_and_spawn(&conf, spec, cancel.clone()).await;
        let limiters = services.limiters.for_node(spec, 0, 0);
        limiters.update_users(&users);
        let audit = AuditEngine::new(
            &conf,
            Some(Arc::clone(&services.geo)),
            Arc::clone(&services.dns),
            Arc::clone(&services.global_block_list),
            Arc::clone(&services.global_white_list),
        );
        let disp = Dispatcher::new(
            spec,
            &conf,
            false,
            user_store,
            ip_cache,
            limiters,
            audit,
            Arc::clone(&services.router),
            Arc::clone(&services.access_log),
            cancel.clone(),
        );

        let mut ss_node = PanelNodeConfig::new(ServerType::Ss, ss_port);
        ss_node.cipher = "aes-256-gcm".to_string();
        let listen_ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        let mut running = start_node_inbound(
            spec,
            &conf,
            &ss_node,
            &users,
            None,
            &listen_ips,
            Arc::new(IpUserCache::default()),
            disp,
            cancel,
        )
        .await
        .unwrap();

        // Blast 64 unauthenticated garbage UDP packets from 64 distinct attacker IPs concurrently
        // while User 80 opens a legitimate UDP stream!
        let flood_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for i in 0..64u8 {
            let mut garbage = format!(
                "PROXY TCP4 198.51.100.{} 127.0.0.1 40000 {ss_port}\r\n",
                i.saturating_add(1)
            )
            .into_bytes();
            garbage.extend(std::iter::repeat_n(i.wrapping_mul(37), 96));
            let _ = flood_sock.send_to(&garbage, ("127.0.0.1", ss_port)).await;
        }

        let ss_out = CompiledOutbound::build(
            &RawOut {
                name: "ss-udp-client".to_string(),
                out_type: "ss".to_string(),
                server: "127.0.0.1".to_string(),
                port: PortField::Single(ss_port),
                cipher: "aes-256-gcm".to_string(),
                password: "secret-pw-80".to_string(),
                ..RawOut::default()
            },
            0,
            &conf,
        )
        .unwrap();
        let meta = ConnectionMeta::new("127.0.0.1:51280".parse().unwrap(), "udp");
        let dgram = ss_out.connect_datagram(&meta).await.unwrap();
        dgram
            .send_to(b"start-downlink-stream", &TargetAddr::from(upstream_addr))
            .await
            .unwrap();

        for seq in 0..3u8 {
            let (pkt, src) = tokio::time::timeout(Duration::from_secs(2), dgram.recv_from())
                .await
                .expect("UDP NAT stream must not stall under garbage flood")
                .unwrap();
            assert_eq!(pkt.as_ref(), &[b'D', seq]);
            assert_eq!(src, TargetAddr::from(upstream_addr));
        }

        upstream_task.await.unwrap();
        running.shutdown().await;
        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_issue_90_cross_node_port_conflict_detection_and_deregistration() {
        use tokio::net::TcpListener;

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let shared_port = probe.local_addr().unwrap().port();
        drop(probe);

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=vless:901;vmess:902\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let listen_ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];

        let spec_a = NodeSpec::new(901, ServerType::Vless);
        let spec_b = NodeSpec::new(902, ServerType::Vmess);
        let (services_a, disp_a) = make_test_dispatcher(&conf, spec_a).await;
        let (services_b, disp_b) = make_test_dispatcher(&conf, spec_b).await;

        let node_a = PanelNodeConfig::new(ServerType::Vless, shared_port);
        let mut running_a = start_node_inbound(
            spec_a,
            &conf,
            &node_a,
            &[],
            None,
            &listen_ips,
            Arc::new(IpUserCache::default()),
            disp_a,
            CancellationToken::new(),
        )
        .await
        .unwrap();

        assert!(!has_active_port_conflict(shared_port, "tcp"));
        assert_eq!(active_port_claim_specs(shared_port, "tcp"), vec![spec_a]);

        let node_b = PanelNodeConfig::new(ServerType::Vmess, shared_port);
        let mut running_b = start_node_inbound(
            spec_b,
            &conf,
            &node_b,
            &[],
            None,
            &listen_ips,
            Arc::new(IpUserCache::default()),
            disp_b,
            CancellationToken::new(),
        )
        .await
        .unwrap();

        assert!(
            has_active_port_conflict(shared_port, "tcp"),
            "binding two distinct NodeSpecs on the same IP+port+proto must record active port conflict"
        );
        assert_eq!(active_port_claim_specs(shared_port, "tcp"), vec![spec_a, spec_b]);

        running_a.shutdown().await;
        assert!(!has_active_port_conflict(shared_port, "tcp"));
        assert_eq!(active_port_claim_specs(shared_port, "tcp"), vec![spec_b]);

        running_b.shutdown().await;
        assert!(active_port_claim_specs(shared_port, "tcp").is_empty());

        services_a.shutdown().await;
        services_b.shutdown().await;
    }
}
