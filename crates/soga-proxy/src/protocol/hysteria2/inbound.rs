use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use quinn::crypto::rustls::QuicServerConfig;
use tokio::sync::{mpsc, oneshot};

use crate::protocol::hysteria2::brutal::{BrutalConfig, negotiate_inbound_brutal_bps};
use crate::protocol::hysteria2::http3::{
    HysteriaQuicConnection, MasqueradeConfig, serve_hysteria_h3,
};
use crate::protocol::hysteria2::socket::SalamanderUdpSocket;
use crate::protocol::hysteria2::stream::Hysteria2Stream;
use crate::protocol::hysteria2::udp::spawn_server_udp_dispatcher;
use crate::protocol::hysteria2::varint::{
    random_ascii_padding, read_tcp_request_body, write_tcp_response,
};
use crate::transport::tls::EchServerInterceptor;
use crate::transport::tls::inbound::ech::EchQuicServerConfig;
use crate::user::{ProxyUser, UserManager};
use crate::{
    BoxFuture, BoxStream, ConnectionMeta, InboundOutcome, InboundProtocolHandler,
};

/// Configuration for [`Hysteria2Inbound`].
#[derive(Clone, Debug)]
pub struct Hysteria2InboundConfig {
    /// Rustls server TLS configuration (will automatically ensure ALPN `h3` is advertised).
    pub tls_config: Arc<rustls::ServerConfig>,
    /// Optional RFC 9849 Encrypted Client Hello (`0xFE0D`) QUIC server interceptor (`).
    pub ech: Option<Arc<EchServerInterceptor>>,
    /// Optional Salamander UDP obfuscation password (`None` or empty = plain QUIC).
    pub obfs_password: Option<String>,
    /// Node downstream bandwidth ceiling (client -> server RX rate advertised in `Hysteria-CC-RX`), in bytes/sec.
    pub server_rx_bps: u64,
    /// Node upstream bandwidth ceiling (server -> client TX rate used by Brutal CC), in bytes/sec.
    pub server_tx_bps: u64,
    /// Ignore client-reported `Hysteria-CC-RX` and advertise `"auto"` (`BBR`/QUIC CC).
    pub ignore_client_bandwidth: bool,
    /// Enable QUIC Unreliable Datagram UDP relay (`Hysteria-UDP: true`).
    pub udp_enabled: bool,
    /// Accept Proxy Protocol v1/v2 headers on incoming UDP packets.
    pub udp_proxy_protocol: bool,
    /// Drop incoming UDP packets that do not carry a valid Proxy Protocol v1/v2 header.
    pub force_proxy_protocol: bool,
    /// HTTP/3 masquerade response behavior when authentication fails.
    pub masquerade: MasqueradeConfig,
    /// QUIC maximum idle timeout (defaults to 30 seconds).
    pub max_idle_timeout: Duration,
}

impl Hysteria2InboundConfig {
    pub fn new(tls_config: Arc<rustls::ServerConfig>) -> Self {
        Self {
            tls_config,
            ech: None,
            obfs_password: None,
            server_rx_bps: 0,
            server_tx_bps: 0,
            ignore_client_bandwidth: false,
            udp_enabled: true,
            udp_proxy_protocol: false,
            force_proxy_protocol: false,
            masquerade: MasqueradeConfig::NotFound,
            max_idle_timeout: Duration::from_secs(30),
        }
    }

    pub fn with_ech(mut self, ech: Option<Arc<EchServerInterceptor>>) -> Self {
        self.ech = ech;
        self
    }

    pub fn with_server_tx_bps(mut self, bps: u64) -> Self {
        self.server_tx_bps = bps;
        self
    }

    pub fn with_udp_proxy_protocol(mut self, udp_pp: bool, force_pp: bool) -> Self {
        self.udp_proxy_protocol = udp_pp;
        self.force_proxy_protocol = force_pp;
        self
    }
}

fn build_quic_crypto(
    tls_config: &rustls::ServerConfig,
    ech: Option<&Arc<EchServerInterceptor>>,
) -> Result<Arc<dyn quinn::crypto::ServerConfig>> {
    let mut tls = tls_config.clone();
    if !tls.alpn_protocols.iter().any(|p| p == b"h3") {
        tls.alpn_protocols.insert(0, b"h3".to_vec());
    }
    let tls_arc = Arc::new(tls);
    // Validate upfront that `rustls::ServerConfig` permits TLS 1.3 QUIC sessions;
    // `QuicServerConfig::try_from` alone does not verify enabled protocol versions,
    // which would otherwise panic inside `quinn-proto` on the first incoming QUIC packet.
    rustls::quic::ServerConnection::new(
        Arc::clone(&tls_arc),
        rustls::quic::Version::V1,
        Vec::new(),
    )
    .map_err(|e| anyhow::anyhow!("Hysteria2 QUIC requires TLS 1.3 enabled in TLS config: {e}"))?;
    let quic_cfg = Arc::new(QuicServerConfig::try_from(tls_arc)?);
    if let Some(ech_interceptor) = ech {
        Ok(Arc::new(
            EchQuicServerConfig::new(quic_cfg, Arc::clone(ech_interceptor))
                .with_tls_config(tls_config),
        ))
    } else {
        Ok(quic_cfg)
    }
}

fn build_quinn_transport(
    max_idle_timeout: Duration,
    udp_enabled: bool,
    brutal_rate: Option<Arc<AtomicU64>>,
) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1024));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(256));
    if let Ok(idle) = max_idle_timeout.try_into() {
        transport.max_idle_timeout(Some(idle));
    }
    if udp_enabled {
        transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        transport.datagram_send_buffer_size(2 * 1024 * 1024);
    } else {
        transport.datagram_receive_buffer_size(None);
    }
    if let Some(rate_bps) = brutal_rate {
        transport.congestion_controller_factory(Arc::new(BrutalConfig::new(rate_bps)));
    } else {
        transport.congestion_controller_factory(BrutalConfig::bbr_fallback_factory());
    }
    transport
}

/// RAII handle shutting down the Hysteria2 QUIC `Endpoint` when dropped,
/// supporting zero-downtime TLS certificate hot-reload and async graceful shutdown.
pub struct Hysteria2ListenerGuard {
    endpoint: Option<quinn::Endpoint>,
    local_addr: SocketAddr,
    accept_task: Option<tokio::task::JoinHandle<()>>,
    shared_quic_crypto: Arc<ArcSwap<Arc<dyn quinn::crypto::ServerConfig>>>,
    ech: Option<Arc<EchServerInterceptor>>,
    base_transport: Arc<quinn::TransportConfig>,
}

impl Hysteria2ListenerGuard {
    pub fn local_addr(&self) -> Result<SocketAddr> {
        if let Some(ref ep) = self.endpoint {
            Ok(ep.local_addr()?)
        } else {
            Ok(self.local_addr)
        }
    }

    /// Atomically swaps the QUIC/TLS server certificate configuration without dropping active connections.
    pub fn reload_tls_config(&self, tls_config: Arc<rustls::ServerConfig>) -> Result<()> {
        let Some(ref endpoint) = self.endpoint else {
            bail!("hysteria2 listener already shut down");
        };
        let quic_crypto = build_quic_crypto(&tls_config, self.ech.as_ref())?;
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::clone(&quic_crypto));
        server_cfg.transport_config(Arc::clone(&self.base_transport));
        self.shared_quic_crypto.store(Arc::new(quic_crypto));
        endpoint.set_server_config(Some(server_cfg));
        Ok(())
    }

    pub fn close(&self) {
        if let Some(ref task) = self.accept_task {
            task.abort();
        }
        if let Some(ref endpoint) = self.endpoint {
            endpoint.close(quinn::VarInt::from_u32(0), b"shutdown");
        }
    }

    /// Cleanly aborts the accept loop, closes and drops the QUIC endpoint, and waits up to `500ms`
    /// for `wait_idle()` so the underlying UDP socket FD is released immediately.
    pub async fn shutdown(&mut self) {
        if let Some(task) = self.accept_task.take() {
            task.abort();
            let _ = task.await;
        }
        if let Some(endpoint) = self.endpoint.take() {
            endpoint.close(quinn::VarInt::from_u32(0), b"shutdown");
            let _ =
                tokio::time::timeout(Duration::from_millis(500), endpoint.wait_idle()).await;
            drop(endpoint);
            tokio::task::yield_now().await;
        }
    }
}

impl Drop for Hysteria2ListenerGuard {
    fn drop(&mut self) {
        self.close();
    }
}

/// Hysteria2 QUIC + HTTP/3 + Salamander Inbound Handler.
pub struct Hysteria2Inbound {
    config: Hysteria2InboundConfig,
    users: Arc<UserManager>,
}

impl Hysteria2Inbound {
    pub fn new(config: Hysteria2InboundConfig, initial_users: &[ProxyUser]) -> Self {
        Self {
            config,
            users: Arc::new(UserManager::from_users(initial_users)),
        }
    }

    pub fn with_user_manager(config: Hysteria2InboundConfig, users: Arc<UserManager>) -> Self {
        Self { config, users }
    }

    pub fn user_manager(&self) -> &Arc<UserManager> {
        &self.users
    }

    /// Binds a Salamander-capable QUIC UDP listener at `bind_addr` and yields authenticated
    /// TCP [`InboundOutcome::Stream`]s and UDP [`InboundOutcome::Datagram`] sessions.
    pub fn start_listener(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<(
        SocketAddr,
        mpsc::Receiver<InboundOutcome>,
        Hysteria2ListenerGuard,
    )> {
        let socket = SalamanderUdpSocket::bind_with_options(
            bind_addr,
            self.config.obfs_password.as_deref(),
            self.config.udp_proxy_protocol,
            self.config.force_proxy_protocol,
        )?;
        let local_addr = quinn::AsyncUdpSocket::local_addr(socket.as_ref())?;

        let quic_crypto = build_quic_crypto(&self.config.tls_config, self.config.ech.as_ref())?;
        let base_transport = Arc::new(build_quinn_transport(
            self.config.max_idle_timeout,
            self.config.udp_enabled,
            None,
        ));
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::clone(&quic_crypto));
        server_cfg.transport_config(Arc::clone(&base_transport));

        let shared_quic_crypto = Arc::new(ArcSwap::from_pointee(quic_crypto));
        let ech_for_guard = self.config.ech.clone();
        let runtime = quinn::default_runtime()
            .ok_or_else(|| anyhow::anyhow!("no quinn tokio runtime active"))?;

        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_cfg),
            socket,
            runtime,
        )?;

        let (outcomes_tx, outcomes_rx) = mpsc::channel::<InboundOutcome>(1024);
        let endpoint_loop = endpoint.clone();
        let users = Arc::clone(&self.users);
        let masquerade = Arc::new(self.config.masquerade.clone());
        let udp_enabled = self.config.udp_enabled;
        let server_rx_bps = self.config.server_rx_bps;
        let server_tx_bps = self.config.server_tx_bps;
        let ignore_client_bw = self.config.ignore_client_bandwidth;
        let use_bbr_tx = ignore_client_bw;
        let max_idle_timeout = self.config.max_idle_timeout;
        let crypto_for_loop = Arc::clone(&shared_quic_crypto);

        let accept_task = tokio::spawn(async move {
            while let Some(incoming) = endpoint_loop.accept().await {
                let outcomes_conn = outcomes_tx.clone();
                let users_conn = Arc::clone(&users);
                let masq_conn = Arc::clone(&masquerade);
                let crypto_snap = (*crypto_for_loop.load_full()).clone();

                tokio::spawn(async move {
                    let conn_rate_bps = if use_bbr_tx {
                        None
                    } else {
                        Some(Arc::new(AtomicU64::new(0)))
                    };
                    let mut per_conn_cfg = quinn::ServerConfig::with_crypto(crypto_snap);
                    let transport = build_quinn_transport(
                        max_idle_timeout,
                        udp_enabled,
                        conn_rate_bps.clone(),
                    );
                    per_conn_cfg.transport_config(Arc::new(transport));
                    let Ok(connecting) = incoming.accept_with(Arc::new(per_conn_cfg)) else {
                        return;
                    };
                    let Ok(conn) = connecting.await else {
                        return;
                    };
                    Self::handle_quic_connection_with_cc(
                        conn,
                        local_addr,
                        users_conn,
                        masq_conn,
                        udp_enabled,
                        server_rx_bps,
                        server_tx_bps,
                        ignore_client_bw,
                        conn_rate_bps,
                        outcomes_conn,
                    )
                    .await;
                });
            }
        });

        Ok((
            local_addr,
            outcomes_rx,
            Hysteria2ListenerGuard {
                endpoint: Some(endpoint),
                local_addr,
                accept_task: Some(accept_task),
                shared_quic_crypto,
                ech: ech_for_guard,
                base_transport,
            },
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn handle_quic_connection(
        conn: quinn::Connection,
        local_addr: SocketAddr,
        users: Arc<UserManager>,
        masquerade: Arc<MasqueradeConfig>,
        udp_enabled: bool,
        server_rx_bps: u64,
        ignore_client_bw: bool,
        outcomes_tx: mpsc::Sender<InboundOutcome>,
    ) {
        Self::handle_quic_connection_with_cc(
            conn,
            local_addr,
            users,
            masquerade,
            udp_enabled,
            server_rx_bps,
            0,
            ignore_client_bw,
            None,
            outcomes_tx,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_quic_connection_with_cc(
        conn: quinn::Connection,
        local_addr: SocketAddr,
        users: Arc<UserManager>,
        masquerade: Arc<MasqueradeConfig>,
        udp_enabled: bool,
        server_rx_bps: u64,
        server_tx_bps: u64,
        ignore_client_bw: bool,
        brutal_rate_bps: Option<Arc<AtomicU64>>,
        outcomes_tx: mpsc::Sender<InboundOutcome>,
    ) {
        let peer_addr = conn.remote_address();
        let authenticated = Arc::new(AtomicBool::new(false));
        let authed_uid = Arc::new(AtomicU32::new(0));
        let (tcp_tx, mut tcp_rx) = mpsc::channel::<(quinn::SendStream, quinn::RecvStream)>(256);

        let quic_mux =
            HysteriaQuicConnection::new(conn.clone(), Arc::clone(&authenticated), tcp_tx);

        // Spawn hijacked 0x401 TCP stream acceptor
        let outcomes_tcp = outcomes_tx.clone();
        let authed_uid_tcp = Arc::clone(&authed_uid);
        let users_tcp = Arc::clone(&users);
        let tcp_accept_task = tokio::spawn(async move {
            while let Some((mut send, mut recv)) = tcp_rx.recv().await {
                let outcomes_item = outcomes_tcp.clone();
                let uid = authed_uid_tcp.load(Ordering::Acquire);
                let users_stream = Arc::clone(&users_tcp);
                tokio::spawn(async move {
                    if users_stream.load().get_by_id(uid).is_none() {
                        let pad = random_ascii_padding(64, 256);
                        let _ = write_tcp_response(
                            &mut send,
                            false,
                            "user not found",
                            pad.as_bytes(),
                        )
                        .await;
                        let _ = send.finish();
                        return;
                    }
                    let target = match read_tcp_request_body(&mut recv).await {
                        Ok(t) => t,
                        Err(e) => {
                            let pad = random_ascii_padding(64, 256);
                            let _ =
                                write_tcp_response(&mut send, false, &e.to_string(), pad.as_bytes())
                                    .await;
                            let _ = send.finish();
                            return;
                        }
                    };
                    if users_stream.load().get_by_id(uid).is_none() {
                        let pad = random_ascii_padding(64, 256);
                        let _ = write_tcp_response(
                            &mut send,
                            false,
                            "user not found",
                            pad.as_bytes(),
                        )
                        .await;
                        let _ = send.finish();
                        return;
                    }
                    let pad = random_ascii_padding(128, 512);
                    if write_tcp_response(&mut send, true, "", pad.as_bytes())
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let mut meta = ConnectionMeta::new(peer_addr, "tcp");
                    meta.local_addr = Some(local_addr);
                    meta.alpn = Some("h3".to_string());
                    meta.user_id = Some(uid);
                    meta.target = Some(target);

                    let stream = Box::new(Hysteria2Stream::new(send, recv)) as BoxStream;
                    let _ = outcomes_item
                        .send(InboundOutcome::Stream { stream, meta })
                        .await;
                });
            }
        });

        let (auth_uid_tx, auth_uid_rx) = oneshot::channel::<u32>();
        let conn_for_udp = conn.clone();
        let outcomes_udp = outcomes_tx.clone();
        let on_auth = Box::new(move |uid: u32, client_rx_bps: u64| {
            if let Some(ref rate_handle) = brutal_rate_bps {
                let negotiated =
                    negotiate_inbound_brutal_bps(server_tx_bps, client_rx_bps, ignore_client_bw);
                rate_handle.store(negotiated, Ordering::Release);
            }
            let _ = auth_uid_tx.send(uid);
            if udp_enabled {
                let mut udp_meta = ConnectionMeta::new(peer_addr, "udp");
                udp_meta.local_addr = Some(local_addr);
                udp_meta.alpn = Some("h3".to_string());
                udp_meta.user_id = Some(uid);
                spawn_server_udp_dispatcher(conn_for_udp, udp_meta, outcomes_udp);
            }
        });

        let users_for_cancel = Arc::clone(&users);
        let user_cancel_watch = async move {
            let Ok(uid) = auth_uid_rx.await else {
                std::future::pending::<()>().await;
                return;
            };
            match users_for_cancel.user_cancel_token(uid) {
                Some(token) => token.cancelled().await,
                None => {
                    // User was removed or rotated concurrently right after `/auth`.
                }
            }
        };

        let users_for_h3 = Arc::clone(&users);
        tokio::select! {
            _ = serve_hysteria_h3(
                quic_mux,
                move || users_for_h3.load_full(),
                authenticated,
                authed_uid,
                udp_enabled,
                server_rx_bps,
                ignore_client_bw,
                masquerade,
                on_auth,
            ) => {}
            _ = user_cancel_watch => {}
        }

        tcp_accept_task.abort();
        conn.close(quinn::VarInt::from_u32(0x100), b"");
    }
}

impl InboundProtocolHandler for Hysteria2Inbound {
    fn protocol_name(&self) -> &'static str {
        "hysteria2"
    }

    fn update_users(&self, users: &[ProxyUser]) {
        self.users.update(users);
    }

    fn handle_stream<'a>(
        &'a self,
        _stream: BoxStream,
        _meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundOutcome>> {
        Box::pin(async {
            bail!(
                "hysteria2 operates natively over QUIC/UDP endpoints via Hysteria2Inbound::start_listener"
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::tls::ring_crypto_provider;

    #[test]
    fn test_hysteria2_rejects_tls12_only_server_config_without_panic() {
        let provider = ring_crypto_provider();
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()),
        );
        let tls12_only = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let err = match build_quic_crypto(&tls12_only, None) {
            Ok(_) => panic!("TLS 1.2-only ServerConfig must be rejected upfront for QUIC/Hysteria2"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("TLS 1.3"), "unexpected error: {err}");
    }
}
