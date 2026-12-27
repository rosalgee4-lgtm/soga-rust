use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use dashmap::DashMap;
use parking_lot::Mutex as SyncMutex;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use tokio::net::lookup_host;
use tokio::sync::mpsc;

use crate::protocol::hysteria2::brutal::{BrutalConfig, negotiate_outbound_brutal_bps};
use crate::protocol::hysteria2::http3::{
    H3ClientKeepAlive, HysteriaAuthResult, client_authenticate_h3,
};
use crate::protocol::hysteria2::socket::SalamanderUdpSocket;
use crate::protocol::hysteria2::stream::Hysteria2Stream;
use crate::protocol::hysteria2::udp::{Hysteria2UdpSession, HysteriaUdpPacket};
use crate::protocol::hysteria2::varint::{
    random_ascii_padding, read_tcp_response, write_tcp_request,
};
use crate::{
    BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, OutboundConnector, TargetAddr, TargetHost,
};

#[allow(deprecated)]
#[inline]
fn ring_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

#[derive(Debug)]
struct InsecureSkipVerify;

impl ServerCertVerifier for InsecureSkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &ring_crypto_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &ring_crypto_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Configuration for v3 [`Hysteria2Outbound`].
#[derive(Clone)]
pub struct Hysteria2OutboundConfig {
    /// Upstream Hysteria2 server address.
    pub server: TargetAddr,
    /// `Hysteria-Auth` password or `uid:password`.
    pub auth: String,
    /// Optional TLS SNI override (defaults to `server` host).
    pub sni: Option<String>,
    /// Optional Salamander UDP obfuscation password (`None` = plain QUIC).
    pub obfs_password: Option<String>,
    /// Client downstream RX bandwidth in bytes/sec advertised in `Hysteria-CC-RX`.
    pub client_rx_bps: u64,
    /// Client upstream TX bandwidth in bytes/sec used by Hysteria2 Brutal congestion control.
    pub client_tx_bps: u64,
    /// Skip X.509 certificate verification (useful for self-signed Hysteria2 nodes).
    pub allow_insecure: bool,
    /// Optional custom Rustls `ClientConfig` (overrides default builder if provided).
    pub custom_tls_config: Option<Arc<rustls::ClientConfig>>,
    /// Handshake timeout (defaults to 5 seconds).
    pub handshake_timeout: Duration,
}

impl fmt::Debug for Hysteria2OutboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hysteria2OutboundConfig")
            .field("server", &self.server)
            .field("sni", &self.sni)
            .field("obfuscated", &self.obfs_password.is_some())
            .field("client_rx_bps", &self.client_rx_bps)
            .field("client_tx_bps", &self.client_tx_bps)
            .field("allow_insecure", &self.allow_insecure)
            .finish()
    }
}

impl Hysteria2OutboundConfig {
    pub fn new(server: TargetAddr, auth: impl Into<String>) -> Self {
        Self {
            server,
            auth: auth.into(),
            sni: None,
            obfs_password: None,
            client_rx_bps: 0,
            client_tx_bps: 0,
            allow_insecure: false,
            custom_tls_config: None,
            handshake_timeout: Duration::from_secs(5),
        }
    }

    pub fn with_client_tx_bps(mut self, bps: u64) -> Self {
        self.client_tx_bps = bps;
        self
    }
}

struct AuthenticatedHy2Session {
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    auth_info: HysteriaAuthResult,
    #[cfg(test)]
    brutal_rate_bps: Arc<AtomicU64>,
    next_udp_session_id: AtomicU32,
    udp_sessions: Arc<DashMap<u32, mpsc::Sender<HysteriaUdpPacket>>>,
    _h3_keepalive: H3ClientKeepAlive,
    _udp_reader: Option<tokio::task::JoinHandle<()>>,
}

impl AuthenticatedHy2Session {
    fn is_alive(&self) -> bool {
        self.conn.close_reason().is_none()
    }
}

impl Drop for AuthenticatedHy2Session {
    fn drop(&mut self) {
        if let Some(ref h) = self._udp_reader {
            h.abort();
        }
        self.conn.close(quinn::VarInt::from_u32(0x100), b"");
        self.endpoint.close(0u32.into(), b"");
    }
}

/// v3 Hysteria2 Outbound Connector with automatic QUIC connection pooling & Salamander support.
pub struct Hysteria2Outbound {
    config: Hysteria2OutboundConfig,
    quic_crypto: Arc<QuicClientConfig>,
    active_session: tokio::sync::Mutex<Option<Arc<AuthenticatedHy2Session>>>,
    last_failed_at: SyncMutex<Option<Instant>>,
}

impl Hysteria2Outbound {
    pub fn new(config: Hysteria2OutboundConfig) -> Result<Self> {
        let quic_crypto = Self::build_quic_crypto(&config)?;
        Ok(Self {
            config,
            quic_crypto,
            active_session: tokio::sync::Mutex::new(None),
            last_failed_at: SyncMutex::new(None),
        })
    }

    fn build_quic_crypto(config: &Hysteria2OutboundConfig) -> Result<Arc<QuicClientConfig>> {
        let mut tls = if let Some(ref custom) = config.custom_tls_config {
            (**custom).clone()
        } else if config.allow_insecure {
            rustls::ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
                .with_safe_default_protocol_versions()?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(InsecureSkipVerify))
                .with_no_client_auth()
        } else {
            let mut roots = rustls::RootCertStore::empty();
            for cert in webpki_roots_or_empty() {
                let _ = roots.add(cert);
            }
            rustls::ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth()
        };

        if !tls.alpn_protocols.iter().any(|p| p == b"h3") {
            tls.alpn_protocols.insert(0, b"h3".to_vec());
        }

        Ok(Arc::new(QuicClientConfig::try_from(tls)?))
    }

    fn build_session_client_config(
        &self,
        brutal_rate: Option<Arc<AtomicU64>>,
    ) -> quinn::ClientConfig {
        let crypto_dyn: Arc<dyn quinn::crypto::ClientConfig> = self.quic_crypto.clone();
        let mut client_cfg = quinn::ClientConfig::new(crypto_dyn);

        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1024));
        transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(256));
        transport.keep_alive_interval(Some(Duration::from_secs(15)));
        if let Ok(idle) = Duration::from_secs(45).try_into() {
            transport.max_idle_timeout(Some(idle));
        }
        transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        transport.datagram_send_buffer_size(2 * 1024 * 1024);
        if let Some(rate) = brutal_rate {
            transport.congestion_controller_factory(Arc::new(BrutalConfig::new(rate)));
        } else {
            transport.congestion_controller_factory(BrutalConfig::bbr_fallback_factory());
        }
        client_cfg.transport_config(Arc::new(transport));

        client_cfg
    }

    async fn resolve_server_addr(&self) -> Result<SocketAddr> {
        match &self.config.server.host {
            TargetHost::Ip(ip) => Ok(SocketAddr::new(*ip, self.config.server.port)),
            TargetHost::Domain(d) => {
                let mut addrs = lookup_host((d.as_str(), self.config.server.port)).await?;
                addrs
                    .next()
                    .ok_or_else(|| anyhow!("failed to resolve hysteria2 server '{d}'"))
            }
        }
    }

    fn server_name_str(&self) -> String {
        if let Some(ref sni) = self.config.sni {
            if !sni.trim().is_empty() {
                return sni.trim().to_string();
            }
        }
        self.config.server.host.host_str()
    }

    async fn connect_fresh_session(&self) -> Result<Arc<AuthenticatedHy2Session>> {
        let remote_addr = self.resolve_server_addr().await?;
        let local_bind = match remote_addr {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };

        let socket =
            SalamanderUdpSocket::bind(local_bind, self.config.obfs_password.as_deref())?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| anyhow!("no quinn tokio runtime active"))?;
        let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            runtime,
        )?;
        let brutal_rate_bps = Arc::new(AtomicU64::new(0));
        let cc_rate = (self.config.client_tx_bps > 0).then(|| Arc::clone(&brutal_rate_bps));
        let client_cfg = self.build_session_client_config(cc_rate);
        endpoint.set_default_client_config(client_cfg);

        let sni = self.server_name_str();
        let handshake_res = tokio::time::timeout(self.config.handshake_timeout, async {
            let connecting = endpoint.connect(remote_addr, &sni)?;
            let conn = connecting.await?;
            match client_authenticate_h3(
                conn.clone(),
                &self.config.auth,
                self.config.client_rx_bps,
            )
            .await
            {
                Ok((auth_res, driver)) => Ok::<_, anyhow::Error>((conn, auth_res, driver)),
                Err(err) => {
                    conn.close(0u32.into(), b"");
                    Err(err)
                }
            }
        })
        .await;

        let (conn, auth_info, h3_keepalive) = match handshake_res {
            Ok(Ok(tuple)) => tuple,
            Ok(Err(err)) => {
                endpoint.close(0u32.into(), b"");
                return Err(err);
            }
            Err(_) => {
                endpoint.close(0u32.into(), b"");
                bail!("hysteria2 outbound handshake timed out");
            }
        };

        let negotiated_bps =
            negotiate_outbound_brutal_bps(self.config.client_tx_bps, auth_info.server_rx_bps);
        brutal_rate_bps.store(negotiated_bps, Ordering::Release);

        let udp_sessions: Arc<DashMap<u32, mpsc::Sender<HysteriaUdpPacket>>> =
            Arc::new(DashMap::new());
        let udp_reader = if auth_info.udp_enabled {
            let conn_udp = conn.clone();
            let map_udp = Arc::clone(&udp_sessions);
            Some(tokio::spawn(async move {
                while let Ok(raw) = conn_udp.read_datagram().await {
                    let Ok(pkt) = HysteriaUdpPacket::decode(&raw) else {
                        continue;
                    };
                    if let Some(entry) = map_udp.get(&pkt.session_id) {
                        let tx = entry.value().clone();
                        drop(entry);
                        let _ = tx.try_send(pkt);
                    }
                }
            }))
        } else {
            None
        };

        Ok(Arc::new(AuthenticatedHy2Session {
            endpoint,
            conn,
            auth_info,
            #[cfg(test)]
            brutal_rate_bps,
            next_udp_session_id: AtomicU32::new(1),
            udp_sessions,
            _h3_keepalive: h3_keepalive,
            _udp_reader: udp_reader,
        }))
    }

    async fn get_or_connect_session(&self) -> Result<Arc<AuthenticatedHy2Session>> {
        let queued_at = Instant::now();
        let mut guard = self.active_session.lock().await;
        if let Some(ref existing) = *guard {
            if existing.is_alive() {
                return Ok(Arc::clone(existing));
            }
            *guard = None;
        }
        if self
            .last_failed_at
            .lock()
            .is_some_and(|failed_at| failed_at >= queued_at)
        {
            bail!("hysteria2 outbound concurrent dial failed");
        }
        match self.connect_fresh_session().await {
            Ok(sess) => {
                *self.last_failed_at.lock() = None;
                *guard = Some(Arc::clone(&sess));
                Ok(sess)
            }
            Err(err) => {
                *self.last_failed_at.lock() = Some(Instant::now());
                Err(err)
            }
        }
    }

    /// Probes upstream Hysteria2 node availability by establishing or reusing a QUIC session
    /// authenticated via HTTP/3 `/auth` (status `233`), without requiring `Hysteria-UDP: true`.
    pub async fn probe_auth_handshake(&self, _meta: &ConnectionMeta) -> Result<()> {
        self.get_or_connect_session().await.map(|_| ())
    }

    #[cfg(test)]
    pub(crate) async fn active_negotiated_brutal_bps(&self) -> Option<u64> {
        self.active_session
            .lock()
            .await
            .as_ref()
            .map(|s| s.brutal_rate_bps.load(Ordering::Acquire))
    }
}

fn webpki_roots_or_empty() -> Vec<CertificateDer<'static>> {
    // Load system PEM bundle from common OS CA locations if present, avoiding unavailable extra crates.
    const SYSTEM_CA_PATHS: &[&str] = &[
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ];
    for path in SYSTEM_CA_PATHS {
        if let Ok(bytes) = std::fs::read(path) {
            use rustls::pki_types::pem::PemObject;
            let certs: Vec<CertificateDer<'static>> =
                CertificateDer::pem_slice_iter(&bytes).flatten().collect();
            if !certs.is_empty() {
                return certs;
            }
        }
    }
    Vec::new()
}

impl OutboundConnector for Hysteria2Outbound {
    fn protocol_name(&self) -> &'static str {
        "hysteria2"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let sess = self.get_or_connect_session().await?;
            let (mut send, mut recv) = sess.conn.open_bi().await?;

            let pad = random_ascii_padding(64, 512);
            write_tcp_request(&mut send, target, pad.as_bytes()).await?;

            let (ok, msg) = tokio::time::timeout(
                self.config.handshake_timeout,
                read_tcp_response(&mut recv),
            )
            .await
            .map_err(|_| anyhow!("hysteria2 tcp stream response timed out"))??;

            if !ok {
                bail!("hysteria2 server refused: {msg}");
            }

            Ok(Box::new(Hysteria2Stream::new(send, recv)) as BoxStream)
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            let sess = self.get_or_connect_session().await?;
            if !sess.auth_info.udp_enabled {
                bail!("hysteria2 server does not support udp");
            }
            let sid = sess.next_udp_session_id.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = mpsc::channel::<HysteriaUdpPacket>(128);
            sess.udp_sessions.insert(sid, tx);

            let map_cleanup = Arc::clone(&sess.udp_sessions);
            let udp_sess = Hysteria2UdpSession::new(
                sess.conn.clone(),
                sid,
                rx,
                Some(Box::new(move || {
                    map_cleanup.remove(&sid);
                })),
            );
            Ok(Box::new(udp_sess) as BoxDatagram)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use bytes::BytesMut;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::protocol::hysteria2::inbound::{Hysteria2Inbound, Hysteria2InboundConfig};
    use crate::protocol::hysteria2::socket::{salamander_deobfuscate, salamander_obfuscate};
    use crate::protocol::hysteria2::udp::{
        HysteriaUdpPacket, UdpDefragmenter, fragment_udp_packet,
    };
    use crate::protocol::hysteria2::varint::{MAX_VARINT, decode_varint_slice, encode_varint};
    use crate::user::{PanelCredential, ProxyUser};
    use crate::InboundOutcome;

    #[test]
    fn test_quic_varint_all_four_widths() {
        for &v in &[
            0u64,
            1,
            63,
            64,
            16_383,
            16_384,
            0x401,
            1_073_741_823,
            1_073_741_824,
            MAX_VARINT,
        ] {
            let mut buf = BytesMut::new();
            let written = encode_varint(v, &mut buf).unwrap();
            let (decoded, consumed) = decode_varint_slice(&buf).unwrap();
            assert_eq!(written, consumed);
            assert_eq!(decoded, v);
        }
        let mut overflow = BytesMut::new();
        assert!(encode_varint(MAX_VARINT + 1, &mut overflow).is_err());
    }

    #[test]
    fn test_salamander_blake2b_obfuscation_and_udp_defragmentation() {
        let psk = b"my-salamander-obfs-key";
        let salt = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let quic_pkt: Vec<u8> = (0..137u8).map(|i| i.wrapping_mul(19)).collect();

        let obf = salamander_obfuscate(psk, &salt, &quic_pkt);
        assert_eq!(obf.len(), quic_pkt.len() + 8);
        assert_eq!(&obf[..8], &salt);
        assert_ne!(&obf[8..], &quic_pkt[..]);

        let recovered = salamander_deobfuscate(psk, &obf).unwrap();
        assert_eq!(recovered, quic_pkt);
        assert!(salamander_deobfuscate(psk, &[0u8; 8]).is_none());

        // Test UDP packet fragmentation & out-of-order defragmentation
        let big_payload = bytes::Bytes::from((0..2500usize).map(|i| (i & 0xFF) as u8).collect::<Vec<_>>());
        let orig = HysteriaUdpPacket {
            session_id: 99,
            pkt_id: 4242,
            frag_id: 0,
            frag_count: 1,
            addr: "dns.quad9.net:53".to_string(),
            payload: big_payload.clone(),
        };
        let frags = fragment_udp_packet(&orig, 900).unwrap();
        assert_eq!(frags.len(), 3);

        let mut defrag = UdpDefragmenter::new();
        assert!(defrag.feed(frags[2].clone()).is_none());
        assert!(defrag.feed(frags[0].clone()).is_none());
        let done = defrag.feed(frags[1].clone()).unwrap();
        assert_eq!(done.session_id, 99);
        assert_eq!(done.addr, "dns.quad9.net:53");
        assert_eq!(done.payload, big_payload);
    }

    #[tokio::test]
    async fn test_hysteria2_salamander_http3_auth_tcp_and_udp_end_to_end() {
        let _ = ring_crypto_provider().install_default();

        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));

        let mut server_tls =
            rustls::ServerConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];

        let users = vec![ProxyUser {
            id: 108,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("hy2-pass-2026".to_string()),
        }];

        let mut in_cfg = Hysteria2InboundConfig::new(Arc::new(server_tls));
        in_cfg.obfs_password = Some("salamander-psk-123".to_string());
        let inbound = Hysteria2Inbound::new(in_cfg, &users);

        let (bound_addr, mut outcomes_rx, _guard) = inbound
            .start_listener("127.0.0.1:0".parse().unwrap())
            .unwrap();

        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                match outcomes_rx.recv().await.unwrap() {
                    InboundOutcome::Stream { mut stream, meta } => {
                        assert_eq!(meta.user_id, Some(108));
                        assert_eq!(meta.target, Some(TargetAddr::new("target.hy2.test", 443)));
                        tokio::spawn(async move {
                            let mut buf = [0u8; 7];
                            stream.read_exact(&mut buf).await.unwrap();
                            assert_eq!(&buf, b"hy2-req");
                            stream.write_all(b"hy2-ack").await.unwrap();
                        });
                    }
                    InboundOutcome::Datagram { datagram, meta } => {
                        assert_eq!(meta.user_id, Some(108));
                        tokio::spawn(async move {
                            let (pkt, dst) = datagram.recv_from().await.unwrap();
                            assert_eq!(&pkt[..], b"hy2-udp-ping");
                            datagram.send_to(b"hy2-udp-pong", &dst).await.unwrap();
                        });
                    }
                    _ => panic!("unexpected hysteria2 outcome"),
                }
            }
        });

        // Connect using id:password format over Salamander UDP!
        let mut out_cfg = Hysteria2OutboundConfig::new(
            TargetAddr::from(bound_addr),
            "108:hy2-pass-2026",
        );
        out_cfg.sni = Some("localhost".to_string());
        out_cfg.obfs_password = Some("salamander-psk-123".to_string());
        out_cfg.allow_insecure = true;

        let outbound = Hysteria2Outbound::new(out_cfg).unwrap();
        let cmeta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53000),
            "tcp",
        );

        let mut tcp_stream = outbound
            .connect_stream(&TargetAddr::new("target.hy2.test", 443), &cmeta)
            .await
            .unwrap();
        tcp_stream.write_all(b"hy2-req").await.unwrap();
        let mut tcp_reply = [0u8; 7];
        tcp_stream.read_exact(&mut tcp_reply).await.unwrap();
        assert_eq!(&tcp_reply, b"hy2-ack");

        let udp_sess = outbound.connect_datagram(&cmeta).await.unwrap();
        let udp_target = TargetAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 53);
        udp_sess.send_to(b"hy2-udp-ping", &udp_target).await.unwrap();
        let (udp_reply, udp_from) = udp_sess.recv_from().await.unwrap();
        assert_eq!(udp_from, udp_target);
        assert_eq!(&udp_reply[..], b"hy2-udp-pong");

        server_task.await.unwrap();
    }

    #[test]
    fn test_hysteria2_brutal_congestion_controller_window_loss_and_fallback() {
        use std::time::Instant;
        use quinn::congestion::{BbrConfig, Controller, ControllerFactory};
        use crate::protocol::hysteria2::brutal::{
            BrutalConfig, BrutalController, MAX_BRUTAL_WINDOW, negotiate_inbound_brutal_bps,
            negotiate_outbound_brutal_bps,
        };

        // 1. Rate negotiation matrix (peer CC-RX = 0 means peer RX unlimited, not disabled!)
        assert_eq!(negotiate_inbound_brutal_bps(25_000_000, 10_000_000, false), 10_000_000);
        assert_eq!(negotiate_inbound_brutal_bps(10_000_000, 25_000_000, false), 10_000_000);
        assert_eq!(negotiate_inbound_brutal_bps(0, 15_000_000, false), 15_000_000);
        assert_eq!(negotiate_inbound_brutal_bps(25_000_000, 0, false), 0);
        assert_eq!(negotiate_inbound_brutal_bps(25_000_000, 10_000_000, true), 0);

        assert_eq!(negotiate_outbound_brutal_bps(20_000_000, Some(12_000_000)), 12_000_000);
        assert_eq!(negotiate_outbound_brutal_bps(12_000_000, Some(0)), 12_000_000);
        assert_eq!(negotiate_outbound_brutal_bps(0, Some(0)), 0);
        assert_eq!(negotiate_outbound_brutal_bps(0, Some(12_000_000)), 0);
        assert_eq!(negotiate_outbound_brutal_bps(20_000_000, None), 0);

        // 2. Dynamic `AtomicU64` transition from embedded BBR (`bps == 0`) to Brutal (`bps > 0`)
        let rate = Arc::new(AtomicU64::new(0));
        let factory = Arc::new(BrutalConfig::new(Arc::clone(&rate)));
        let t0 = Instant::now();
        let mut ctrl = factory.build(t0, 1200);
        let ref_bbr = Arc::new(BbrConfig::default()).build(t0, 1200);

        assert_eq!(ctrl.initial_window(), ref_bbr.initial_window());
        assert_eq!(ctrl.window(), ref_bbr.window());

        // Simulate QUIC packet send + ACK at 40ms RTT while `bps == 0`
        ctrl.on_sent(t0, 4800, 1);
        let t_ack1 = t0 + Duration::from_millis(40);
        ctrl.on_end_acks(t_ack1, 0, false, Some(1));

        // Activate Brutal via `/auth` shared `AtomicU64`: `bps = 10_000_000` B/s, `rtt = 40ms`
        // Expected base BDP window = `10_000_000 * 0.040 = 400_000` bytes!
        rate.store(10_000_000, Ordering::Release);
        assert_eq!(ctrl.window(), 400_000);

        // Verify `[2 * mtu, 64 MiB]` floor & ceiling clamping
        rate.store(100, Ordering::Release);
        assert_eq!(ctrl.window(), 2 * 1200);
        rate.store(10_000_000_000, Ordering::Release);
        assert_eq!(ctrl.window(), MAX_BRUTAL_WINDOW);

        // Verify observed ACK-rate loss compensation (`80_000` ACKed vs `20_000` lost = 80% ACK rate -> 1.25x = 500_000B)
        // and clamping at `1.25x` (`min_ack = total * 4 / 5`) even under severe loss!
        let mut lossy = BrutalController::new(
            Arc::new(AtomicU64::new(10_000_000)),
            12_000,
            t0,
            1200,
        );
        lossy.record_ack_sample(
            t0 + Duration::from_millis(100),
            Some(t0 + Duration::from_millis(60)),
            80_000,
            false,
            Some(Duration::from_millis(40)),
        );
        lossy.on_congestion_event(
            t0 + Duration::from_millis(110),
            t0 + Duration::from_millis(70),
            false,
            20_000,
        );
        assert_eq!(lossy.window(), 500_000);
        lossy.on_congestion_event(
            t0 + Duration::from_millis(120),
            t0 + Duration::from_millis(80),
            false,
            200_000,
        );
        assert_eq!(lossy.window(), 500_000);
    }

    #[tokio::test]
    async fn test_hysteria2_hot_reload_tls_user_cancel_auth_error_close_and_shutdown() {
        let _ = ring_crypto_provider().install_default();

        let make_cert_pair = |san: &str| {
            let rcgen::CertifiedKey { cert, signing_key } =
                rcgen::generate_simple_self_signed(vec![san.to_string()]).unwrap();
            let cert_der = CertificateDer::from(cert.der().to_vec());
            let key_der =
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));

            let mut srv_tls =
                rustls::ServerConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![cert_der.clone()], key_der)
                    .unwrap();
            srv_tls.alpn_protocols = vec![b"h3".to_vec()];

            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert_der).unwrap();
            let cli_tls =
                rustls::ClientConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
            (Arc::new(srv_tls), Arc::new(cli_tls))
        };

        let (srv_tls_a, cli_tls_a) = make_cert_pair("cert-a.hy2.local");
        let (srv_tls_b, cli_tls_b) = make_cert_pair("cert-b.hy2.local");

        let users = vec![ProxyUser {
            id: 501,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("hy2-secret-501".to_string()),
        }];

        let mut in_cfg = Hysteria2InboundConfig::new(srv_tls_a).with_server_tx_bps(30_000_000);
        in_cfg.server_rx_bps = 12_000_000;
        let inbound = Hysteria2Inbound::new(in_cfg, &users);

        let (bound_addr, mut outcomes_rx, mut guard) = inbound
            .start_listener("127.0.0.1:0".parse().unwrap())
            .unwrap();

        let accept_echo = tokio::spawn(async move {
            while let Some(outcome) = outcomes_rx.recv().await {
                if let InboundOutcome::Stream { mut stream, .. } = outcome {
                    tokio::spawn(async move {
                        let mut b = [0u8; 4];
                        if stream.read_exact(&mut b).await.is_ok() {
                            let _ = stream.write_all(&b).await;
                        }
                    });
                }
            }
        });

        let cmeta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53100),
            "tcp",
        );

        // 1. Outbound `/auth` failure MUST fail cleanly and close its temporary endpoint (`P2-7`)
        let mut bad_out_cfg =
            Hysteria2OutboundConfig::new(TargetAddr::from(bound_addr), "501:wrong-password");
        bad_out_cfg.sni = Some("cert-a.hy2.local".to_string());
        bad_out_cfg.custom_tls_config = Some(Arc::clone(&cli_tls_a));
        let bad_outbound = Hysteria2Outbound::new(bad_out_cfg).unwrap();
        let auth_err = bad_outbound
            .connect_stream(&TargetAddr::new("example.com", 443), &cmeta)
            .await
            .err()
            .expect("wrong password must fail /auth");
        assert!(
            auth_err.to_string().contains("auth failed"),
            "unexpected auth error: {auth_err}"
        );

        // 2. Valid client against Cert A + Brutal rate negotiation (`min(client_tx=20M, server_rx=12M) == 12M`)
        let mut out_a_cfg = Hysteria2OutboundConfig::new(
            TargetAddr::from(bound_addr),
            "501:hy2-secret-501",
        )
        .with_client_tx_bps(20_000_000);
        out_a_cfg.client_rx_bps = 15_000_000;
        out_a_cfg.sni = Some("cert-a.hy2.local".to_string());
        out_a_cfg.custom_tls_config = Some(cli_tls_a);
        let outbound_a = Hysteria2Outbound::new(out_a_cfg).unwrap();

        let mut s_a = outbound_a
            .connect_stream(&TargetAddr::new("echo.hy2.test", 443), &cmeta)
            .await
            .unwrap();
        assert_eq!(outbound_a.active_negotiated_brutal_bps().await, Some(12_000_000));
        s_a.write_all(b"ping").await.unwrap();
        let mut r_a = [0u8; 4];
        s_a.read_exact(&mut r_a).await.unwrap();
        assert_eq!(&r_a, b"ping");

        // 3. Hot-reload TLS certificate to Cert B (`P0-8`): new connection strictly trusting ONLY Cert B succeeds!
        guard.reload_tls_config(srv_tls_b).unwrap();

        let mut out_b_cfg =
            Hysteria2OutboundConfig::new(TargetAddr::from(bound_addr), "501:hy2-secret-501");
        out_b_cfg.sni = Some("cert-b.hy2.local".to_string());
        out_b_cfg.custom_tls_config = Some(cli_tls_b);
        let outbound_b = Hysteria2Outbound::new(out_b_cfg).unwrap();

        let mut s_b = outbound_b
            .connect_stream(&TargetAddr::new("echo.hy2.test", 443), &cmeta)
            .await
            .unwrap();
        s_b.write_all(b"cert").await.unwrap();
        let mut r_b = [0u8; 4];
        s_b.read_exact(&mut r_b).await.unwrap();
        assert_eq!(&r_b, b"cert");

        // 4. User deletion/revocation (`P1-9`) immediately closes active QUIC sessions (`0x100`)!
        use crate::InboundProtocolHandler;
        inbound.update_users(&[]);

        // Wait briefly for `user_cancel_token(501)` to fire `conn.close(0x100, b"")` and propagate to client
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let mut probe = [0u8; 1];
                if s_b.read(&mut probe).await.is_err() || s_b.write_all(b"x").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("revoked user's active Hysteria2 QUIC connection must close immediately");

        drop(s_a);
        drop(s_b);
        drop(outbound_a);
        drop(outbound_b);

        // 5. Clean async shutdown (`P0-8`) releases the bound UDP port immediately!
        guard.shutdown().await;
        let rebound = std::net::UdpSocket::bind(bound_addr)
            .expect("UDP port must be released after Hysteria2ListenerGuard::shutdown()");
        drop(rebound);
        accept_echo.abort();
    }

    #[tokio::test]
    async fn test_hysteria2_udp_proxy_protocol_stripping_and_force_pp() {
        let _ = ring_crypto_provider().install_default();

        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));

        let mut server_tls =
            rustls::ServerConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];

        let users = vec![ProxyUser {
            id: 909,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("pp-hy2-pass".to_string()),
        }];

        let mut in_cfg = Hysteria2InboundConfig::new(Arc::new(server_tls))
            .with_udp_proxy_protocol(true, true);
        in_cfg.obfs_password = Some("salamander-pp-key".to_string());
        let inbound = Hysteria2Inbound::new(in_cfg, &users);

        let (server_addr, mut outcomes_rx, mut guard) = inbound
            .start_listener("127.0.0.1:0".parse().unwrap())
            .unwrap();

        // 1. Direct client WITHOUT Proxy Protocol MUST fail to connect when `force_proxy_protocol = true`!
        let mut direct_out_cfg =
            Hysteria2OutboundConfig::new(TargetAddr::from(server_addr), "909:pp-hy2-pass");
        direct_out_cfg.sni = Some("localhost".to_string());
        direct_out_cfg.obfs_password = Some("salamander-pp-key".to_string());
        direct_out_cfg.allow_insecure = true;
        direct_out_cfg.handshake_timeout = Duration::from_millis(250);
        let direct_outbound = Hysteria2Outbound::new(direct_out_cfg).unwrap();
        let cmeta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53200),
            "tcp",
        );
        assert!(
            direct_outbound
                .connect_stream(&TargetAddr::new("pp.hy2.test", 443), &cmeta)
                .await
                .is_err(),
            "non-PP UDP packets must be dropped when force_proxy_protocol=true"
        );

        // 2. Local UDP relay prepending Proxy Protocol v2 DGRAM header (`198.51.100.77:45678`)
        let relay_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay_sock.local_addr().unwrap();
        let synthetic_real_client: SocketAddr = "198.51.100.77:45678".parse().unwrap();

        let relay_loop_sock = Arc::clone(&relay_sock);
        let relay_task = tokio::spawn(async move {
            let mut client_wire_addr: Option<SocketAddr> = None;
            let mut buf = vec![0u8; 65_536];
            // PPv2 header: 12B signature + ver_cmd(0x21) + fam_proto(0x12 = AF_INET|DGRAM) + len(12)
            // + src_ip(198.51.100.77) + dst_ip(127.0.0.1) + src_port(45678) + dst_port(server_addr.port())
            let mut ppv2_hdr = Vec::with_capacity(28);
            ppv2_hdr.extend_from_slice(b"\r\n\r\n\x00\r\nQUIT\n");
            ppv2_hdr.push(0x21); // v2 + PROXY
            ppv2_hdr.push(0x12); // IPv4 + UDP
            ppv2_hdr.extend_from_slice(&12u16.to_be_bytes());
            ppv2_hdr.extend_from_slice(&[198, 51, 100, 77]);
            ppv2_hdr.extend_from_slice(&[127, 0, 0, 1]);
            ppv2_hdr.extend_from_slice(&45678u16.to_be_bytes());
            ppv2_hdr.extend_from_slice(&server_addr.port().to_be_bytes());

            loop {
                let Ok((n, from)) = relay_loop_sock.recv_from(&mut buf).await else {
                    break;
                };
                if from == server_addr {
                    if let Some(cli) = client_wire_addr {
                        let _ = relay_loop_sock.send_to(&buf[..n], cli).await;
                    }
                } else {
                    client_wire_addr = Some(from);
                    let mut wrapped = Vec::with_capacity(ppv2_hdr.len() + n);
                    wrapped.extend_from_slice(&ppv2_hdr);
                    wrapped.extend_from_slice(&buf[..n]);
                    let _ = relay_loop_sock.send_to(&wrapped, server_addr).await;
                }
            }
        });

        let server_check = tokio::spawn(async move {
            match outcomes_rx.recv().await.unwrap() {
                InboundOutcome::Stream { mut stream, meta } => {
                    assert_eq!(meta.user_id, Some(909));
                    assert_eq!(
                        meta.peer_addr, synthetic_real_client,
                        "Hysteria2Inbound must see Proxy Protocol v2 real client address"
                    );
                    let mut b = [0u8; 6];
                    stream.read_exact(&mut b).await.unwrap();
                    assert_eq!(&b, b"pp-req");
                    stream.write_all(b"pp-ack").await.unwrap();
                }
                _ => panic!("expected Hysteria2 stream outcome"),
            }
        });

        let mut pp_out_cfg =
            Hysteria2OutboundConfig::new(TargetAddr::from(relay_addr), "909:pp-hy2-pass");
        pp_out_cfg.sni = Some("localhost".to_string());
        pp_out_cfg.obfs_password = Some("salamander-pp-key".to_string());
        pp_out_cfg.allow_insecure = true;
        let pp_outbound = Hysteria2Outbound::new(pp_out_cfg).unwrap();

        let mut pp_stream = pp_outbound
            .connect_stream(&TargetAddr::new("pp.hy2.test", 443), &cmeta)
            .await
            .unwrap();
        pp_stream.write_all(b"pp-req").await.unwrap();
        let mut pp_reply = [0u8; 6];
        pp_stream.read_exact(&mut pp_reply).await.unwrap();
        assert_eq!(&pp_reply, b"pp-ack");

        server_check.await.unwrap();
        relay_task.abort();
        drop(pp_stream);
        drop(pp_outbound);
        guard.shutdown().await;
    }

    #[tokio::test]
    async fn test_hysteria2_outbound_concurrent_dial_failure_fast_fails_queued_waiters() {
        let _ = ring_crypto_provider().install_default();

        // Bind a blackhole UDP socket that never replies to QUIC Initial packets
        let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap();

        let mut cfg = Hysteria2OutboundConfig::new(TargetAddr::from(blackhole_addr), "pw");
        assert_eq!(
            cfg.handshake_timeout,
            Duration::from_secs(5),
            "default Hysteria2 outbound handshake timeout must be 5s"
        );
        cfg.allow_insecure = true;
        cfg.handshake_timeout = Duration::from_millis(150);

        let outbound = Arc::new(Hysteria2Outbound::new(cfg).unwrap());
        let cmeta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53900),
            "tcp",
        );

        // Spawn 12 concurrent requests while upstream is unreachable:
        // Without #85 fast-fail, serial locking would stall `12 * 150ms = 1,800ms`.
        // With #85 fast-fail, all 12 complete in ~150ms!
        let start = Instant::now();
        let mut tasks = Vec::new();
        for _ in 0..12 {
            let out_c = Arc::clone(&outbound);
            let meta_c = cmeta.clone();
            tasks.push(tokio::spawn(async move {
                out_c
                    .connect_stream(&TargetAddr::new("example.com", 443), &meta_c)
                    .await
            }));
        }

        for t in tasks {
            assert!(t.await.unwrap().is_err());
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(600),
            "queued concurrent waiters must fast-fail instead of serializing N timeouts (elapsed={elapsed:?})"
        );
        drop(blackhole);
    }

    #[tokio::test]
    async fn test_hysteria2_probe_auth_handshake_tcp_only_and_unlimited_cc_rx() {
        let _ = ring_crypto_provider().install_default();

        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));

        let mut server_tls =
            rustls::ServerConfig::builder_with_provider(Arc::new(ring_crypto_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];

        let users = vec![ProxyUser {
            id: 321,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("hy2-tcp-only-pw".to_string()),
        }];

        // TCP-only Hysteria2 server (`udp_enabled = false`) with unthrottled `server_rx_bps = 0` & `server_tx_bps = 0`
        let mut in_cfg = Hysteria2InboundConfig::new(Arc::new(server_tls));
        in_cfg.udp_enabled = false;
        in_cfg.server_rx_bps = 0;
        in_cfg.server_tx_bps = 0;
        in_cfg.ignore_client_bandwidth = false;
        let inbound = Hysteria2Inbound::new(in_cfg, &users);

        let (bound_addr, _outcomes_rx, mut guard) = inbound
            .start_listener("127.0.0.1:0".parse().unwrap())
            .unwrap();

        let cmeta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53950),
            "tcp",
        );

        // 1. Wrong password fails `probe_auth_handshake`
        let mut bad_cfg =
            Hysteria2OutboundConfig::new(TargetAddr::from(bound_addr), "321:bad-password");
        bad_cfg.sni = Some("localhost".to_string());
        bad_cfg.allow_insecure = true;
        let bad_outbound = Hysteria2Outbound::new(bad_cfg).unwrap();
        assert!(bad_outbound.probe_auth_handshake(&cmeta).await.is_err());

        // 2. Valid TCP-only node passes `probe_auth_handshake` even though `connect_datagram` fails (`udp_enabled == false`),
        //    and server `Hysteria-CC-RX: 0` negotiates full `client_tx_bps = 18_000_000` Brutal rate!
        let mut ok_cfg =
            Hysteria2OutboundConfig::new(TargetAddr::from(bound_addr), "321:hy2-tcp-only-pw")
                .with_client_tx_bps(18_000_000);
        ok_cfg.client_rx_bps = 24_000_000;
        ok_cfg.sni = Some("localhost".to_string());
        ok_cfg.allow_insecure = true;
        let ok_outbound = Hysteria2Outbound::new(ok_cfg).unwrap();

        ok_outbound
            .probe_auth_handshake(&cmeta)
            .await
            .expect("probe_auth_handshake must succeed on TCP-only Hysteria2 nodes");
        assert!(
            ok_outbound.connect_datagram(&cmeta).await.is_err(),
            "connect_datagram must still reject UDP when server advertised Hysteria-UDP: false"
        );
        assert_eq!(
            ok_outbound.active_negotiated_brutal_bps().await,
            Some(18_000_000),
            "server CC-RX: 0 (unlimited) must negotiate client_tx_bps instead of disabling Brutal"
        );

        drop(bad_outbound);
        drop(ok_outbound);
        guard.shutdown().await;
    }
}
