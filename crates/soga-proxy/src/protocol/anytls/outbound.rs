use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use parking_lot::Mutex;
use tokio::net::TcpStream;

use crate::protocol::anytls::inbound::compute_auth_hash;
use crate::protocol::anytls::padding::PaddingScheme;
use crate::protocol::anytls::session::{
    AnyTlsClientSession, MAX_SESSION_STREAMS, SplitUotDatagram, UOT_V2_MAGIC_DOMAIN,
};
use crate::protocol::socks::addr::ATYP_IPV4;
use crate::{
    BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, OutboundConnector, TargetAddr,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for [`AnyTlsOutbound`].
#[derive(Clone, Debug)]
pub struct AnyTlsOutboundConfig {
    /// Upstream AnyTLS server address (optional when `lower` TLS/TCP connector already targets the server).
    pub server: Option<TargetAddr>,
    /// User password hashed with `SHA-256` in the 32-byte AnyTLS preface.
    pub password: String,
    /// Optional custom `PaddingScheme` (defaults to `DEFAULT_PADDING_SCHEME`).
    pub padding_scheme: Option<Arc<PaddingScheme>>,
    /// Maximum concurrent streams per pooled session (defaults to `128`).
    pub max_streams_per_session: usize,
    /// Maximum pooled sessions (defaults to `8`).
    pub max_idle_sessions: usize,
    /// Session handshake timeout (defaults to `10s`).
    pub handshake_timeout: Duration,
}

impl Default for AnyTlsOutboundConfig {
    fn default() -> Self {
        Self {
            server: None,
            password: String::new(),
            padding_scheme: None,
            max_streams_per_session: MAX_SESSION_STREAMS,
            max_idle_sessions: 8,
            handshake_timeout: HANDSHAKE_TIMEOUT,
        }
    }
}

/// v3 `sing-anytls/0.0.11` Outbound Connector with multiplexed session pooling.
pub struct AnyTlsOutbound {
    config: AnyTlsOutboundConfig,
    auth_hash: [u8; 32],
    padding: Arc<PaddingScheme>,
    lower: Option<Arc<dyn OutboundConnector>>,
    pool: Mutex<Vec<Arc<AnyTlsClientSession>>>,
    dial_lock: tokio::sync::Mutex<()>,
}

impl AnyTlsOutbound {
    pub fn new(config: AnyTlsOutboundConfig) -> Self {
        Self::build(config, None)
    }

    pub fn with_transport(config: AnyTlsOutboundConfig, lower: Arc<dyn OutboundConnector>) -> Self {
        Self::build(config, Some(lower))
    }

    fn build(config: AnyTlsOutboundConfig, lower: Option<Arc<dyn OutboundConnector>>) -> Self {
        let auth_hash = compute_auth_hash(&config.password);
        let padding = config
            .padding_scheme
            .clone()
            .unwrap_or_else(PaddingScheme::default_scheme);
        Self {
            config,
            auth_hash,
            padding,
            lower,
            pool: Mutex::new(Vec::new()),
            dial_lock: tokio::sync::Mutex::new(()),
        }
    }

    fn try_acquire_pooled_session(&self) -> Option<Arc<AnyTlsClientSession>> {
        let max_streams = self.config.max_streams_per_session.max(1);
        let mut guard = self.pool.lock();
        guard.retain(|sess| sess.is_healthy_with_capacity(usize::MAX));
        // Pick the healthy session with the fewest active streams below `max_streams`
        guard
            .iter()
            .filter(|s| s.is_healthy_with_capacity(max_streams))
            .min_by_key(|s| s.active_streams())
            .cloned()
    }

    async fn open_underlying_stream(
        &self,
        fallback_target: &TargetAddr,
        meta: &ConnectionMeta,
    ) -> Result<BoxStream> {
        match (&self.lower, &self.config.server) {
            (Some(lower), Some(server)) => lower.connect_stream(server, meta).await,
            (Some(lower), None) => lower.connect_stream(fallback_target, meta).await,
            (None, Some(server)) => {
                let tcp = TcpStream::connect((server.host.host_str().as_str(), server.port)).await?;
                let _ = tcp.set_nodelay(true);
                Ok(Box::new(tcp))
            }
            (None, None) => bail!("outbound has no lower layer"),
        }
    }

    async fn get_or_dial_session(
        &self,
        fallback_target: &TargetAddr,
        meta: &ConnectionMeta,
    ) -> Result<Arc<AnyTlsClientSession>> {
        if let Some(existing) = self.try_acquire_pooled_session() {
            return Ok(existing);
        }

        let _dial_guard = self.dial_lock.lock().await;
        if let Some(existing) = self.try_acquire_pooled_session() {
            return Ok(existing);
        }

        let sess = tokio::time::timeout(self.config.handshake_timeout, async {
            let conn = self.open_underlying_stream(fallback_target, meta).await?;
            AnyTlsClientSession::connect(conn, self.auth_hash, Arc::clone(&self.padding)).await
        })
        .await
        .map_err(|_| anyhow!("anytls outbound session handshake timed out"))??;

        {
            let mut guard = self.pool.lock();
            guard.retain(|s| s.is_healthy_with_capacity(usize::MAX));
            if guard.len() < self.config.max_idle_sessions.max(1) {
                guard.push(Arc::clone(&sess));
            }
        }

        Ok(sess)
    }
}

impl OutboundConnector for AnyTlsOutbound {
    fn protocol_name(&self) -> &'static str {
        "anytls"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            for attempt in 0..2 {
                let sess = self.get_or_dial_session(target, meta).await?;
                match sess.open_stream(target, &[]).await {
                    Ok(sub) => return Ok(Box::new(sub) as BoxStream),
                    Err(e) if attempt == 0 => {
                        sess.close();
                        tracing::debug!("retrying anytls stream after pooled session close: {e}");
                    }
                    Err(e) => return Err(e),
                }
            }
            bail!("failed to open anytls multiplexed stream")
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            let uot_target = TargetAddr::new(UOT_V2_MAGIC_DOMAIN, 0);
            // UoT v2 non-connect multi-destination preface: `[isConnect=0x00, ATYP_IPV4=0x01, 0.0.0.0:0]`
            let uot_v2_preface: [u8; 8] = [0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0];
            let fallback_srv = self
                .config
                .server
                .clone()
                .unwrap_or_else(|| TargetAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443));

            let sess = self.get_or_dial_session(&fallback_srv, meta).await?;
            let sub = sess.open_stream(&uot_target, &uot_v2_preface).await?;
            Ok(Box::new(SplitUotDatagram::new(Box::new(sub), None)) as BoxDatagram)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::protocol::anytls::inbound::{AnyTlsInbound, AnyTlsInboundConfig};
    use crate::protocol::anytls::padding::{DEFAULT_PADDING_SCHEME, PaddingScheme, PaddingSegment};
    use crate::user::{PanelCredential, ProxyUser};
    use crate::{InboundOutcome, InboundProtocolHandler};

    #[test]
    fn test_anytls_padding_scheme_parse_and_shaping() {
        let scheme = PaddingScheme::parse(DEFAULT_PADDING_SCHEME.as_bytes()).unwrap();
        assert_eq!(scheme.stop(), 8);
        assert_eq!(scheme.sample_initial_padding_len(), 30);

        // Rule 1 = 100-400 -> must sample in [100, 400)
        for _ in 0..50 {
            let sizes = scheme.sample_record_sizes(1);
            assert_eq!(sizes.len(), 1);
            match sizes[0] {
                PaddingSegment::Size(n) => assert!((100..400).contains(&n)),
                PaddingSegment::Check => panic!("unexpected check mark"),
            }
        }

        // Shape a 20-byte frame on record 0 (`0=30-30`) -> gap = 10 > 7 -> padded to exact 30 bytes!
        let payload = bytes::BytesMut::from(&[0x02u8; 20][..]);
        let records = scheme.shape_write_batch(0, payload);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].len(), 30);
        // Appended CMD_WASTE frame starts at offset 20 with cmd=0, stream_id=0, len=3
        assert_eq!(&records[0][20..27], &[0x00, 0, 0, 0, 0, 0x00, 0x03]);
    }

    #[tokio::test]
    async fn test_anytls_session_multiplexing_uot_and_fallback() {
        let users = vec![ProxyUser {
            id: 77,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("anytls-secret-pw".to_string()),
        }];

        let fallback_dest = TargetAddr::new("127.0.0.1", 8080);
        let inbound = Arc::new(AnyTlsInbound::new(
            AnyTlsInboundConfig {
                padding_scheme: None,
                fallback_target: Some(fallback_dest.clone()),
                auth_timeout: Duration::from_secs(5),
            },
            &users,
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();

        let inbound_srv = Arc::clone(&inbound);
        let server_task = tokio::spawn(async move {
            // 1. Test Fallback on invalid HTTP probe (< 32 bytes!)
            let (probe_sock, probe_peer) = listener.accept().await.unwrap();
            let probe_meta = ConnectionMeta::new(probe_peer, "tcp");
            match inbound_srv
                .handle_stream(Box::new(probe_sock), probe_meta)
                .await
                .unwrap()
            {
                InboundOutcome::Fallback {
                    mut stream,
                    meta,
                    fallback_target,
                } => {
                    assert!(meta.is_fallback);
                    assert_eq!(fallback_target, TargetAddr::new("127.0.0.1", 8080));
                    let mut got = vec![0u8; 18];
                    stream.read_exact(&mut got).await.unwrap();
                    assert_eq!(&got, b"GET / HTTP/1.1\r\n\r\n");
                }
                _ => panic!("expected Fallback outcome for HTTP probe"),
            }

            // 2. Test Multiplexed AnyTLS session (2 concurrent TCP streams + 1 UoT UDP stream on ONE connection!)
            let (mux_sock, mux_peer) = listener.accept().await.unwrap();
            let mux_meta = ConnectionMeta::new(mux_peer, "tcp");
            let mut sessions_rx = match inbound_srv
                .handle_stream(Box::new(mux_sock), mux_meta)
                .await
                .unwrap()
            {
                InboundOutcome::MultiplexedSessions { sessions } => sessions,
                _ => panic!("expected MultiplexedSessions"),
            };

            for _ in 0..3 {
                match sessions_rx.recv().await.unwrap() {
                    InboundOutcome::Stream { mut stream, meta } => {
                        assert_eq!(meta.user_id, Some(77));
                        let target_str = meta.target.unwrap().to_string();
                        tokio::spawn(async move {
                            let mut buf = [0u8; 4];
                            stream.read_exact(&mut buf).await.unwrap();
                            let reply = format!("{}:{target_str}", std::str::from_utf8(&buf).unwrap());
                            stream.write_all(reply.as_bytes()).await.unwrap();
                        });
                    }
                    InboundOutcome::Datagram { datagram, meta } => {
                        assert_eq!(meta.user_id, Some(77));
                        assert_eq!(meta.network, "udp");
                        tokio::spawn(async move {
                            let (pkt, dst) = datagram.recv_from().await.unwrap();
                            assert_eq!(&pkt[..], b"uot-ping");
                            datagram.send_to(b"uot-pong", &dst).await.unwrap();
                        });
                    }
                    _ => panic!("unexpected outcome in session channel"),
                }
            }
        });

        // Step 1: Send short HTTP probe (< 32 bytes) to verify non-blocking PrefixedStream fallback
        {
            let mut raw = TcpStream::connect(listen_addr).await.unwrap();
            raw.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        }

        // Step 2: Connect AnyTlsOutbound and multiplex 2 TCP streams + 1 UoT datagram over a single TCP connection!
        let outbound = AnyTlsOutbound::new(AnyTlsOutboundConfig {
            server: Some(TargetAddr::from(listen_addr)),
            password: "anytls-secret-pw".to_string(),
            ..Default::default()
        });
        let cmeta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 52000),
            "tcp",
        );

        let mut s1 = outbound
            .connect_stream(&TargetAddr::new("a.example.com", 443), &cmeta)
            .await
            .unwrap();
        let mut s2 = outbound
            .connect_stream(&TargetAddr::new("b.example.com", 8443), &cmeta)
            .await
            .unwrap();
        let uot = outbound.connect_datagram(&cmeta).await.unwrap();

        s1.write_all(b"ONE!").await.unwrap();
        s2.write_all(b"TWO!").await.unwrap();

        let mut r1 = vec![0u8; 22];
        s1.read_exact(&mut r1).await.unwrap();
        assert_eq!(&r1, b"ONE!:a.example.com:443");

        let mut r2 = vec![0u8; 23];
        s2.read_exact(&mut r2).await.unwrap();
        assert_eq!(&r2, b"TWO!:b.example.com:8443");

        let udp_dst = TargetAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        uot.send_to(b"uot-ping", &udp_dst).await.unwrap();
        let (udp_resp, udp_from) = uot.recv_from().await.unwrap();
        assert_eq!(udp_from, udp_dst);
        assert_eq!(&udp_resp[..], b"uot-pong");

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_anytls_half_close_preserves_downlink_and_user_cancellation_closes_session() {
        let user77 = ProxyUser {
            id: 77,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("anytls-pw-v1".to_string()),
        };
        let inbound = Arc::new(AnyTlsInbound::new(
            AnyTlsInboundConfig {
                padding_scheme: None,
                fallback_target: None,
                auth_timeout: Duration::from_secs(5),
            },
            std::slice::from_ref(&user77),
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();

        let inbound_srv = Arc::clone(&inbound);
        let server_task = tokio::spawn(async move {
            let (sock, peer) = listener.accept().await.unwrap();
            let mut sessions_rx = match inbound_srv
                .handle_stream(Box::new(sock), ConnectionMeta::new(peer, "tcp"))
                .await
                .unwrap()
            {
                InboundOutcome::MultiplexedSessions { sessions } => sessions,
                _ => panic!("expected MultiplexedSessions"),
            };

            // Stream 1: Client half-closes write (`CMD_FIN`), Server reads to EOF, then writes response!
            match sessions_rx.recv().await.unwrap() {
                InboundOutcome::Stream { mut stream, meta } => {
                    assert_eq!(meta.user_id, Some(77));
                    let mut req = Vec::new();
                    stream.read_to_end(&mut req).await.unwrap();
                    assert_eq!(&req, b"half-close-request");
                    stream
                        .write_all(b"half-close-response-after-client-fin")
                        .await
                        .unwrap();
                    stream.shutdown().await.unwrap();
                }
                _ => panic!("expected Stream 1"),
            }

            // Stream 2: Long-lived stream kept open while user 77 is deleted via `update_users(&[])`
            match sessions_rx.recv().await.unwrap() {
                InboundOutcome::Stream { mut stream, .. } => {
                    let mut ping = [0u8; 4];
                    stream.read_exact(&mut ping).await.unwrap();
                    assert_eq!(&ping, b"LIVE");
                    stream.write_all(b"OK!!").await.unwrap();
                    // Hold stream until per-user cancellation tears down the outer session!
                    let mut tail = Vec::new();
                    let _ = stream.read_to_end(&mut tail).await;
                }
                _ => panic!("expected Stream 2"),
            }
        });

        let outbound = AnyTlsOutbound::new(AnyTlsOutboundConfig {
            server: Some(TargetAddr::from(listen_addr)),
            password: "anytls-pw-v1".to_string(),
            ..Default::default()
        });
        let cmeta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53000),
            "tcp",
        );

        // 1. Half-close test: client shuts down write half BEFORE reading server response!
        {
            let mut s1 = outbound
                .connect_stream(&TargetAddr::new("halfclose.anytls.test", 443), &cmeta)
                .await
                .unwrap();
            s1.write_all(b"half-close-request").await.unwrap();
            s1.shutdown().await.unwrap();

            let mut resp = Vec::new();
            s1.read_to_end(&mut resp).await.unwrap();
            assert_eq!(&resp, b"half-close-response-after-client-fin");
        }

        // 2. Per-user cancellation test: deleting user 77 immediately closes active AnyTLS session!
        let mut s2 = outbound
            .connect_stream(&TargetAddr::new("cancel.anytls.test", 443), &cmeta)
            .await
            .unwrap();
        s2.write_all(b"LIVE").await.unwrap();
        let mut ack = [0u8; 4];
        s2.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"OK!!");

        // Delete user 77 via update_users -> must cancel user_cancel_token(77) and tear down session!
        inbound.update_users(&[]);

        let mut buf = [0u8; 16];
        let closed_n = tokio::time::timeout(Duration::from_secs(2), s2.read(&mut buf))
            .await
            .expect("AnyTLS outer session must close immediately on user deletion")
            .unwrap();
        assert_eq!(closed_n, 0);

        server_task.await.unwrap();
    }
}
