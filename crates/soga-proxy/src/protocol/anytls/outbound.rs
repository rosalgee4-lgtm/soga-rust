use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use parking_lot::Mutex;
use tokio::net::TcpStream;

use crate::protocol::anytls::inbound::compute_auth_hash;
use crate::protocol::anytls::padding::PaddingScheme;
use crate::protocol::anytls::session::{
    AnyTlsClientSession, DEFAULT_SESSION_IDLE_TIMEOUT, MAX_SESSION_STREAMS, SplitUotDatagram,
    UOT_V2_MAGIC_DOMAIN,
};
use crate::{
    BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, OutboundConnector, TargetAddr,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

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
    /// Session handshake timeout (defaults to `5s`).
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
    last_failed_at: Mutex<Option<Instant>>,
    idle_session_timeout: Duration,
}

impl AnyTlsOutbound {
    pub fn new(config: AnyTlsOutboundConfig) -> Self {
        Self::build(config, None)
    }

    pub fn with_transport(config: AnyTlsOutboundConfig, lower: Arc<dyn OutboundConnector>) -> Self {
        Self::build(config, Some(lower))
    }

    pub fn with_idle_session_timeout(mut self, timeout: Duration) -> Self {
        self.idle_session_timeout = timeout;
        self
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
            last_failed_at: Mutex::new(None),
            idle_session_timeout: DEFAULT_SESSION_IDLE_TIMEOUT,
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

        let queued_at = Instant::now();
        let _dial_guard = self.dial_lock.lock().await;
        if let Some(existing) = self.try_acquire_pooled_session() {
            return Ok(existing);
        }
        if self
            .last_failed_at
            .lock()
            .is_some_and(|failed_at| failed_at >= queued_at)
        {
            bail!("anytls outbound concurrent dial failed");
        }

        let idle_timeout = self.idle_session_timeout;
        let dial_res = tokio::time::timeout(self.config.handshake_timeout, async {
            let conn = self.open_underlying_stream(fallback_target, meta).await?;
            AnyTlsClientSession::connect_with_idle_timeout(
                conn,
                self.auth_hash,
                Arc::clone(&self.padding),
                Some(idle_timeout),
            )
            .await
        })
        .await;

        let sess = match dial_res {
            Ok(Ok(sess)) => {
                *self.last_failed_at.lock() = None;
                sess
            }
            Ok(Err(err)) => {
                *self.last_failed_at.lock() = Some(Instant::now());
                return Err(err);
            }
            Err(_) => {
                *self.last_failed_at.lock() = Some(Instant::now());
                bail!("anytls outbound session handshake timed out");
            }
        };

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
            // UoT v2 non-connect multi-destination preface using SOCKS5 ATYP_IPV4 = 1 (`0.0.0.0:0`).
            let uot_v2_preface: [u8; 8] = [0x00, 0x01, 0, 0, 0, 0, 0, 0];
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
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::{BufMut, BytesMut};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::mux::uot::encode_uot_addr;
    use crate::protocol::anytls::inbound::{AnyTlsInbound, AnyTlsInboundConfig};
    use crate::protocol::anytls::padding::{DEFAULT_PADDING_SCHEME, PaddingScheme, PaddingSegment};
    use crate::user::{PanelCredential, ProxyUser};
    use crate::{AsyncDatagram, InboundOutcome, InboundProtocolHandler};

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
    async fn test_anytls_uot_cancel_safety_under_select() {
        let (mut writer, reader) = tokio::io::duplex(4096);
        let dgram = SplitUotDatagram::new(Box::new(reader), None);

        let target = TargetAddr::new("dns.quad9.net", 53);
        let payload = b"anytls-uot-cancel-safe-datagram";
        let mut wire = BytesMut::new();
        encode_uot_addr(&target, &mut wire).unwrap();
        assert_eq!(wire[0], 0x02, "AnyTLS UoT domain ATYP must be 0x02");
        wire.put_u16(payload.len() as u16);
        wire.put_slice(payload);

        // Write past the 2-byte length header + 4 payload bytes, cancel `recv_from`, then write remainder!
        let split_idx = 1 + 1 + "dns.quad9.net".len() + 2 + 2 + 4;
        writer.write_all(&wire[..split_idx]).await.unwrap();
        tokio::select! {
            _ = dgram.recv_from() => panic!("must not finish on truncated UoT payload"),
            _ = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
        writer.write_all(&wire[split_idx..]).await.unwrap();

        let (got, got_target) = dgram.recv_from().await.unwrap();
        assert_eq!(got_target, target);
        assert_eq!(&got[..], payload);
    }

    #[tokio::test]
    async fn test_anytls_fin_releases_slot_peer_fin_aborts_write_and_user_cancel_closes_session() {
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

            // 1. (#35) Open 135 sequential streams (> MAX_SESSION_STREAMS = 128) where the SERVER
            //    initiates `shutdown()` (simulating target website sending EOF first) while keeping
            //    the server `BoxStream` alive briefly: `poll_shutdown` must immediately release the
            //    stream slot and close `data_tx` so >128 sequential streams succeed on ONE session!
            let mut held_closed_streams = Vec::new();
            for i in 0..135usize {
                match sessions_rx.recv().await.unwrap() {
                    InboundOutcome::Stream { mut stream, meta } => {
                        assert_eq!(meta.user_id, Some(77));
                        let mut ping = [0u8; 2];
                        stream.read_exact(&mut ping).await.unwrap();
                        assert_eq!(&ping, b"HI");
                        stream.write_all(format!("EOF-{i:03}").as_bytes()).await.unwrap();
                        stream.shutdown().await.unwrap();
                        // Read half must also return clean EOF once `poll_shutdown` sent `CMD_FIN`!
                        let mut probe = [0u8; 4];
                        assert_eq!(stream.read(&mut probe).await.unwrap(), 0);
                        held_closed_streams.push(stream);
                    }
                    _ => panic!("expected Stream {i}"),
                }
            }
            drop(held_closed_streams);

            // 2. (#36) Client cancels download (`CMD_FIN`) -> server `poll_write` immediately returns `BrokenPipe`!
            match sessions_rx.recv().await.unwrap() {
                InboundOutcome::Stream { mut stream, .. } => {
                    let mut req = Vec::new();
                    stream.read_to_end(&mut req).await.unwrap();
                    assert_eq!(&req, b"cancel-me");
                    let err = stream.write(b"wasted-download-chunk").await.unwrap_err();
                    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
                }
                _ => panic!("expected cancel test stream"),
            }

            // 3. Long-lived stream kept open while user 77 is deleted via `update_users(&[])`
            match sessions_rx.recv().await.unwrap() {
                InboundOutcome::Stream { mut stream, .. } => {
                    let mut ping = [0u8; 4];
                    stream.read_exact(&mut ping).await.unwrap();
                    assert_eq!(&ping, b"LIVE");
                    stream.write_all(b"OK!!").await.unwrap();
                    let mut tail = Vec::new();
                    let _ = stream.read_to_end(&mut tail).await;
                }
                _ => panic!("expected user-cancel stream"),
            }
        });

        let outbound = AnyTlsOutbound::new(AnyTlsOutboundConfig {
            server: Some(TargetAddr::from(listen_addr)),
            password: "anytls-pw-v1".to_string(),
            max_idle_sessions: 1,
            ..Default::default()
        });
        let cmeta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53000),
            "tcp",
        );

        // 1. Run 135 sequential server-EOF streams on the SAME single pooled AnyTLS session!
        let mut held_client_streams = Vec::new();
        for i in 0..135usize {
            let mut s = outbound
                .connect_stream(&TargetAddr::new("eof.anytls.test", 443), &cmeta)
                .await
                .unwrap();
            s.write_all(b"HI").await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            assert_eq!(resp, format!("EOF-{i:03}").into_bytes());
            // Note: client does NOT even drop `s` yet — server already freed its slot on `poll_shutdown`!
            held_client_streams.push(s);
        }
        drop(held_client_streams);

        // 2. Client cancels stream via `shutdown()` (`CMD_FIN`)
        {
            let mut s_cancel = outbound
                .connect_stream(&TargetAddr::new("cancel-dl.anytls.test", 443), &cmeta)
                .await
                .unwrap();
            s_cancel.write_all(b"cancel-me").await.unwrap();
            s_cancel.shutdown().await.unwrap();
        }

        // 3. Per-user cancellation test: deleting user 77 immediately closes active AnyTLS session!
        let mut s2 = outbound
            .connect_stream(&TargetAddr::new("cancel.anytls.test", 443), &cmeta)
            .await
            .unwrap();
        s2.write_all(b"LIVE").await.unwrap();
        let mut ack = [0u8; 4];
        s2.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"OK!!");

        inbound.update_users(&[]);

        let mut buf = [0u8; 16];
        let closed_n = tokio::time::timeout(Duration::from_secs(2), s2.read(&mut buf))
            .await
            .expect("AnyTLS outer session must close immediately on user deletion")
            .unwrap();
        assert_eq!(closed_n, 0);

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_anytls_outbound_overflow_and_idle_sessions_close_without_leak() {
        let users = vec![ProxyUser {
            id: 88,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("overflow-pw".to_string()),
        }];
        let inbound = Arc::new(AnyTlsInbound::new(AnyTlsInboundConfig::default(), &users));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();

        let accepted_conns = Arc::new(AtomicUsize::new(0));
        let closed_conns = Arc::new(AtomicUsize::new(0));

        let accepted_srv = Arc::clone(&accepted_conns);
        let closed_srv = Arc::clone(&closed_conns);
        let inbound_srv = Arc::clone(&inbound);
        let accept_loop = tokio::spawn(async move {
            loop {
                let Ok((sock, peer)) = listener.accept().await else {
                    break;
                };
                accepted_srv.fetch_add(1, Ordering::AcqRel);
                let closed_c = Arc::clone(&closed_srv);
                let in_c = Arc::clone(&inbound_srv);
                tokio::spawn(async move {
                    if let Ok(InboundOutcome::MultiplexedSessions { mut sessions }) =
                        in_c.handle_stream(Box::new(sock), ConnectionMeta::new(peer, "tcp")).await
                    {
                        while let Some(outcome) = sessions.recv().await {
                            if let InboundOutcome::Stream { mut stream, .. } = outcome {
                                tokio::spawn(async move {
                                    let mut b = [0u8; 64];
                                    loop {
                                        match stream.read(&mut b).await {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => {
                                                if stream.write_all(&b[..n]).await.is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                });
                            }
                        }
                    }
                    // `sessions.recv()` returns `None` only when the outer AnyTLS TCP connection closes!
                    closed_c.fetch_add(1, Ordering::AcqRel);
                });
            }
        });

        // Pool caps at `max_idle_sessions = 1`, `max_streams_per_session = 2` (capacity = 2 streams);
        // opening 4 concurrent streams forces 2 unpooled overflow TCP connections!
        let outbound = AnyTlsOutbound::new(AnyTlsOutboundConfig {
            server: Some(TargetAddr::from(listen_addr)),
            password: "overflow-pw".to_string(),
            max_streams_per_session: 2,
            max_idle_sessions: 1,
            ..Default::default()
        })
        .with_idle_session_timeout(Duration::from_millis(80));

        let cmeta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54000),
            "tcp",
        );

        let mut streams = Vec::new();
        for _ in 0..4 {
            let mut s = outbound
                .connect_stream(&TargetAddr::new("overflow.anytls.test", 443), &cmeta)
                .await
                .unwrap();
            s.write_all(b"PING").await.unwrap();
            let mut r = [0u8; 4];
            s.read_exact(&mut r).await.unwrap();
            assert_eq!(&r, b"PING");
            streams.push(s);
        }
        // 1 pooled connection (2 streams) + 2 overflow connections (1 stream each) = 3 outer TCP connections!
        assert_eq!(accepted_conns.load(Ordering::Acquire), 3);

        // Drop all 4 streams: the 2 unpooled overflow connections must close IMMEDIATELY (< 50ms, before 80ms idle timer),
        // and the 1 pooled connection must ALSO close after the 80ms idle timeout!
        drop(streams);

        tokio::time::timeout(Duration::from_secs(2), async {
            while closed_conns.load(Ordering::Acquire) < 3 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both unpooled overflow AnyTLS sessions and idle pooled sessions must close cleanly");

        assert_eq!(closed_conns.load(Ordering::Acquire), 3);
        accept_loop.abort();
    }

    #[tokio::test]
    async fn test_anytls_outbound_concurrent_dial_failure_fast_fails_queued_waiters() {
        struct StalledLowerConnector;

        impl OutboundConnector for StalledLowerConnector {
            fn protocol_name(&self) -> &'static str {
                "stalled-lower"
            }

            fn connect_stream<'a>(
                &'a self,
                _target: &'a TargetAddr,
                _meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, Result<BoxStream>> {
                Box::pin(async {
                    std::future::pending::<()>().await;
                    unreachable!()
                })
            }

            fn connect_datagram<'a>(
                &'a self,
                _meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, Result<BoxDatagram>> {
                Box::pin(async { bail!("unsupported") })
            }
        }

        let default_cfg = AnyTlsOutboundConfig::default();
        assert_eq!(
            default_cfg.handshake_timeout,
            Duration::from_secs(5),
            "default AnyTLS outbound handshake timeout must be 5s"
        );

        let outbound = Arc::new(AnyTlsOutbound::with_transport(
            AnyTlsOutboundConfig {
                server: Some(TargetAddr::new("127.0.0.1", 443)),
                password: "pw".to_string(),
                handshake_timeout: Duration::from_millis(150),
                ..Default::default()
            },
            Arc::new(StalledLowerConnector),
        ));
        let cmeta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55100),
            "tcp",
        );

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
            "queued AnyTLS concurrent waiters must fast-fail instead of serializing N timeouts (elapsed={elapsed:?})"
        );
    }
}
