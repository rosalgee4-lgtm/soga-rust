use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use parking_lot::Mutex;
use rand::seq::SliceRandom;
use tokio::net::{TcpStream, UdpSocket, lookup_host};

use crate::protocol::mieru::entropy::TrafficPattern;
use crate::protocol::mieru::inbound::{MieruTransport, parse_port_ranges};
use crate::protocol::mieru::secret::{derive_master_secret, derive_time_bucket_cipher, round_two_minute_slot};
use crate::protocol::mieru::tcp::{MieruClientTcpUnderlay, now_unix_secs};
use crate::protocol::mieru::tunnel::{MieruPacketDatagram, client_handshake_mieru_session};
use crate::protocol::mieru::udp::MieruClientUdpUnderlay;
use crate::protocol::socks::addr::{CMD_CONNECT, CMD_UDP_ASSOCIATE};
use crate::{
    BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, OutboundConnector, TargetAddr, TargetHost,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for v3 [`MieruOutbound`].
#[derive(Clone, Debug)]
pub struct MieruOutboundConfig {
    /// Upstream Mieru server host.
    pub server_host: TargetHost,
    /// Server port or port-range specification (e.g. `"2012"` or `"2012-2022"`).
    pub port_spec: String,
    /// Underlay transport (`MieruTransport::Tcp` or `MieruTransport::Udp`).
    pub transport: MieruTransport,
    /// Mieru account username.
    pub username: String,
    /// Mieru account password.
    pub password: String,
    /// Optional client `TrafficPattern` (enabling low-entropy bit-scatter mode `10`, nonce shaping, etc.).
    pub traffic_pattern: Option<Arc<TrafficPattern>>,
    /// Session handshake timeout (defaults to 5 seconds).
    pub handshake_timeout: Duration,
}

impl MieruOutboundConfig {
    pub fn new(
        server: TargetAddr,
        transport: MieruTransport,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            server_host: server.host,
            port_spec: server.port.to_string(),
            transport,
            username: username.into(),
            password: password.into(),
            traffic_pattern: None,
            handshake_timeout: HANDSHAKE_TIMEOUT,
        }
    }
}

struct TimedTcpPoolEntry {
    slot_secs: i64,
    underlay: Arc<MieruClientTcpUnderlay>,
}

struct TimedUdpPoolEntry {
    slot_secs: i64,
    underlay: Arc<MieruClientUdpUnderlay>,
}

/// v3 Mieru Outbound Connector supporting multiplexed TCP and v3 native UDP sessions.
pub struct MieruOutbound {
    config: MieruOutboundConfig,
    ports: Vec<u16>,
    master_secret: [u8; 32],
    lower: Option<Arc<dyn OutboundConnector>>,
    tcp_pool: Mutex<Option<TimedTcpPoolEntry>>,
    udp_pool: Mutex<Option<TimedUdpPoolEntry>>,
    dial_lock: tokio::sync::Mutex<()>,
}

impl MieruOutbound {
    pub fn new(config: MieruOutboundConfig) -> Result<Self> {
        Self::build(config, None)
    }

    pub fn with_transport(
        config: MieruOutboundConfig,
        lower: Arc<dyn OutboundConnector>,
    ) -> Result<Self> {
        Self::build(config, Some(lower))
    }

    fn build(
        config: MieruOutboundConfig,
        lower: Option<Arc<dyn OutboundConnector>>,
    ) -> Result<Self> {
        let ports = parse_port_ranges(&config.port_spec)?;
        let master_secret = derive_master_secret(&config.username, &config.password);
        Ok(Self {
            config,
            ports,
            master_secret,
            lower,
            tcp_pool: Mutex::new(None),
            udp_pool: Mutex::new(None),
            dial_lock: tokio::sync::Mutex::new(()),
        })
    }

    fn pick_port(&self) -> u16 {
        let mut rng = rand::thread_rng();
        *self.ports.choose(&mut rng).unwrap_or(&self.ports[0])
    }

    async fn resolve_server_socket_addr(&self, port: u16) -> Result<SocketAddr> {
        match &self.config.server_host {
            TargetHost::Ip(ip) => Ok(SocketAddr::new(*ip, port)),
            TargetHost::Domain(d) => {
                let mut addrs = lookup_host((d.as_str(), port)).await?;
                addrs
                    .next()
                    .ok_or_else(|| anyhow!("failed to resolve mieru server '{d}:{port}'"))
            }
        }
    }

    async fn get_or_connect_tcp_underlay(
        &self,
        meta: &ConnectionMeta,
    ) -> Result<Arc<MieruClientTcpUnderlay>> {
        let cur_slot = round_two_minute_slot(now_unix_secs() as i64);
        if let Some(ref entry) = *self.tcp_pool.lock() {
            if entry.slot_secs == cur_slot && entry.underlay.is_healthy() {
                return Ok(Arc::clone(&entry.underlay));
            }
        }

        let _guard = self.dial_lock.lock().await;
        let cur_slot = round_two_minute_slot(now_unix_secs() as i64);
        if let Some(ref entry) = *self.tcp_pool.lock() {
            if entry.slot_secs == cur_slot && entry.underlay.is_healthy() {
                return Ok(Arc::clone(&entry.underlay));
            }
        }

        let port = self.pick_port();
        let server_target = TargetAddr {
            host: self.config.server_host.clone(),
            port,
        };

        let conn: BoxStream = if let Some(ref lower) = self.lower {
            lower.connect_stream(&server_target, meta).await?
        } else {
            let sa = self.resolve_server_socket_addr(port).await?;
            let tcp = TcpStream::connect(sa).await?;
            let _ = tcp.set_nodelay(true);
            Box::new(tcp)
        };

        let cipher = Arc::new(derive_time_bucket_cipher(&self.master_secret, cur_slot)?);
        let underlay = MieruClientTcpUnderlay::connect(
            conn,
            cipher,
            self.config.username.clone(),
            self.config.traffic_pattern.clone(),
        );

        *self.tcp_pool.lock() = Some(TimedTcpPoolEntry {
            slot_secs: cur_slot,
            underlay: Arc::clone(&underlay),
        });
        Ok(underlay)
    }

    async fn get_or_connect_udp_underlay(&self) -> Result<Arc<MieruClientUdpUnderlay>> {
        let cur_slot = round_two_minute_slot(now_unix_secs() as i64);
        if let Some(ref entry) = *self.udp_pool.lock() {
            if entry.slot_secs == cur_slot && entry.underlay.is_healthy() {
                return Ok(Arc::clone(&entry.underlay));
            }
        }

        let _guard = self.dial_lock.lock().await;
        let cur_slot = round_two_minute_slot(now_unix_secs() as i64);
        if let Some(ref entry) = *self.udp_pool.lock() {
            if entry.slot_secs == cur_slot && entry.underlay.is_healthy() {
                return Ok(Arc::clone(&entry.underlay));
            }
        }

        let port = self.pick_port();
        let remote_sa = self.resolve_server_socket_addr(port).await?;
        let local_bind = match remote_sa {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let sock = Arc::new(UdpSocket::bind(local_bind).await?);
        let cipher = Arc::new(derive_time_bucket_cipher(&self.master_secret, cur_slot)?);

        let underlay = MieruClientUdpUnderlay::connect(
            sock,
            remote_sa,
            self.config.username.clone(),
            cipher,
            self.config.traffic_pattern.clone(),
        );

        *self.udp_pool.lock() = Some(TimedUdpPoolEntry {
            slot_secs: cur_slot,
            underlay: Arc::clone(&underlay),
        });
        Ok(underlay)
    }

    async fn open_logical_session(
        &self,
        meta: &ConnectionMeta,
    ) -> Result<crate::protocol::mieru::stream::MieruLogicalStream> {
        match self.config.transport {
            MieruTransport::Udp => {
                let u = self.get_or_connect_udp_underlay().await?;
                u.open_session().await
            }
            MieruTransport::Tcp | MieruTransport::Both => {
                let t = self.get_or_connect_tcp_underlay(meta).await?;
                t.open_session().await
            }
        }
    }
}

impl OutboundConnector for MieruOutbound {
    fn protocol_name(&self) -> &'static str {
        "mieru"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            tokio::time::timeout(self.config.handshake_timeout, async {
                let logical = self.open_logical_session(meta).await?;
                let established =
                    client_handshake_mieru_session(logical, CMD_CONNECT, target).await?;
                Ok(Box::new(established) as BoxStream)
            })
            .await
            .map_err(|_| anyhow!("mieru connect_stream handshake timed out"))?
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            let unspec = TargetAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            tokio::time::timeout(self.config.handshake_timeout, async {
                let logical = self.open_logical_session(meta).await?;
                let established =
                    client_handshake_mieru_session(logical, CMD_UDP_ASSOCIATE, &unspec).await?;
                Ok(Box::new(MieruPacketDatagram::new(Box::new(established))) as BoxDatagram)
            })
            .await
            .map_err(|_| anyhow!("mieru connect_datagram handshake timed out"))?
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::protocol::mieru::entropy::{
        LowEntropyMode, TrafficPattern, decode_low_entropy, encode_low_entropy, sample_half_mask,
    };
    use crate::protocol::mieru::inbound::{
        MieruInbound, MieruInboundConfig, MieruTransport, parse_port_ranges,
    };
    use crate::protocol::mieru::secret::{generate_tagged_nonce, verify_nonce_user_tag};
    use crate::protocol::mieru::segment::{ProtocolType, SegmentMetadata};
    use crate::protocol::mieru::udp::decode_udp_datagram;
    use crate::user::{PanelCredential, ProxyUser};
    use crate::{InboundOutcome, InboundProtocolHandler};

    #[test]
    fn test_mieru_4b_tag_prefilter_and_port_range_parser() {
        let ports = parse_port_ranges("2012-2015, 2022").unwrap();
        assert_eq!(ports, vec![2012, 2013, 2014, 2015, 2022]);

        let nonce = generate_tagged_nonce(Some(b"user_alice"), None);
        assert!(verify_nonce_user_tag(b"user_alice", &nonce));
        assert!(!verify_nonce_user_tag(b"user_bob", &nonce));
    }

    #[test]
    fn test_mieru_low_entropy_rotating_bitmask_roundtrip_all_modes() {
        let ciphertext: Vec<u8> = (0..379usize)
            .map(|i| ((i.wrapping_mul(131) ^ 0xA5) & 0xFF) as u8)
            .collect();

        for mode in [1u8, 2, 3, 4] {
            for &rot in &[0u8, 1, 7, 15, 16, 64, 160, 240] {
                for &pad_bit in &[0u8, 1u8] {
                    let half_mask = sample_half_mask(mode).unwrap();
                    let wire =
                        encode_low_entropy(&ciphertext, mode, half_mask, rot, pad_bit).unwrap();
                    assert_eq!(wire.len() % 8, 0);
                    assert!(wire.len() > ciphertext.len());

                    let recovered =
                        decode_low_entropy(&wire, ciphertext.len(), mode, half_mask, rot).unwrap();
                    assert_eq!(recovered, ciphertext);
                }
            }
        }
    }

    #[test]
    fn test_mieru_xchacha20_segment_and_udp_encryption_roundtrip() {
        let master = derive_master_secret("charlie", "top-secret-2026");
        let slot = round_two_minute_slot(now_unix_secs() as i64);
        let cipher = derive_time_bucket_cipher(&master, slot).unwrap();

        let pat = TrafficPattern::with_low_entropy(LowEntropyMode::Mode2, 32).unwrap();
        let mut nonce = generate_tagged_nonce(Some(b"charlie"), Some(&pat));

        let meta = SegmentMetadata::new_data(
            ProtocolType::DataClientToServer,
            7,
            0,
            0,
            4096,
            now_unix_secs(),
        );
        let wire_dgram = crate::protocol::mieru::segment::seal_stream_segment(
            &cipher,
            &mut nonce,
            true,
            meta,
            b"mieru-low-entropy-payload-12345",
            Some(&pat),
            true,
        )
        .unwrap();

        assert!(wire_dgram.len() >= 72);
        let decoded = decode_udp_datagram(&cipher, &wire_dgram).unwrap();
        assert_eq!(
            decoded.meta.protocol,
            ProtocolType::DataClientToServerLowEntropy
        );
        assert_eq!(decoded.meta.session_id, 7);
        assert_eq!(&decoded.payload[..], b"mieru-low-entropy-payload-12345");
    }

    #[tokio::test]
    async fn test_mieru_tcp_and_native_udp_with_low_entropy_end_to_end() {
        let users = vec![ProxyUser {
            id: 512,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::UserPass {
                username: "mieru_u512".to_string(),
                password: "mieru_pw_strong".to_string(),
            },
        }];

        // Reserve an ephemeral free TCP+UDP port so we exercise Both (TCP + v3 Native UDP) cleanly!
        let probe_tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe_tcp.local_addr().unwrap().port();
        drop(probe_tcp);

        let pat = Arc::new(TrafficPattern::with_low_entropy(LowEntropyMode::Mode2, 3).unwrap());
        let inbound = Arc::new(MieruInbound::new(
            MieruInboundConfig {
                port_spec: port.to_string(),
                transport: MieruTransport::Both,
                force_user_hint: true,
                traffic_pattern: Some(Arc::clone(&pat)),
                handshake_timeout: Duration::from_secs(5),
                ..Default::default()
            },
            &users,
        ));

        let (_addrs, mut outcomes_rx, _guard) = inbound
            .start_listeners(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
            .unwrap();

        let server_task = tokio::spawn(async move {
            // Expect 1 stream over Mieru TCP + 1 stream & 1 datagram over Mieru Native UDP!
            for _ in 0..3 {
                match outcomes_rx.recv().await.unwrap() {
                    InboundOutcome::Stream { mut stream, meta } => {
                        assert_eq!(meta.user_id, Some(512));
                        tokio::spawn(async move {
                            let mut buf = [0u8; 9];
                            stream.read_exact(&mut buf).await.unwrap();
                            assert_eq!(&buf, b"mieru-req");
                            stream.write_all(b"mieru-rsp").await.unwrap();
                        });
                    }
                    InboundOutcome::Datagram { datagram, meta } => {
                        assert_eq!(meta.user_id, Some(512));
                        tokio::spawn(async move {
                            let (pkt, dst) = datagram.recv_from().await.unwrap();
                            assert_eq!(&pkt[..], b"mieru-dgram-q");
                            datagram.send_to(b"mieru-dgram-a", &dst).await.unwrap();
                        });
                    }
                    _ => panic!("unexpected mieru outcome"),
                }
            }
        });

        let cmeta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54000),
            "tcp",
        );
        let srv_addr = TargetAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

        // 1. Test Mieru TCP Outbound with Low-Entropy Mode2
        let mut tcp_out_cfg = MieruOutboundConfig::new(
            srv_addr.clone(),
            MieruTransport::Tcp,
            "mieru_u512",
            "mieru_pw_strong",
        );
        tcp_out_cfg.traffic_pattern = Some(Arc::clone(&pat));
        let tcp_outbound = MieruOutbound::new(tcp_out_cfg).unwrap();

        let mut tcp_stream = tcp_outbound
            .connect_stream(&TargetAddr::new("tcp.mieru.test", 443), &cmeta)
            .await
            .unwrap();
        tcp_stream.write_all(b"mieru-req").await.unwrap();
        let mut tcp_rsp = [0u8; 9];
        tcp_stream.read_exact(&mut tcp_rsp).await.unwrap();
        assert_eq!(&tcp_rsp, b"mieru-rsp");

        // 2. Test v3 Native Mieru UDP Outbound (both TCP-over-MieruUDP and UDP-over-MieruUDP!)
        let mut udp_out_cfg = MieruOutboundConfig::new(
            srv_addr,
            MieruTransport::Udp,
            "mieru_u512",
            "mieru_pw_strong",
        );
        udp_out_cfg.traffic_pattern = Some(Arc::clone(&pat));
        let udp_outbound = MieruOutbound::new(udp_out_cfg).unwrap();

        let mut stream_over_udp = udp_outbound
            .connect_stream(&TargetAddr::new("udpstream.mieru.test", 8443), &cmeta)
            .await
            .unwrap();
        stream_over_udp.write_all(b"mieru-req").await.unwrap();
        let mut s_rsp = [0u8; 9];
        stream_over_udp.read_exact(&mut s_rsp).await.unwrap();
        assert_eq!(&s_rsp, b"mieru-rsp");

        let dgram_over_udp = udp_outbound.connect_datagram(&cmeta).await.unwrap();
        let dns_dst = TargetAddr::new(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)), 53);
        dgram_over_udp
            .send_to(b"mieru-dgram-q", &dns_dst)
            .await
            .unwrap();
        let (d_rsp, d_from) = dgram_over_udp.recv_from().await.unwrap();
        assert_eq!(d_from, dns_dst);
        assert_eq!(&d_rsp[..], b"mieru-dgram-a");

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_mieru_tcp_and_udp_half_close_user_cancellation_and_guard_shutdown_rebind() {
        let user1 = ProxyUser {
            id: 901,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::UserPass {
                username: "u901".to_string(),
                password: "pw901_initial".to_string(),
            },
        };

        let probe_tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe_tcp.local_addr().unwrap().port();
        drop(probe_tcp);

        let inbound = Arc::new(MieruInbound::new(
            MieruInboundConfig {
                port_spec: port.to_string(),
                transport: MieruTransport::Both,
                force_user_hint: true,
                traffic_pattern: None,
                handshake_timeout: Duration::from_secs(5),
                ..Default::default()
            },
            std::slice::from_ref(&user1),
        ));

        let (_addrs, mut outcomes_rx, mut guard) = inbound
            .start_listeners(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
            .unwrap();

        // Spawn server responder handling:
        // - 2 client-close streams (1 over TCP, 1 over UDP) verifying #36 (`BrokenPipe` on write after peer close)
        // - 2 long-lived streams (1 over TCP, 1 over UDP) that must terminate when `update_users(&[])` runs!
        let server_task = tokio::spawn(async move {
            for _ in 0..4 {
                if let Some(InboundOutcome::Stream { mut stream, meta }) = outcomes_rx.recv().await
                {
                    assert_eq!(meta.user_id, Some(901));
                    let target_host = meta.target.unwrap().host.to_string();
                    tokio::spawn(async move {
                        if target_host.starts_with("halfclose") {
                            let mut req = Vec::new();
                            stream.read_to_end(&mut req).await.unwrap();
                            assert_eq!(&req, b"mieru-halfclose-req");
                            let err = stream.write(b"mieru-halfclose-rsp").await.unwrap_err();
                            assert_eq!(
                                err.kind(),
                                std::io::ErrorKind::BrokenPipe,
                                "peer CloseSessionRequest must immediately fail server poll_write with BrokenPipe"
                            );
                        } else {
                            let mut ping = [0u8; 4];
                            stream.read_exact(&mut ping).await.unwrap();
                            assert_eq!(&ping, b"HOLD");
                            stream.write_all(b"HELD").await.unwrap();
                            let mut rest = Vec::new();
                            let _ = stream.read_to_end(&mut rest).await;
                        }
                    });
                }
            }
        });

        let cmeta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 56000),
            "tcp",
        );
        let srv_addr = TargetAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

        let tcp_out = MieruOutbound::new(MieruOutboundConfig::new(
            srv_addr.clone(),
            MieruTransport::Tcp,
            "u901",
            "pw901_initial",
        ))
        .unwrap();
        let udp_out = MieruOutbound::new(MieruOutboundConfig::new(
            srv_addr.clone(),
            MieruTransport::Udp,
            "u901",
            "pw901_initial",
        ))
        .unwrap();

        // 1. (#36) Verify TCP & UDP remote close makes server `poll_write` fail with `BrokenPipe`!
        for (out, host) in [
            (&tcp_out, "halfclose-tcp.mieru.test"),
            (&udp_out, "halfclose-udp.mieru.test"),
        ] {
            let mut s = out
                .connect_stream(&TargetAddr::new(host, 443), &cmeta)
                .await
                .unwrap();
            s.write_all(b"mieru-halfclose-req").await.unwrap();
            s.shutdown().await.unwrap();
            let mut rsp = Vec::new();
            s.read_to_end(&mut rsp).await.unwrap();
            assert!(rsp.is_empty());
        }

        // 2. Open active TCP + UDP streams for uid=901, then delete uid=901 via `update_users(&[])`!
        let mut hold_tcp = tcp_out
            .connect_stream(&TargetAddr::new("hold-tcp.mieru.test", 443), &cmeta)
            .await
            .unwrap();
        hold_tcp.write_all(b"HOLD").await.unwrap();
        let mut ack_t = [0u8; 4];
        hold_tcp.read_exact(&mut ack_t).await.unwrap();
        assert_eq!(&ack_t, b"HELD");

        let mut hold_udp = udp_out
            .connect_stream(&TargetAddr::new("hold-udp.mieru.test", 443), &cmeta)
            .await
            .unwrap();
        hold_udp.write_all(b"HOLD").await.unwrap();
        let mut ack_u = [0u8; 4];
        hold_udp.read_exact(&mut ack_u).await.unwrap();
        assert_eq!(&ack_u, b"HELD");

        // Deleting user 901 must immediately cancel outer TCP session AND evict/shutdown cached UDP peer_session!
        inbound.update_users(&[]);

        let mut eof_buf = [0u8; 16];
        let n_tcp_eof = tokio::time::timeout(Duration::from_secs(2), hold_tcp.read(&mut eof_buf))
            .await
            .expect("Mieru TCP outer connection must close immediately on user deletion")
            .unwrap();
        assert_eq!(n_tcp_eof, 0);

        // Deleted user attempting to open a new stream on the old cached UDP underlay must fail!
        let denied_target = TargetAddr::new("denied.mieru.test", 443);
        let deleted_udp_attempt = udp_out.connect_stream(&denied_target, &cmeta);
        assert!(
            tokio::time::timeout(Duration::from_millis(700), deleted_udp_attempt)
                .await
                .map_or(true, |r| r.is_err()),
            "deleted user must not be able to open streams on evicted UDP session"
        );

        // 3. `guard.shutdown().await` MUST close both TCP and UDP sockets before returning (immediate rebind with 0 sleep!)
        guard.shutdown().await;
        let rebound_udp = UdpSocket::bind(("127.0.0.1", port))
            .await
            .expect("UDP socket must be guaranteed closed before MieruListenerGuard::shutdown().await returns");
        let rebound_tcp = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("TCP socket must be guaranteed closed before MieruListenerGuard::shutdown().await returns");
        drop(rebound_udp);
        drop(rebound_tcp);

        server_task.abort();
    }

    #[tokio::test]
    async fn test_mieru_outbound_underlay_guard_keeps_active_streams_alive_across_pool_rotation() {
        let users = vec![ProxyUser {
            id: 601,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::UserPass {
                username: "rot_u601".to_string(),
                password: "rot_pw601".to_string(),
            },
        }];

        let probe_tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe_tcp.local_addr().unwrap().port();
        drop(probe_tcp);

        let inbound = Arc::new(MieruInbound::new(
            MieruInboundConfig {
                port_spec: port.to_string(),
                transport: MieruTransport::Both,
                force_user_hint: true,
                ..Default::default()
            },
            &users,
        ));
        let (_addrs, mut outcomes_rx, mut guard) = inbound
            .start_listeners(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
            .unwrap();

        let echo_srv = tokio::spawn(async move {
            while let Some(InboundOutcome::Stream { mut stream, .. }) = outcomes_rx.recv().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 16];
                    if stream.read_exact(&mut buf).await.is_ok() {
                        let _ = stream.write_all(&buf).await;
                    }
                });
            }
        });

        let slot = round_two_minute_slot(now_unix_secs() as i64);
        let master = derive_master_secret("rot_u601", "rot_pw601");
        let srv_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

        // 1. TCP Underlay: open stream, drop the pool's `Arc<MieruClientTcpUnderlay>` (simulating 2-min rotation),
        //    verify `MieruLogicalStream` keeps underlay alive until stream finishes!
        let tcp_conn = TcpStream::connect(srv_sa).await.unwrap();
        let tcp_cipher = Arc::new(derive_time_bucket_cipher(&master, slot).unwrap());
        let tcp_underlay = MieruClientTcpUnderlay::connect(
            Box::new(tcp_conn),
            tcp_cipher,
            "rot_u601".to_string(),
            None,
        );
        let tcp_weak = Arc::downgrade(&tcp_underlay);
        let tcp_logical = tcp_underlay.open_session().await.unwrap();
        let mut tcp_stream = client_handshake_mieru_session(
            tcp_logical,
            CMD_CONNECT,
            &TargetAddr::new("rotate-tcp.test", 443),
        )
        .await
        .unwrap();

        // Simulate 2-minute slot rotation dropping the pool reference!
        drop(tcp_underlay);
        assert!(
            tcp_weak.upgrade().is_some(),
            "active MieruLogicalStream must keep retired TCP underlay alive"
        );

        tcp_stream.write_all(b"survives-tcp-rot").await.unwrap();
        let mut got_tcp = [0u8; 16];
        tcp_stream.read_exact(&mut got_tcp).await.unwrap();
        assert_eq!(&got_tcp, b"survives-tcp-rot");

        drop(tcp_stream);
        assert!(
            tcp_weak.upgrade().is_none(),
            "retired TCP underlay must drop once its last active stream closes"
        );

        // 2. UDP Underlay: same verification for `MieruClientUdpUnderlay`!
        let udp_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_cipher = Arc::new(derive_time_bucket_cipher(&master, slot).unwrap());
        let udp_underlay = MieruClientUdpUnderlay::connect(
            udp_sock,
            srv_sa,
            "rot_u601".to_string(),
            udp_cipher,
            None,
        );
        let udp_weak = Arc::downgrade(&udp_underlay);
        let udp_logical = udp_underlay.open_session().await.unwrap();
        let mut udp_stream = client_handshake_mieru_session(
            udp_logical,
            CMD_CONNECT,
            &TargetAddr::new("rotate-udp.test", 443),
        )
        .await
        .unwrap();

        drop(udp_underlay);
        assert!(
            udp_weak.upgrade().is_some(),
            "active MieruLogicalStream must keep retired UDP underlay alive"
        );

        udp_stream.write_all(b"survives-udp-rot").await.unwrap();
        let mut got_udp = [0u8; 16];
        udp_stream.read_exact(&mut got_udp).await.unwrap();
        assert_eq!(&got_udp, b"survives-udp-rot");

        drop(udp_stream);
        assert!(
            udp_weak.upgrade().is_none(),
            "retired UDP underlay must drop once its last active stream closes"
        );

        guard.shutdown().await;
        echo_srv.abort();
    }

    #[tokio::test]
    async fn test_mieru_udp_client_rto_per_stream_window_reliable_close_and_low_entropy_mtu() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use crate::protocol::mieru::udp::MieruServerUdpSession;

        let slot = round_two_minute_slot(now_unix_secs() as i64);
        let master = derive_master_secret("loss_u", "loss_pw");
        let cipher = Arc::new(derive_time_bucket_cipher(&master, slot).unwrap());
        // Low-entropy Mode1 (highest 2x expansion: 4B -> 8B, `max_frag = 1 * 164 + 492 = 656B`)
        let pat = Arc::new(TrafficPattern::with_low_entropy(LowEntropyMode::Mode1, 3).unwrap());
        assert_eq!(pat.max_udp_data_fragment(), 656);

        let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_sock.local_addr().unwrap();
        let proxy_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let proxy_addr = proxy_sock.local_addr().unwrap();
        let cli_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let cli_addr = cli_sock.local_addr().unwrap();

        let (outcomes_tx, mut outcomes_rx) = tokio::sync::mpsc::channel::<InboundOutcome>(16);
        let srv_sess = MieruServerUdpSession::with_initial_rto(
            proxy_addr,
            srv_addr,
            707,
            "loss_u".to_string(),
            Arc::clone(&cipher),
            Some(Arc::clone(&pat)),
            Arc::clone(&srv_sock),
            Duration::from_millis(60),
        );

        let srv_sess_rx = Arc::clone(&srv_sess);
        let cipher_srv_rx = Arc::clone(&cipher);
        let srv_rx_loop = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok((n, _)) = srv_sock.recv_from(&mut buf).await {
                assert!(
                    n <= 1452,
                    "uplink low-entropy Mode1 wire UDP payload ({n}B) must fit within 1500 MTU"
                );
                if let Ok(seg) = decode_udp_datagram(&cipher_srv_rx, &buf[..n]) {
                    srv_sess_rx.handle_segment(seg, &outcomes_tx).await;
                }
            }
        });

        // Lossy middlebox UDP proxy:
        // - Drops the 2nd uplink `DataClientToServerLowEntropy` packet (after SOCKS5 handshake) to test #41 client RTO!
        // - Drops the 1st uplink `CloseSessionRequest` packet to test #83 reliable close retransmission!
        // - Asserts every single packet in both directions is `<= 1452` bytes (#120 MTU guarantee)!
        let dropped_one_data = Arc::new(AtomicBool::new(false));
        let dropped_first_close = Arc::new(AtomicBool::new(false));
        let saw_retransmitted_close = Arc::new(AtomicBool::new(false));
        let cipher_proxy = Arc::clone(&cipher);
        let drop_data_c = Arc::clone(&dropped_one_data);
        let drop_close_c = Arc::clone(&dropped_first_close);
        let saw_close_rtx_c = Arc::clone(&saw_retransmitted_close);

        let proxy_loop = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            let mut uplink_data_seen = 0usize;
            while let Ok((n, from)) = proxy_sock.recv_from(&mut buf).await {
                assert!(
                    n <= 1452,
                    "wire UDP payload ({n}B) must never exceed 1452B (1500 MTU)"
                );
                if from == cli_addr {
                    if let Ok(seg) = decode_udp_datagram(&cipher_proxy, &buf[..n]) {
                        if matches!(
                            seg.meta.protocol,
                            ProtocolType::DataClientToServer
                                | ProtocolType::DataClientToServerLowEntropy
                        ) {
                            uplink_data_seen += 1;
                            if uplink_data_seen == 3 && !drop_data_c.swap(true, Ordering::AcqRel) {
                                // Drop one mid-transfer uplink data packet!
                                continue;
                            }
                        } else if seg.meta.protocol == ProtocolType::CloseSessionRequest {
                            if !drop_close_c.swap(true, Ordering::AcqRel) {
                                // Drop the initial CloseSessionRequest!
                                continue;
                            }
                            saw_close_rtx_c.store(true, Ordering::Release);
                        }
                    }
                    let _ = proxy_sock.send_to(&buf[..n], srv_addr).await;
                } else {
                    let _ = proxy_sock.send_to(&buf[..n], cli_addr).await;
                }
            }
        });

        let cli_underlay = crate::protocol::mieru::udp::session::MieruClientUdpUnderlay::connect_with_rto(
            cli_sock,
            proxy_addr,
            "loss_u".to_string(),
            Arc::clone(&cipher),
            Some(Arc::clone(&pat)),
            Duration::from_millis(60),
        );

        // Open 2 concurrent streams (`sid1` and `sid2`) over the same UDP underlay
        let raw1 = cli_underlay.open_session().await.unwrap();
        let sid1 = raw1.session_id();
        let mut cli_s1 = client_handshake_mieru_session(
            raw1,
            CMD_CONNECT,
            &TargetAddr::new("s1.udp.test", 443),
        )
        .await
        .unwrap();
        let InboundOutcome::Stream {
            stream: mut srv_s1, ..
        } = outcomes_rx.recv().await.unwrap()
        else {
            panic!("expected server stream 1");
        };

        let raw2 = cli_underlay.open_session().await.unwrap();
        let sid2 = raw2.session_id();
        let mut cli_s2 = client_handshake_mieru_session(
            raw2,
            CMD_CONNECT,
            &TargetAddr::new("s2.udp.test", 443),
        )
        .await
        .unwrap();
        let InboundOutcome::Stream {
            stream: mut srv_s2, ..
        } = outcomes_rx.recv().await.unwrap()
        else {
            panic!("expected server stream 2");
        };

        // (#41 & #120) Transfer 4 KiB (> 6 Mode1 fragments) uplink with mid-stream packet drop -> recovered via client RTO!
        let payload_4k: Vec<u8> = (0..4096usize).map(|i| (i % 251) as u8).collect();
        cli_s1.write_all(&payload_4k).await.unwrap();
        let mut got_4k = vec![0u8; 4096];
        tokio::time::timeout(Duration::from_secs(3), srv_s1.read_exact(&mut got_4k))
            .await
            .expect("client UDP RTO must recover dropped uplink packet")
            .unwrap();
        assert_eq!(got_4k, payload_4k);
        assert!(dropped_one_data.load(Ordering::Acquire));

        tokio::time::timeout(Duration::from_secs(1), async {
            while cli_underlay.inflight_count() > 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("client send_window must drain to 0 inflight after server ACKs");

        // (#82) Pause `sid1` on server by advertising `window_size = 0` for `sid1`:
        // `sid2` MUST keep its independent `peer_window = 1024` (`STREAM_RECV_PACKET_CAP`) and transfer downlink unimpeded!
        let (dummy_tx, _dummy_rx) = tokio::sync::mpsc::channel(1);
        srv_sess
            .handle_segment(
                crate::protocol::mieru::segment::DecodedSegment {
                    meta: SegmentMetadata::new_data(
                        ProtocolType::AckClientToServer,
                        sid1,
                        0,
                        100,
                        0,
                        now_unix_secs(),
                    ),
                    payload: bytes::Bytes::new(),
                },
                &dummy_tx,
            )
            .await;
        assert_eq!(srv_sess.session_peer_window(sid1), 0);
        assert!(srv_sess.session_peer_window(sid2) >= 1023);

        // Write onto paused `srv_s1` (buffered without blocking `srv_s2`) AND write onto healthy `srv_s2`!
        srv_s1.write_all(b"paused-s1").await.unwrap();
        srv_s2.write_all(b"healthy-s2-unblocked").await.unwrap();
        let mut got_s2 = [0u8; 20];
        tokio::time::timeout(Duration::from_secs(2), cli_s2.read_exact(&mut got_s2))
            .await
            .expect("window=0 on sid1 must never block sibling sid2")
            .unwrap();
        assert_eq!(&got_s2, b"healthy-s2-unblocked");

        // (#83) Close `cli_s2` while proxy drops the first `CloseSessionRequest` ->
        // client `UdpSendWindow` retransmits `CloseSessionRequest` and server `srv_s2` receives clean EOF!
        drop(cli_s2);
        let mut eof_probe = [0u8; 8];
        let n_eof = tokio::time::timeout(Duration::from_secs(2), srv_s2.read(&mut eof_probe))
            .await
            .expect("dropped CloseSessionRequest must be retransmitted by UdpSendWindow")
            .unwrap();
        assert_eq!(n_eof, 0);
        assert!(dropped_first_close.load(Ordering::Acquire));
        assert!(saw_retransmitted_close.load(Ordering::Acquire));

        drop(cli_s1);
        drop(srv_s1);
        drop(cli_underlay);
        srv_sess.shutdown_and_wait().await;
        srv_rx_loop.abort();
        proxy_loop.abort();
    }
}
