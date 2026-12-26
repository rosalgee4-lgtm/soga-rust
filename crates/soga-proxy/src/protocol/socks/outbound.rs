use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket, lookup_host};

use crate::protocol::socks::addr::{
    AUTH_NONE, AUTH_USER_PASS, CMD_CONNECT, CMD_UDP_ASSOCIATE, REP_SUCCEEDED, SOCKS5_VERSION,
    USERPASS_VERSION, encode_addr, encoded_addr_len, read_addr,
};
use crate::protocol::socks::datagram::Socks5OutboundDatagram;
use crate::{
    BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, OutboundConnector, TargetAddr, TargetHost,
    canonical_ip,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for [`Socks5Outbound`].
#[derive(Clone, Debug, Default)]
pub struct Socks5OutboundConfig {
    /// Upstream SOCKS5 server address (optional if `lower` connector is already bound to a fixed server).
    pub server: Option<TargetAddr>,
    /// Optional RFC 1929 username.
    pub username: Option<String>,
    /// Optional RFC 1929 password.
    pub password: Option<String>,
    /// Handshake timeout (defaults to 5 seconds).
    pub handshake_timeout: Option<Duration>,
}

/// RFC 1928 + RFC 1929 SOCKS5 Outbound Connector supporting both TCP `CONNECT` and `UDP ASSOCIATE`.
pub struct Socks5Outbound {
    config: Socks5OutboundConfig,
    lower: Option<Arc<dyn OutboundConnector>>,
}

impl Socks5Outbound {
    pub fn new(config: Socks5OutboundConfig) -> Self {
        Self {
            config,
            lower: None,
        }
    }

    pub fn with_transport(config: Socks5OutboundConfig, lower: Arc<dyn OutboundConnector>) -> Self {
        Self {
            config,
            lower: Some(lower),
        }
    }

    fn credentials(&self) -> Option<(&str, &str)> {
        let u = self.config.username.as_deref().unwrap_or("");
        let p = self.config.password.as_deref().unwrap_or("");
        if !u.is_empty() || !p.is_empty() {
            Some((u, p))
        } else {
            None
        }
    }

    async fn open_control_stream(
        &self,
        fallback_target: &TargetAddr,
        meta: &ConnectionMeta,
    ) -> Result<(BoxStream, Option<IpAddr>)> {
        match (&self.lower, &self.config.server) {
            (Some(lower), Some(server)) => {
                let s = lower.connect_stream(server, meta).await?;
                Ok((s, server.host.as_ip()))
            }
            (Some(lower), None) => {
                let s = lower.connect_stream(fallback_target, meta).await?;
                Ok((s, fallback_target.host.as_ip()))
            }
            (None, Some(server)) => {
                let tcp = TcpStream::connect((server.host.host_str().as_str(), server.port)).await?;
                let _ = tcp.set_nodelay(true);
                let peer_ip = tcp.peer_addr().ok().map(|sa| sa.ip());
                Ok((Box::new(tcp), peer_ip))
            }
            (None, None) => bail!("outbound has no lower layer"),
        }
    }

    async fn negotiate_and_command(
        &self,
        stream: &mut BoxStream,
        cmd: u8,
        target: &TargetAddr,
    ) -> Result<TargetAddr> {
        // 1. Greeting
        if let Some((user, pass)) = self.credentials() {
            if user.len() > 255 || pass.len() > 255 {
                bail!("socks5 username or password too long");
            }
            stream
                .write_all(&[SOCKS5_VERSION, 0x02, AUTH_NONE, AUTH_USER_PASS])
                .await?;
        } else {
            stream.write_all(&[SOCKS5_VERSION, 0x01, AUTH_NONE]).await?;
        }
        stream.flush().await?;

        let mut method_resp = [0u8; 2];
        stream.read_exact(&mut method_resp).await?;
        if method_resp[0] != SOCKS5_VERSION {
            bail!("invalid socks5 server version: {}", method_resp[0]);
        }

        match method_resp[1] {
            AUTH_NONE => {}
            AUTH_USER_PASS => {
                let Some((user, pass)) = self.credentials() else {
                    bail!("socks5 server requires username/password authentication");
                };
                let mut auth_pkt = BytesMut::with_capacity(3 + user.len() + pass.len());
                auth_pkt.put_u8(USERPASS_VERSION);
                auth_pkt.put_u8(user.len() as u8);
                auth_pkt.put_slice(user.as_bytes());
                auth_pkt.put_u8(pass.len() as u8);
                auth_pkt.put_slice(pass.as_bytes());
                stream.write_all(&auth_pkt).await?;
                stream.flush().await?;

                let mut auth_resp = [0u8; 2];
                stream.read_exact(&mut auth_resp).await?;
                if auth_resp[1] != 0x00 {
                    bail!("socks5 auth failed");
                }
            }
            _ => bail!("socks5 auth rejected"),
        }

        // 2. Command request
        let mut req = BytesMut::with_capacity(3 + encoded_addr_len(target)?);
        req.put_u8(SOCKS5_VERSION);
        req.put_u8(cmd);
        req.put_u8(0x00);
        encode_addr(target, &mut req)?;
        stream.write_all(&req).await?;
        stream.flush().await?;

        let mut resp_head = [0u8; 3];
        stream.read_exact(&mut resp_head).await?;
        if resp_head[0] != SOCKS5_VERSION {
            bail!("invalid socks5 reply version: {}", resp_head[0]);
        }
        if resp_head[1] != REP_SUCCEEDED {
            bail!("socks5 request rejected: {}", resp_head[1]);
        }
        let bnd_addr = read_addr(stream).await?;
        Ok(bnd_addr)
    }

    async fn resolve_udp_relay_addr(
        &self,
        bnd: TargetAddr,
        server_peer_ip: Option<IpAddr>,
    ) -> Result<SocketAddr> {
        if bnd.port == 0 {
            bail!("socks5 udp associate returned invalid port 0");
        }
        match bnd.host {
            TargetHost::Ip(ip) if !ip.is_unspecified() => {
                Ok(SocketAddr::new(canonical_ip(ip), bnd.port))
            }
            TargetHost::Ip(unspec_ip) => {
                if let Some(peer_ip) = server_peer_ip {
                    return Ok(SocketAddr::new(canonical_ip(peer_ip), bnd.port));
                }
                if let Some(ref srv) = self.config.server {
                    match &srv.host {
                        TargetHost::Ip(ip) => {
                            return Ok(SocketAddr::new(canonical_ip(*ip), bnd.port));
                        }
                        TargetHost::Domain(d) => {
                            let mut addrs = lookup_host((d.as_str(), bnd.port)).await?;
                            if let Some(sa) = addrs.next() {
                                return Ok(SocketAddr::new(canonical_ip(sa.ip()), sa.port()));
                            }
                        }
                    }
                }
                bail!("cannot resolve unspecified socks5 udp bind ip {unspec_ip}")
            }
            TargetHost::Domain(d) => {
                let mut addrs = lookup_host((d.as_str(), bnd.port)).await?;
                addrs
                    .next()
                    .map(|sa| SocketAddr::new(canonical_ip(sa.ip()), sa.port()))
                    .ok_or_else(|| anyhow!("failed to resolve socks5 udp relay host '{d}'"))
            }
        }
    }
}

impl OutboundConnector for Socks5Outbound {
    fn protocol_name(&self) -> &'static str {
        "socks"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let timeout_dur = self.config.handshake_timeout.unwrap_or(HANDSHAKE_TIMEOUT);
            tokio::time::timeout(timeout_dur, async {
                let (mut stream, _) = self.open_control_stream(target, meta).await?;
                let _bnd = self
                    .negotiate_and_command(&mut stream, CMD_CONNECT, target)
                    .await?;
                Ok(stream)
            })
            .await
            .map_err(|_| anyhow!("socks5 connect handshake timed out"))?
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            let timeout_dur = self.config.handshake_timeout.unwrap_or(HANDSHAKE_TIMEOUT);
            let dummy_unspec = TargetAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            tokio::time::timeout(timeout_dur, async {
                let (mut control_stream, peer_ip) =
                    self.open_control_stream(&dummy_unspec, meta).await?;
                let bnd = self
                    .negotiate_and_command(&mut control_stream, CMD_UDP_ASSOCIATE, &dummy_unspec)
                    .await?;
                let relay_addr = self.resolve_udp_relay_addr(bnd, peer_ip).await?;
                let local_bind = match relay_addr {
                    SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                };
                let udp = UdpSocket::bind(local_bind).await?;
                Ok(Box::new(Socks5OutboundDatagram::new(
                    Arc::new(udp),
                    relay_addr,
                    control_stream,
                )) as BoxDatagram)
            })
            .await
            .map_err(|_| anyhow!("socks5 udp associate handshake timed out"))?
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    use super::*;
    use crate::protocol::socks::datagram::Socks5UdpHeader;
    use crate::protocol::socks::inbound::{Socks5Inbound, Socks5InboundConfig};
    use crate::user::{PanelCredential, ProxyUser};
    use crate::{InboundOutcome, InboundProtocolHandler};

    #[test]
    fn test_socks5_udp_header_roundtrip() {
        let target = TargetAddr::new("dns.google", 53);
        let payload = b"\x12\x34\x01\x00\x00\x01";
        let frame = Socks5UdpHeader::encode(&target, payload).unwrap();
        let (decoded, body) = Socks5UdpHeader::decode(&frame).unwrap();
        assert_eq!(decoded.frag, 0);
        assert_eq!(decoded.target, target);
        assert_eq!(body, payload);

        // Non-zero FRAG must be rejected
        let mut bad_frag = frame.clone();
        bad_frag[2] = 1;
        assert!(Socks5UdpHeader::decode(&bad_frag).is_err());
    }

    #[tokio::test]
    async fn test_socks5_tcp_and_udp_associate_end_to_end() {
        let users = vec![ProxyUser {
            id: 42,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::UserPass {
                username: "bob".to_string(),
                password: "hunter2".to_string(),
            },
        }];

        let mut in_cfg = Socks5InboundConfig::open_default();
        in_cfg.udp_bind_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let inbound = Arc::new(Socks5Inbound::new(in_cfg, &users));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let shared_udp = UdpSocket::bind(listen_addr).await.unwrap();

        let inbound_srv = Arc::clone(&inbound);
        let server_task = tokio::spawn(async move {
            // Connection 1: TCP CONNECT
            let (sock1, peer1) = listener.accept().await.unwrap();
            let mut meta1 = ConnectionMeta::new(peer1, "tcp");
            meta1.local_addr = Some(listen_addr);
            match inbound_srv
                .handle_stream(Box::new(sock1), meta1)
                .await
                .unwrap()
            {
                InboundOutcome::Stream { mut stream, meta } => {
                    assert_eq!(meta.user_id, Some(42));
                    assert_eq!(meta.target, Some(TargetAddr::new("example.org", 8080)));
                    let mut buf = [0u8; 5];
                    stream.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"hello");
                    stream.write_all(b"world").await.unwrap();
                }
                _ => panic!("expected InboundOutcome::Stream"),
            }

            // Connection 2: Shared-port UDP ASSOCIATE
            let (sock2, peer2) = listener.accept().await.unwrap();
            let mut meta2 = ConnectionMeta::new(peer2, "tcp");
            meta2.local_addr = Some(listen_addr);
            let inbound_ctrl = Arc::clone(&inbound_srv);
            let ctrl_handle = tokio::spawn(async move {
                let out = inbound_ctrl
                    .handle_stream(Box::new(sock2), meta2)
                    .await
                    .unwrap();
                assert!(matches!(out, InboundOutcome::Drained));
            });

            let mut udp_buf = [0u8; 2048];
            let (n, client_udp_addr) = shared_udp.recv_from(&mut udp_buf).await.unwrap();
            let (dst, pkt, uid) = inbound_srv
                .decode_udp_packet(&udp_buf[..n], client_udp_addr.ip())
                .unwrap();
            assert_eq!(uid, Some(42));
            assert_eq!(
                dst,
                TargetAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53)
            );
            assert_eq!(&pkt[..], b"udp-query");

            let reply_wire = inbound_srv.encode_udp_packet(&dst, b"udp-reply").unwrap();
            shared_udp
                .send_to(&reply_wire, client_udp_addr)
                .await
                .unwrap();

            ctrl_handle.await.unwrap();
            peer2.ip()
        });

        let outbound = Socks5Outbound::new(Socks5OutboundConfig {
            server: Some(TargetAddr::from(listen_addr)),
            username: Some("bob".to_string()),
            password: Some("hunter2".to_string()),
            handshake_timeout: Some(Duration::from_secs(5)),
        });
        let client_meta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51000),
            "tcp",
        );

        // 1. Test TCP CONNECT
        let mut tcp_tunnel = outbound
            .connect_stream(&TargetAddr::new("example.org", 8080), &client_meta)
            .await
            .unwrap();
        tcp_tunnel.write_all(b"hello").await.unwrap();
        let mut resp = [0u8; 5];
        tcp_tunnel.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"world");

        // 2. Test UDP ASSOCIATE
        let udp_tunnel = outbound.connect_datagram(&client_meta).await.unwrap();
        let dns_target = TargetAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
        udp_tunnel.send_to(b"udp-query", &dns_target).await.unwrap();
        let (reply_bytes, reply_from) = udp_tunnel.recv_from().await.unwrap();
        assert_eq!(reply_from, dns_target);
        assert_eq!(&reply_bytes[..], b"udp-reply");
        drop(udp_tunnel);

        let peer2_ip = server_task.await.unwrap();
        for _ in 0..100 {
            if !inbound.has_udp_association(peer2_ip) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(!inbound.has_udp_association(peer2_ip));
    }

    #[tokio::test]
    async fn test_socks5_outbound_datagram_ignores_non_relay_udp_sources() {
        use crate::AsyncDatagram;

        let relay_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_udp.local_addr().unwrap();

        let rogue_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert_ne!(rogue_udp.local_addr().unwrap(), relay_addr);

        let client_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_addr = client_udp.local_addr().unwrap();

        let (_ctrl_srv, ctrl_cli) = tokio::io::duplex(256);
        let dgram = Socks5OutboundDatagram::new(client_udp, relay_addr, Box::new(ctrl_cli));

        let spoofed_target = TargetAddr::new(IpAddr::V4(Ipv4Addr::new(6, 6, 6, 6)), 53);
        let spoofed_frame =
            Socks5UdpHeader::encode(&spoofed_target, b"forged-spoofed-reply").unwrap();
        rogue_udp
            .send_to(&spoofed_frame, client_addr)
            .await
            .unwrap();

        let genuine_target = TargetAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        let genuine_frame =
            Socks5UdpHeader::encode(&genuine_target, b"authentic-relay-reply").unwrap();
        relay_udp
            .send_to(&genuine_frame, client_addr)
            .await
            .unwrap();

        let (payload, from_target) = dgram.recv_from().await.unwrap();
        assert_eq!(from_target, genuine_target);
        assert_eq!(&payload[..], b"authentic-relay-reply");
    }
}
