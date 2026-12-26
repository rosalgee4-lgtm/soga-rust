pub mod datagram;
pub mod inbound;
pub mod outbound;

use sha2::{Digest, Sha224};

pub use self::datagram::TrojanDatagram;
pub use self::inbound::{TrojanInbound, TrojanInboundConfig};
pub use self::outbound::{TrojanOutbound, TrojanOutboundConfig};

pub const TROJAN_HASH_LEN: usize = 56;
pub const TROJAN_AUTH_PREFIX_LEN: usize = 58; // 56 hex bytes + "\r\n"
pub const TROJAN_CMD_CONNECT: u8 = 0x01;
pub const TROJAN_CMD_UDP_ASSOCIATE: u8 = 0x03;

/// Computes the 56-byte lowercase ASCII hexadecimal `SHA-224` digest of `password`.
pub fn trojan_password_hash(password: &str) -> [u8; TROJAN_HASH_LEN] {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha224::digest(password.as_bytes());
    let mut out = [0u8; TROJAN_HASH_LEN];
    for (idx, &byte) in digest.iter().enumerate() {
        out[idx * 2] = HEX_LOWER[(byte >> 4) as usize];
        out[idx * 2 + 1] = HEX_LOWER[(byte & 0x0F) as usize];
    }
    out
}

#[inline]
pub const fn is_lowercase_hex_ascii(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::{
        ConnectionMeta, InboundOutcome, InboundProtocolHandler, PanelCredential, ProxyUser,
        TargetAddr,
    };

    fn trojan_user(id: u32, password: &str) -> ProxyUser {
        ProxyUser {
            id,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password(password.to_string()),
        }
    }

    #[tokio::test]
    async fn test_trojan_tcp_and_udp_roundtrip() {
        let inbound = TrojanInbound::new(
            TrojanInboundConfig {
                fallback: Some(TargetAddr::new("127.0.0.1", 80)),
            },
            &[trojan_user(10, "soga-trojan-secret")],
        );
        let outbound = TrojanOutbound::new(TrojanOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 443),
            password: "soga-trojan-secret".to_string(),
        });

        // 1. TCP Stream round-trip
        {
            let (client_io, server_io) = tokio::io::duplex(32 * 1024);
            let target = TargetAddr::new("www.cloudflare.com", 443);

            let srv = async {
                let meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 50000),
                    "tcp",
                );
                match inbound.handle_stream(Box::new(server_io), meta).await.unwrap() {
                    InboundOutcome::Stream { mut stream, meta } => {
                        assert_eq!(meta.user_id, Some(10));
                        assert_eq!(meta.target.as_ref(), Some(&target));
                        let mut buf = [0u8; 16];
                        stream.read_exact(&mut buf).await.unwrap();
                        assert_eq!(&buf, b"trojan-tcp-hello");
                        stream.write_all(b"trojan-tcp-world").await.unwrap();
                        stream.shutdown().await.unwrap();
                    }
                    _ => panic!("expected Trojan Stream outcome"),
                }
            };

            let cli = async {
                let mut s = outbound
                    .handshake_stream(Box::new(client_io), &target)
                    .await
                    .unwrap();
                s.write_all(b"trojan-tcp-hello").await.unwrap();
                s.flush().await.unwrap();
                let mut resp = Vec::new();
                s.read_to_end(&mut resp).await.unwrap();
                assert_eq!(&resp, b"trojan-tcp-world");
            };

            tokio::join!(srv, cli);
        }

        // 2. UDP Datagram round-trip (multiple destinations on one Trojan UDP stream)
        {
            let (client_io, server_io) = tokio::io::duplex(32 * 1024);
            let dst1 = TargetAddr::new("8.8.8.8", 53);
            let dst2 = TargetAddr::new("dns.google", 853);

            let srv = async {
                let meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50001),
                    "tcp",
                );
                match inbound.handle_stream(Box::new(server_io), meta).await.unwrap() {
                    InboundOutcome::Datagram { datagram, meta } => {
                        assert_eq!(meta.user_id, Some(10));
                        let (p1, a1) = datagram.recv_from().await.unwrap();
                        assert_eq!(a1, dst1);
                        assert_eq!(&p1[..], b"pkt-one");
                        datagram.send_to(b"ack-one", &a1).await.unwrap();

                        let (p2, a2) = datagram.recv_from().await.unwrap();
                        assert_eq!(a2, dst2);
                        assert_eq!(&p2[..], b"pkt-two");
                        datagram.send_to(b"ack-two", &a2).await.unwrap();
                    }
                    _ => panic!("expected Trojan Datagram outcome"),
                }
            };

            let cli = async {
                let dgram = outbound
                    .handshake_datagram(Box::new(client_io))
                    .await
                    .unwrap();
                dgram.send_to(b"pkt-one", &dst1).await.unwrap();
                let (r1, ra1) = dgram.recv_from().await.unwrap();
                assert_eq!(ra1, dst1);
                assert_eq!(&r1[..], b"ack-one");

                dgram.send_to(b"pkt-two", &dst2).await.unwrap();
                let (r2, ra2) = dgram.recv_from().await.unwrap();
                assert_eq!(ra2, dst2);
                assert_eq!(&r2[..], b"ack-two");
            };

            tokio::join!(srv, cli);
        }
    }

    #[tokio::test]
    async fn test_trojan_seamless_fallback_short_http_and_bad_hash() {
        let fb = TargetAddr::new("127.0.0.1", 8080);
        let inbound = TrojanInbound::new(
            TrojanInboundConfig {
                fallback: Some(fb.clone()),
            },
            &[trojan_user(1, "real-password")],
        );

        // Case A: Short 18-byte HTTP request (< 58 bytes!) must NOT block waiting for 58 bytes
        {
            let (mut client_io, server_io) = tokio::io::duplex(4096);
            let short_http = b"GET / HTTP/1.1\r\n\r\n";
            client_io.write_all(short_http).await.unwrap();
            // Notice we do NOT close client_io before handle_stream returns!
            let meta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 60000),
                "tcp",
            );
            let outcome = inbound
                .handle_stream(Box::new(server_io), meta)
                .await
                .unwrap();
            drop(client_io);

            match outcome {
                InboundOutcome::Fallback {
                    mut stream,
                    fallback_target,
                    meta,
                } => {
                    assert!(meta.is_fallback);
                    assert_eq!(fallback_target, fb);
                    let mut all = Vec::new();
                    stream.read_to_end(&mut all).await.unwrap();
                    assert_eq!(&all, short_http);
                }
                _ => panic!("expected immediate Fallback for short HTTP request"),
            }
        }

        // Case B: Full 56-byte lowercase hex hash of wrong password + \r\n + extra payload
        {
            let (mut client_io, server_io) = tokio::io::duplex(4096);
            let wrong_hash = trojan_password_hash("wrong-password");
            let mut full_payload = Vec::new();
            full_payload.extend_from_slice(&wrong_hash);
            full_payload.extend_from_slice(b"\r\n\x01\x01\x7f\x00\x00\x01\x00\x50\r\ntrailing");
            client_io.write_all(&full_payload).await.unwrap();
            drop(client_io);

            let meta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 60001),
                "tcp",
            );
            match inbound.handle_stream(Box::new(server_io), meta).await.unwrap() {
                InboundOutcome::Fallback { mut stream, .. } => {
                    let mut all = Vec::new();
                    stream.read_to_end(&mut all).await.unwrap();
                    assert_eq!(all, full_payload);
                }
                _ => panic!("expected Fallback with all bytes intact on unknown user hash"),
            }
        }
    }

    #[tokio::test]
    async fn test_trojan_outbound_deferred_write_coalesces_header_and_first_payload() {
        use std::io;
        use std::pin::Pin;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll};
        use std::time::Duration;
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        struct WriteCounter<S> {
            inner: S,
            writes: Arc<AtomicUsize>,
        }

        impl<S: AsyncRead + Unpin> AsyncRead for WriteCounter<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for WriteCounter<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.writes.fetch_add(1, Ordering::SeqCst);
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let inbound = TrojanInbound::new(
            TrojanInboundConfig::default(),
            &[trojan_user(11, "coalesce-secret")],
        );
        let outbound = TrojanOutbound::new(TrojanOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 443),
            password: "coalesce-secret".to_string(),
        });
        let target = TargetAddr::new("coalesce.example.com", 443);

        // 1. Immediate payload write coalesces Trojan handshake header + payload into ONE write syscall!
        {
            let (client_raw, server_raw) = tokio::io::duplex(16 * 1024);
            let writes = Arc::new(AtomicUsize::new(0));
            let counted = WriteCounter {
                inner: client_raw,
                writes: Arc::clone(&writes),
            };

            let mut cli_stream = outbound
                .handshake_stream(Box::new(counted), &target)
                .await
                .unwrap();
            assert_eq!(
                writes.load(Ordering::SeqCst),
                0,
                "TrojanOutbound must defer writing header until payload or 100ms timer"
            );

            cli_stream
                .write_all(b"GET / HTTP/1.1\r\nHost: coalesce.example.com\r\n\r\n")
                .await
                .unwrap();
            cli_stream.flush().await.unwrap();
            assert_eq!(
                writes.load(Ordering::SeqCst),
                1,
                "Trojan handshake header and first HTTP payload must coalesce into a single write call"
            );

            let meta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51111),
                "tcp",
            );
            match inbound.handle_stream(Box::new(server_raw), meta).await.unwrap() {
                InboundOutcome::Stream { mut stream, meta } => {
                    assert_eq!(meta.user_id, Some(11));
                    assert_eq!(meta.target.as_ref(), Some(&target));
                    let mut req = [0u8; 46];
                    stream.read_exact(&mut req).await.unwrap();
                    assert_eq!(
                        &req,
                        b"GET / HTTP/1.1\r\nHost: coalesce.example.com\r\n\r\n"
                    );
                }
                _ => panic!("expected Trojan Stream"),
            }
        }

        // 2. Server-speaks-first (0 client writes) auto-flushes header after 100ms timer without deadlock!
        {
            let (client_raw, server_raw) = tokio::io::duplex(16 * 1024);
            let mut cli_stream = outbound
                .handshake_stream(Box::new(client_raw), &target)
                .await
                .unwrap();

            let srv_task = tokio::spawn(async move {
                let meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51112),
                    "tcp",
                );
                match inbound.handle_stream(Box::new(server_raw), meta).await.unwrap() {
                    InboundOutcome::Stream { mut stream, .. } => {
                        stream.write_all(b"SSH-2.0-OpenSSH\r\n").await.unwrap();
                        stream.shutdown().await.unwrap();
                    }
                    _ => panic!("expected Trojan Stream"),
                }
            });

            let mut banner = [0u8; 17];
            tokio::time::timeout(Duration::from_secs(1), cli_stream.read_exact(&mut banner))
                .await
                .expect("100ms timer must flush Trojan header for server-speaks-first")
                .unwrap();
            assert_eq!(&banner, b"SSH-2.0-OpenSSH\r\n");
            srv_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_trojan_datagram_select_cancel_safety() {
        use std::net::Ipv6Addr;
        use crate::AsyncDatagram;

        let dst_v4 = TargetAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        let dst_dom = TargetAddr::new("resolver.cloudflare-dns.com", 853);
        let dst_v6 = TargetAddr::new(IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111)), 53);

        let (enc_io, mut enc_tap) = tokio::io::duplex(4096);
        let sender = TrojanDatagram::new(enc_io);
        sender.send_to(b"trojan-v4-pkt", &dst_v4).await.unwrap();
        sender.send_to(b"trojan-domain-pkt", &dst_dom).await.unwrap();
        sender.send_to(b"trojan-v6-pkt", &dst_v6).await.unwrap();
        drop(sender);

        let mut raw_wire = Vec::new();
        enc_tap.read_to_end(&mut raw_wire).await.unwrap();

        let (mut drip_w, drip_r) = tokio::io::duplex(4096);
        let receiver = TrojanDatagram::new(drip_r);
        let mut received = Vec::new();

        for &byte in &raw_wire {
            tokio::select! {
                biased;
                res = receiver.recv_from() => {
                    received.push(res.unwrap());
                }
                _ = tokio::task::yield_now() => {}
            }
            drip_w.write_all(&[byte]).await.unwrap();
        }
        while received.len() < 3 {
            received.push(receiver.recv_from().await.unwrap());
        }

        assert_eq!(received[0].1, dst_v4);
        assert_eq!(&received[0].0[..], b"trojan-v4-pkt");
        assert_eq!(received[1].1, dst_dom);
        assert_eq!(&received[1].0[..], b"trojan-domain-pkt");
        assert_eq!(received[2].1, dst_v6);
        assert_eq!(&received[2].0[..], b"trojan-v6-pkt");
    }
}
