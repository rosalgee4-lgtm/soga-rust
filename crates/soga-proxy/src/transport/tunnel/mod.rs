pub mod inbound;
pub mod stream;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use md5::{Digest, Md5};
use quinn::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use inbound::datagram::TunnelDatagram;
pub use inbound::smux::{SmuxClient, SmuxSubStream, accept_smux};
pub use inbound::yamux::{YamuxClient, YamuxSubStream, accept_yamux};
pub use inbound::{TunnelAccepted, TunnelInbound, TunnelInboundConfig};
pub use stream::{TunnelCipherMethod, TunnelCipherStream, client_handshake_tunnel};

use crate::transport::tls::ensure_rustls_crypto_provider;
use crate::{BoxStream, ConnectionMeta, canonical_ip};

/// Default standard HTTP/3 ALPN protocols advertised for QUIC relay tunnels when none are pre-configured.
pub const DEFAULT_QUIC_TUNNEL_ALPNS: &[&[u8]] = &[b"h3", b"hq-29"];

/// Bounded channel capacity for accepted bidirectional QUIC tunnel streams.
const QUIC_TUNNEL_ACCEPT_CHANNEL_CAP: usize = 256;

/// Tunnel outer network type byte (`[KeyDigest: 16B][NetworkType: 1B]`).
pub const TUNNEL_NET_TCP: u8 = 0x01;
pub const TUNNEL_NET_UDP: u8 = 0x02;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TunnelType {
    TcpTunnel,
    TlsTunnel,
    WsTunnel,
    WsTlsTunnel,
    QuicTunnel,
}

impl TunnelType {
    pub fn from_name(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "tcp-tunnel" | "tcp" => Ok(Self::TcpTunnel),
            "tls-tunnel" | "tls" => Ok(Self::TlsTunnel),
            "ws-tunnel" | "ws" => Ok(Self::WsTunnel),
            "ws-tls-tunnel" | "wss-tunnel" | "wss" => Ok(Self::WsTlsTunnel),
            "quic-tunnel" | "quic" => Ok(Self::QuicTunnel),
            other => bail!("unsupported tunnel_type '{other}'"),
        }
    }
}

/// Tunnel stream multiplexer mode (`none`, `smux` v1/v2, `yamux`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TunnelMuxKind {
    #[default]
    None,
    SmuxV1,
    SmuxV2,
    Yamux,
}

impl TunnelMuxKind {
    pub fn from_config(mux: &str, version: u8) -> Result<Self> {
        match mux.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "false" | "0" => Ok(Self::None),
            "smux" => {
                if version == 2 {
                    Ok(Self::SmuxV2)
                } else {
                    Ok(Self::SmuxV1)
                }
            }
            "yamux" => Ok(Self::Yamux),
            other => bail!("unsupported tunnel_mux '{other}'"),
        }
    }
}

/// Computes the 16-byte tunnel authentication token `MD5(tunnel_password)`.
pub fn derive_tunnel_key_digest(password: &str) -> Result<[u8; 16]> {
    if password.is_empty() {
        bail!("please set password for tunnel");
    }
    let digest = Md5::digest(password.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Constant-time 16-byte token comparison (`_mm_cmpeq_epi8` + `_mm_movemask_epi8 == 0xFFFF`).
#[inline]
pub fn constant_time_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        use core::arch::x86_64::{_mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8};
        let va = _mm_loadu_si128(a.as_ptr().cast());
        let vb = _mm_loadu_si128(b.as_ptr().cast());
        return _mm_movemask_epi8(_mm_cmpeq_epi8(va, vb)) == 0xFFFF;
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        let mut diff = 0u8;
        for i in 0..16 {
            diff |= a[i] ^ b[i];
        }
        diff == 0
    }
}

/// Bidirectional QUIC tunnel stream combining [`quinn::SendStream`] and [`quinn::RecvStream`]
/// into a `Send + Sync + Unpin` [`crate::AsyncStream`].
pub struct QuicTunnelStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    client_guard: Option<(quinn::Endpoint, quinn::Connection)>,
}

impl QuicTunnelStream {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            send,
            recv,
            client_guard: None,
        }
    }

    pub fn with_client_endpoint(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        endpoint: quinn::Endpoint,
        conn: quinn::Connection,
    ) -> Self {
        Self {
            send,
            recv,
            client_guard: Some((endpoint, conn)),
        }
    }
}

impl Drop for QuicTunnelStream {
    fn drop(&mut self) {
        let _ = self.send.finish();
        let _ = self.recv.stop(quinn::VarInt::from_u32(0));
        if let Some((endpoint, conn)) = self.client_guard.take() {
            conn.close(quinn::VarInt::from_u32(0), b"");
            endpoint.close(quinn::VarInt::from_u32(0), b"");
        }
    }
}

impl AsyncRead for QuicTunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicTunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        <quinn::SendStream as AsyncWrite>::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        <quinn::SendStream as AsyncWrite>::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        <quinn::SendStream as AsyncWrite>::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

fn bind_quic_udp_std_socket(bind_sa: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let domain = if bind_sa.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;

    #[cfg(unix)]
    {
        let _ = socket.set_reuse_port(true);
    }

    if bind_sa.is_ipv6() && bind_sa.ip().is_unspecified() {
        let _ = socket.set_only_v6(false);
    }

    let _ = socket.set_recv_buffer_size(2 * 1024 * 1024);
    let _ = socket.set_send_buffer_size(2 * 1024 * 1024);

    socket.bind(&SockAddr::from(bind_sa))?;
    Ok(socket.into())
}

fn build_quic_tunnel_transport_config() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1024));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(64));
    if let Ok(idle) = Duration::from_secs(30).try_into() {
        transport.max_idle_timeout(Some(idle));
    }
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    transport
}

/// Binds a QUIC UDP tunnel listener on `bind_sa`, accepting incoming QUIC connections and
/// bidirectional streams into a bounded `(BoxStream, ConnectionMeta)` channel until `cancel` fires.
pub fn spawn_quic_tunnel_listener(
    bind_sa: SocketAddr,
    server_crypto: Arc<rustls::ServerConfig>,
    cancel: CancellationToken,
) -> Result<(
    SocketAddr,
    mpsc::Receiver<(BoxStream, ConnectionMeta)>,
    JoinHandle<()>,
)> {
    ensure_rustls_crypto_provider();

    let tls_arc = if server_crypto.alpn_protocols.is_empty() {
        let mut cloned = (*server_crypto).clone();
        cloned.alpn_protocols = vec![b"h3".to_vec(), b"hq-29".to_vec()];
        Arc::new(cloned)
    } else {
        server_crypto
    };

    let quic_crypto = QuicServerConfig::try_from(tls_arc)?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    server_cfg.transport_config(Arc::new(build_quic_tunnel_transport_config()));

    let std_sock = bind_quic_udp_std_socket(bind_sa)?;
    let runtime =
        quinn::default_runtime().ok_or_else(|| anyhow!("no quinn tokio runtime active"))?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_cfg),
        std_sock,
        runtime,
    )?;
    let local_addr = endpoint.local_addr()?;

    let (tx, rx) = mpsc::channel::<(BoxStream, ConnectionMeta)>(QUIC_TUNNEL_ACCEPT_CHANNEL_CAP);

    let handle = tokio::spawn(async move {
        loop {
            let incoming = tokio::select! {
                _ = cancel.cancelled() => {
                    endpoint.close(0u32.into(), b"");
                    break;
                }
                _ = tx.closed() => {
                    endpoint.close(0u32.into(), b"");
                    break;
                }
                inc = endpoint.accept() => match inc {
                    Some(inc) => inc,
                    None => break,
                },
            };

            let conn_tx = tx.clone();
            let conn_cancel = cancel.clone();
            tokio::spawn(async move {
                let conn = tokio::select! {
                    _ = conn_cancel.cancelled() => return,
                    res = incoming => match res {
                        Ok(c) => c,
                        Err(_) => return,
                    },
                };

                let raw_peer = conn.remote_address();
                let remote_addr = SocketAddr::new(canonical_ip(raw_peer.ip()), raw_peer.port());
                let (sni, alpn) = conn
                    .handshake_data()
                    .and_then(|any| any.downcast::<HandshakeData>().ok())
                    .map(|hd| {
                        let alpn_str = hd
                            .protocol
                            .as_deref()
                            .and_then(|b| std::str::from_utf8(b).ok())
                            .map(ToOwned::to_owned);
                        (hd.server_name, alpn_str)
                    })
                    .unwrap_or((None, None));

                loop {
                    let bi = tokio::select! {
                        _ = conn_cancel.cancelled() => {
                            conn.close(0u32.into(), b"");
                            break;
                        }
                        res = conn.accept_bi() => res,
                    };
                    let Ok((send, recv)) = bi else {
                        break;
                    };

                    let mut meta = ConnectionMeta::new(remote_addr, "quic");
                    meta.local_addr = Some(local_addr);
                    meta.sni.clone_from(&sni);
                    meta.alpn.clone_from(&alpn);
                    meta.clear_vision_direct();

                    let stream: BoxStream = Box::new(QuicTunnelStream::new(send, recv));
                    if conn_tx.send((stream, meta)).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    Ok((local_addr, rx, handle))
}

/// Opens an outbound QUIC tunnel connection and bidirectional stream to `remote_addr` (`server_name`),
/// ensuring ALPN consistency (`h3`, `hq-29`) with [`spawn_quic_tunnel_listener`].
pub async fn connect_quic_tunnel_stream(
    remote_addr: SocketAddr,
    server_name: &str,
    client_crypto: Arc<rustls::ClientConfig>,
) -> Result<BoxStream> {
    ensure_rustls_crypto_provider();

    let tls_arc = if client_crypto.alpn_protocols.is_empty() {
        let mut cloned = (*client_crypto).clone();
        cloned.alpn_protocols = vec![b"h3".to_vec(), b"hq-29".to_vec()];
        Arc::new(cloned)
    } else {
        client_crypto
    };

    let bind_ip: IpAddr = if remote_addr.is_ipv6() {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    };
    let mut endpoint = quinn::Endpoint::client(SocketAddr::new(bind_ip, 0))?;

    let quic_crypto = QuicClientConfig::try_from(tls_arc)?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(Arc::new(build_quic_tunnel_transport_config()));
    endpoint.set_default_client_config(client_cfg);

    let sni = if server_name.trim().is_empty() {
        "localhost"
    } else {
        server_name.trim()
    };
    let conn = endpoint.connect(remote_addr, sni)?.await?;
    let (send, recv) = conn.open_bi().await?;
    Ok(Box::new(QuicTunnelStream::with_client_endpoint(
        send, recv, endpoint, conn,
    )))
}

#[cfg(test)]
mod tests {
    use rustls::RootCertStore;
    use soga_crypto::AeadCipherKind;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::transport::tls::{
        build_server_tls_config, generate_self_signed_cert, ring_crypto_provider,
    };

    #[tokio::test]
    async fn test_quic_tunnel_listener_roundtrip_and_cancellation() {
        ensure_rustls_crypto_provider();
        let (certs, key) = generate_self_signed_cert(&["quic.tunnel.local".to_string()]).unwrap();
        // Pass empty ALPNs to verify automatic default `h3` / `hq-29` ALPN injection!
        let srv_tls = build_server_tls_config(certs.clone(), key, &[]).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(certs[0].clone()).unwrap();
        let cli_tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        let cancel = CancellationToken::new();
        let (bound_addr, mut rx, handle) =
            spawn_quic_tunnel_listener("127.0.0.1:0".parse().unwrap(), srv_tls, cancel.clone())
                .unwrap();

        let password = "quic-tunnel-secret";
        let method = TunnelCipherMethod::Aead(AeadCipherKind::ChaCha20Poly1305);
        let tun_in = TunnelInbound::new(
            TunnelInboundConfig::new(password, method, TunnelMuxKind::None, true).unwrap(),
        );

        let cli_task = tokio::spawn(async move {
            let raw_quic =
                connect_quic_tunnel_stream(bound_addr, "quic.tunnel.local", cli_tls)
                    .await
                    .unwrap();
            let mut tun_cli =
                client_handshake_tunnel(raw_quic, password, TUNNEL_NET_TCP, method)
                    .await
                    .unwrap();
            tun_cli.write_all(b"ping-over-quic-tunnel").await.unwrap();
            tun_cli.flush().await.unwrap();
            let mut reply = [0u8; 21];
            tun_cli.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong-over-quic-tunnel");
        });

        let (srv_raw_stream, srv_meta) = rx.recv().await.unwrap();
        assert_eq!(srv_meta.network, "quic");
        assert_eq!(srv_meta.sni.as_deref(), Some("quic.tunnel.local"));
        assert_eq!(srv_meta.alpn.as_deref(), Some("h3"));
        assert!(!srv_meta.supports_vision_direct);
        assert!(srv_meta.vision_direct_control.is_none());

        let TunnelAccepted::SingleStream(mut srv_tun) =
            tun_in.accept_tunnel(srv_raw_stream).await.unwrap()
        else {
            panic!("expected SingleStream");
        };
        let mut got = [0u8; 21];
        srv_tun.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping-over-quic-tunnel");
        srv_tun.write_all(b"pong-over-quic-tunnel").await.unwrap();
        srv_tun.flush().await.unwrap();

        cli_task.await.unwrap();

        // Trigger cancellation and verify clean listener task termination
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("quic tunnel listener did not stop upon cancellation")
            .unwrap();
    }

    #[tokio::test]
    async fn test_quic_tunnel_stream_drop_closes_client_endpoint_and_connection() {
        ensure_rustls_crypto_provider();
        let (certs, key) = generate_self_signed_cert(&["quic.drop.local".to_string()]).unwrap();
        let srv_tls = build_server_tls_config(certs.clone(), key, &[]).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(certs[0].clone()).unwrap();
        let mut cli_cfg = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cli_cfg.alpn_protocols = vec![b"h3".to_vec()];

        let cancel = CancellationToken::new();
        let (bound_addr, mut rx, handle) =
            spawn_quic_tunnel_listener("127.0.0.1:0".parse().unwrap(), srv_tls, cancel.clone())
                .unwrap();

        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let quic_crypto = QuicClientConfig::try_from(Arc::new(cli_cfg)).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_crypto)));

        let conn = endpoint
            .connect(bound_addr, "quic.drop.local")
            .unwrap()
            .await
            .unwrap();
        let conn_observer = conn.clone();
        let (send, recv) = conn.open_bi().await.unwrap();
        let mut stream = QuicTunnelStream::with_client_endpoint(send, recv, endpoint, conn);
        stream.write_all(b"hi").await.unwrap();

        let (_srv_s, _) = rx.recv().await.unwrap();
        assert!(conn_observer.close_reason().is_none());

        drop(stream);
        assert!(
            conn_observer.close_reason().is_some(),
            "dropping client QuicTunnelStream must close client quinn::Connection & Endpoint"
        );

        cancel.cancel();
        let _ = handle.await;
    }
}
