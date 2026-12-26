use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use tokio::net::UdpSocket;
use tracing::warn;

use super::{UdpSocketOptions, bind_udp_socket, recv_from_zero_idle};

/// Zero-idle-buffer inbound UDP listener.
///
/// Holds **0 bytes** of receive buffer while waiting for kernel readiness via
/// [`UdpSocket::readable`], allocating a transient `4096 B` buffer only upon wakeup
/// and reading via `try_recv_from`.
#[derive(Clone, Debug)]
pub struct ZeroIdleUdpListener {
    socket: Arc<UdpSocket>,
    local_addr: SocketAddr,
}

impl ZeroIdleUdpListener {
    /// Binds a single zero-idle-buffer UDP listener on `addr`.
    pub fn bind(addr: SocketAddr, opts: &UdpSocketOptions) -> io::Result<Self> {
        let sock = bind_udp_socket(addr, opts)?;
        let local_addr = sock.local_addr()?;
        Ok(Self {
            socket: Arc::new(sock),
            local_addr,
        })
    }

    /// Binds independent IPv4 `0.0.0.0:port` and IPv6 `[::]:port` (`IPV6_V6ONLY = true`) UDP sockets
    /// when `addr` is unspecified, preventing Linux dual-stack reply source-IP drift.
    pub fn bind_dual_stack(addr: SocketAddr, opts: &UdpSocketOptions) -> io::Result<Vec<Self>> {
        if !addr.ip().is_unspecified() {
            return Ok(vec![Self::bind(addr, opts)?]);
        }

        let port = addr.port();
        let mut out = Vec::with_capacity(2);

        let v4_addr = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port);
        let v4_listener = Self::bind(v4_addr, opts)?;
        let bound_port = v4_listener.local_addr().port();
        out.push(v4_listener);

        let mut v6_opts = opts.clone();
        v6_opts.ipv6_only = Some(true);
        let v6_addr = SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), bound_port);
        match Self::bind(v6_addr, &v6_opts) {
            Ok(v6_listener) => out.push(v6_listener),
            Err(e) => {
                warn!(
                    addr = %v6_addr,
                    error = %e,
                    "IPv6 UDP listener bind failed, continuing with IPv4 UDP listener only"
                );
            }
        }

        Ok(out)
    }

    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[inline]
    pub fn socket(&self) -> &Arc<UdpSocket> {
        &self.socket
    }

    /// Waits for a datagram with 0 bytes allocated while idle, returning `(payload, peer_addr)`.
    #[inline]
    pub async fn recv_datagram(&self) -> io::Result<(Bytes, SocketAddr)> {
        recv_from_zero_idle(&self.socket).await
    }

    /// Sends a reply datagram from this exact bound socket to `peer`.
    #[inline]
    pub async fn send_to(&self, payload: &[u8], peer: SocketAddr) -> io::Result<usize> {
        self.socket.send_to(payload, peer).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_zero_idle_udp_listener_roundtrip() {
        let listener =
            ZeroIdleUdpListener::bind("127.0.0.1:0".parse().unwrap(), &UdpSocketOptions::default())
                .unwrap();
        let server_addr = listener.local_addr();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"zero-idle-hello", server_addr).await.unwrap();

        let (pkt, peer) = listener.recv_datagram().await.unwrap();
        assert_eq!(pkt.as_ref(), b"zero-idle-hello");
        listener.send_to(b"zero-idle-reply", peer).await.unwrap();

        let mut rbuf = [0u8; 32];
        let (n, _) = client.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..n], b"zero-idle-reply");
    }
}
