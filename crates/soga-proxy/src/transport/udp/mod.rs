use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex};

use bytes::Bytes;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::UdpSocket;

use crate::buffer::PooledBuf;
use crate::{AsyncDatagram, BoxFuture, TargetAddr, TargetHost, canonical_ip};

pub mod inbound;
pub use inbound::ZeroIdleUdpListener;

/// On-wakeup pooled receive buffer capacity (`65536 B`) acquired only after `UdpSocket::readable().await` fires.
pub const UDP_WAKEUP_BUF_SIZE: usize = 65_536;

const UDP_SMALL_COPY_THRESHOLD: usize = 4096;

/// Default kernel UDP socket buffer target (`2 MiB`).
pub const DEFAULT_UDP_SOCKET_BUF_BYTES: usize = 2 * 1024 * 1024;

/// Configuration options for binding inbound or outbound UDP sockets.
#[derive(Clone, Debug)]
pub struct UdpSocketOptions {
    pub reuse_addr: bool,
    pub reuse_port: bool,
    pub ipv6_only: Option<bool>,
    pub bind_ip: Option<IpAddr>,
    pub bind_interface: Option<String>,
    pub fwmark: Option<u32>,
    pub recv_buffer_size: Option<usize>,
    pub send_buffer_size: Option<usize>,
}

impl Default for UdpSocketOptions {
    fn default() -> Self {
        Self {
            reuse_addr: true,
            reuse_port: true,
            ipv6_only: None,
            bind_ip: None,
            bind_interface: None,
            fwmark: None,
            recv_buffer_size: Some(DEFAULT_UDP_SOCKET_BUF_BYTES),
            send_buffer_size: Some(DEFAULT_UDP_SOCKET_BUF_BYTES),
        }
    }
}

impl UdpSocketOptions {
    pub fn client_default() -> Self {
        Self {
            reuse_addr: false,
            reuse_port: false,
            ..Self::default()
        }
    }
}

/// Binds a non-blocking [`tokio::net::UdpSocket`] with `socket2` options.
pub fn bind_udp_socket(addr: SocketAddr, opts: &UdpSocketOptions) -> io::Result<UdpSocket> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;

    if opts.reuse_addr {
        socket.set_reuse_address(true)?;
    }

    #[cfg(unix)]
    if opts.reuse_port {
        let _ = socket.set_reuse_port(true);
    }

    if addr.is_ipv6() && let Some(v6_only) = opts.ipv6_only {
        let _ = socket.set_only_v6(v6_only);
    }

    if let Some(rcv) = opts.recv_buffer_size {
        let _ = socket.set_recv_buffer_size(rcv);
    }
    if let Some(snd) = opts.send_buffer_size {
        let _ = socket.set_send_buffer_size(snd);
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(ref iface) = opts.bind_interface
            && !iface.is_empty()
        {
            let _ = socket.bind_device(Some(iface.as_bytes()));
        }
        if let Some(mark) = opts.fwmark {
            let _ = socket.set_mark(mark);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (&opts.bind_interface, opts.fwmark);
    }

    socket.bind(&SockAddr::from(addr))?;
    let std_sock: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_sock)
}

/// Receives a single UDP datagram (up to full 65,535-byte UDP payload) while holding **0 bytes**
/// of buffer memory across idle `.await` points.
///
/// Waits on `socket.readable().await`, then acquires a thread-local `64 KiB` [`PooledBuf`] with
/// zero memset (`try_recv_buf_from`), copying out the exact received slice so the `64 KiB` buffer
/// returns immediately to the thread-local pool.
pub async fn recv_from_zero_idle(socket: &UdpSocket) -> io::Result<(Bytes, SocketAddr)> {
    loop {
        socket.readable().await?;
        let mut pooled = PooledBuf::acquire(UDP_WAKEUP_BUF_SIZE);
        match socket.try_recv_buf_from(&mut *pooled) {
            Ok((n, peer)) => {
                let payload = if n <= UDP_SMALL_COPY_THRESHOLD {
                    Bytes::copy_from_slice(&pooled[..n])
                } else {
                    Bytes::copy_from_slice(&pooled[..n])
                };
                return Ok((payload, peer));
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                drop(pooled);
                continue;
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {
                drop(pooled);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Direct outbound UDP [`AsyncDatagram`] socket matching the specification / / /:
/// - Holds a single [`tokio::net::UdpSocket`] (dual-stack `[::]:0` with `ipv6_only = false` when unbound,
///   falling back to `0.0.0.0:0` if IPv6 is unavailable).
/// - Canonicalizes IPv4-mapped IPv6 source addresses (`::ffff:a.b.c.d`) back to `IpAddr::V4` on recv.
/// - Tracks the socket/last-peer address behind `std::sync::Mutex<SocketAddr>` read with `.lock().unwrap()`.
/// - Uses `tokio::net::UdpSocket::send_to` with `ToSocketAddrs` resolution.
#[derive(Debug)]
pub struct DirectUdpDatagram {
    socket: Arc<UdpSocket>,
    local_addr: StdMutex<SocketAddr>,
    is_dual_stack_v6: bool,
}

impl DirectUdpDatagram {
    /// Binds a single outbound UDP datagram socket honoring optional `opts.bind_ip`.
    pub fn bind(opts: &UdpSocketOptions) -> io::Result<Self> {
        if let Some(bind_ip) = opts.bind_ip
            && !bind_ip.is_unspecified()
        {
            let sock = bind_udp_socket(SocketAddr::new(bind_ip, 0), opts)?;
            let local = sock.local_addr()?;
            return Ok(Self {
                socket: Arc::new(sock),
                local_addr: StdMutex::new(SocketAddr::new(canonical_ip(local.ip()), local.port())),
                is_dual_stack_v6: false,
            });
        }

        // Prefer a single dual-stack IPv6 socket (`[::]:0`, `IPV6_V6ONLY = false`) so one socket
        // carries both IPv4 (via v4-mapped addresses) and IPv6 traffic.
        let mut v6_opts = opts.clone();
        v6_opts.ipv6_only = Some(false);
        if let Ok(sock) = bind_udp_socket(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0), &v6_opts)
        {
            let local = sock.local_addr()?;
            let dual = !socket2::SockRef::from(&sock).only_v6().unwrap_or(true);
            return Ok(Self {
                socket: Arc::new(sock),
                local_addr: StdMutex::new(SocketAddr::new(canonical_ip(local.ip()), local.port())),
                is_dual_stack_v6: dual,
            });
        }

        let sock = bind_udp_socket(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0), opts)?;
        let local = sock.local_addr()?;
        Ok(Self {
            socket: Arc::new(sock),
            local_addr: StdMutex::new(local),
            is_dual_stack_v6: false,
        })
    }

    /// Reads the cached `SocketAddr` behind `std::sync::Mutex` with `.lock().unwrap()`.
    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        *self.local_addr.lock().unwrap()
    }
}

impl AsyncDatagram for DirectUdpDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            match &target.host {
                TargetHost::Ip(ip) => {
                    let dest_ip = match (self.is_dual_stack_v6, ip) {
                        (true, IpAddr::V4(v4)) => IpAddr::V6(v4.to_ipv6_mapped()),
                        _ => *ip,
                    };
                    self.socket
                        .send_to(payload, SocketAddr::new(dest_ip, target.port))
                        .await
                }
                TargetHost::Domain(domain) => {
                    if self.is_dual_stack_v6 {
                        let resolved = tokio::net::lookup_host((domain.as_str(), target.port))
                            .await?
                            .next()
                            .ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "no addresses to send data to",
                                )
                            })?;
                        let mapped = match resolved {
                            SocketAddr::V4(v4) => {
                                SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
                            }
                            v6 => v6,
                        };
                        self.socket.send_to(payload, mapped).await
                    } else {
                        self.socket
                            .send_to(payload, (domain.as_str(), target.port))
                            .await
                    }
                }
            }
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let (bytes, addr) = recv_from_zero_idle(&self.socket).await?;
            // Canonicalize IPv4-mapped IPv6 source addresses back to IPv4.
            let canon = SocketAddr::new(canonical_ip(addr.ip()), addr.port());
            Ok((bytes, TargetAddr::from(canon)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_direct_udp_single_socket_v4_mapped_canonicalization() {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();

        let dgram = DirectUdpDatagram::bind(&UdpSocketOptions::client_default()).unwrap();
        let local = dgram.local_addr();
        assert_ne!(local.port(), 0);

        let target = TargetAddr::from(srv_addr);
        dgram.send_to(b"ping-direct", &target).await.unwrap();

        let mut buf = [0u8; 64];
        let (n, peer) = srv.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping-direct");
        srv.send_to(b"pong-direct", peer).await.unwrap();

        let (reply, from) = dgram.recv_from().await.unwrap();
        assert_eq!(&reply[..], b"pong-direct");
        // Must always be canonical IPv4, never `::ffff:127.0.0.1`.
        assert_eq!(from.host, TargetHost::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(from.port, srv_addr.port());
    }

    #[tokio::test]
    async fn test_recv_from_zero_idle_large_udp_datagram_no_truncation() {
        let mut opts = UdpSocketOptions::client_default();
        opts.recv_buffer_size = Some(2 * 1024 * 1024);
        opts.send_buffer_size = Some(2 * 1024 * 1024);

        let rx_sock = bind_udp_socket("127.0.0.1:0".parse().unwrap(), &opts).unwrap();
        let tx_sock = bind_udp_socket("127.0.0.1:0".parse().unwrap(), &opts).unwrap();
        let dst = rx_sock.local_addr().unwrap();

        // macOS default net.inet.udp.maxdgram is 9216..65507 depending on sysctl; test 9000B (> 4096B!)
        // unambiguously, and also test 65,000B whenever the OS kernel allows sending it!
        let large_9k: Vec<u8> = (0..9_000usize).map(|i| (i % 251) as u8).collect();
        tx_sock.send_to(&large_9k, dst).await.unwrap();
        let (got_9k, peer) = recv_from_zero_idle(&rx_sock).await.unwrap();
        assert_eq!(peer.port(), tx_sock.local_addr().unwrap().port());
        assert_eq!(got_9k.len(), 9_000);
        assert_eq!(got_9k.as_ref(), large_9k.as_slice());

        let jumbo_65k: Vec<u8> = (0..65_000usize).map(|i| (i % 253) as u8).collect();
        if tx_sock.send_to(&jumbo_65k, dst).await.is_ok() {
            let (got_65k, _) = recv_from_zero_idle(&rx_sock).await.unwrap();
            assert_eq!(got_65k.len(), 65_000);
            assert_eq!(got_65k.as_ref(), jumbo_65k.as_slice());
        }
    }
}
