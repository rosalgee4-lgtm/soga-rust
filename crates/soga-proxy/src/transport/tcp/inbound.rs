use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::SockAddr;
use tokio::net::{TcpListener, TcpStream};
use tracing::warn;

use super::{TcpSocketOptions, create_tcp_socket};
use crate::{BoxStream, ConnectionMeta};

/// Default kernel listen backlog.
pub const DEFAULT_TCP_BACKLOG: i32 = 4096;

/// Asynchronous TCP inbound listener supporting `TCP_FASTOPEN`,
/// Linux `IPPROTO_MPTCP = 262` with fallback, `SO_REUSEPORT`, and dual-stack wildcard binding.
#[derive(Debug)]
pub struct TcpInboundListener {
    listener: TcpListener,
    local_addr: SocketAddr,
    nodelay: bool,
}

impl TcpInboundListener {
    /// Binds a single TCP listener on `addr` using `opts`.
    pub fn bind(addr: SocketAddr, opts: &TcpSocketOptions) -> io::Result<Self> {
        let socket = create_tcp_socket(addr, opts, true)?;
        socket.bind(&SockAddr::from(addr))?;
        socket.listen(DEFAULT_TCP_BACKLOG)?;

        let std_listener: std::net::TcpListener = socket.into();
        let listener = TcpListener::from_std(std_listener)?;
        let local_addr = listener.local_addr()?;

        Ok(Self {
            listener,
            local_addr,
            nodelay: opts.nodelay,
        })
    }

    /// Binds dual-stack IPv4 + IPv6 (`IPV6_V6ONLY = true`) listeners when `addr` is a wildcard
    /// address (`0.0.0.0:port` or `[::]:port`), falling back gracefully if IPv6 is disabled on the host.
    pub fn bind_dual_stack(addr: SocketAddr, opts: &TcpSocketOptions) -> io::Result<Vec<Self>> {
        if !addr.ip().is_unspecified() {
            return Ok(vec![Self::bind(addr, opts)?]);
        }

        let port = addr.port();
        let mut listeners = Vec::with_capacity(2);

        let v4_addr = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port);
        let v4_listener = Self::bind(v4_addr, opts)?;
        let bound_port = v4_listener.local_addr().port();
        listeners.push(v4_listener);

        let mut v6_opts = opts.clone();
        v6_opts.ipv6_only = Some(true);
        let v6_addr = SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), bound_port);
        match Self::bind(v6_addr, &v6_opts) {
            Ok(v6_listener) => listeners.push(v6_listener),
            Err(e) => {
                warn!(
                    addr = %v6_addr,
                    error = %e,
                    "IPv6 TCP listener bind failed, continuing with IPv4 listener only"
                );
            }
        }

        Ok(listeners)
    }

    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[inline]
    pub fn inner(&self) -> &TcpListener {
        &self.listener
    }

    /// Accepts an incoming TCP connection and initializes [`ConnectionMeta`].
    pub async fn accept(&self) -> io::Result<(TcpStream, ConnectionMeta)> {
        let (stream, peer_addr) = self.listener.accept().await?;
        let _ = stream.set_nodelay(self.nodelay);
        let mut meta = ConnectionMeta::new(peer_addr, "tcp");
        meta.local_addr = stream.local_addr().ok().or(Some(self.local_addr));
        Ok((stream, meta))
    }

    /// Accepts an incoming TCP connection directly as a [`BoxStream`].
    pub async fn accept_boxed(&self) -> io::Result<(BoxStream, ConnectionMeta)> {
        let (stream, meta) = self.accept().await?;
        Ok((Box::new(stream), meta))
    }
}
