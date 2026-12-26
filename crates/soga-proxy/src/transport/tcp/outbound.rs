use std::io;
use std::net::SocketAddr;

use socket2::SockAddr;
use tokio::net::TcpStream;

use super::{TcpSocketOptions, create_tcp_socket};
use crate::BoxStream;

/// Asynchronous `socket2`-backed TCP outbound dialer preserving
/// `IPPROTO_MPTCP = 262`, `TCP_FASTOPEN_CONNECT`, and source IP / interface bindings.
#[derive(Clone, Debug)]
pub struct TcpOutboundDialer {
    opts: TcpSocketOptions,
}

impl Default for TcpOutboundDialer {
    fn default() -> Self {
        Self {
            opts: TcpSocketOptions::client_default(),
        }
    }
}

impl TcpOutboundDialer {
    pub fn new(opts: TcpSocketOptions) -> Self {
        Self { opts }
    }

    #[inline]
    pub fn options(&self) -> &TcpSocketOptions {
        &self.opts
    }

    /// Connects to a resolved `SocketAddr` using `self.opts`.
    pub async fn connect_addr(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        connect_with_options(addr, &self.opts).await
    }

    /// Connects to `addr` and returns a boxed [`BoxStream`].
    pub async fn connect_boxed(&self, addr: SocketAddr) -> io::Result<BoxStream> {
        let stream = self.connect_addr(addr).await?;
        Ok(Box::new(stream))
    }
}

/// Initiates an asynchronous non-blocking TCP connection preserving the underlying `socket2::Socket`
/// file descriptor (required so `IPPROTO_MPTCP = 262` and `TCP_FASTOPEN_CONNECT` survive into Tokio).
pub async fn connect_with_options(
    addr: SocketAddr,
    opts: &TcpSocketOptions,
) -> io::Result<TcpStream> {
    let socket = create_tcp_socket(addr, opts, false)?;

    match socket.connect(&SockAddr::from(addr)) {
        Ok(()) => {}
        Err(err) if is_connect_in_progress(&err) => {}
        Err(err) => return Err(err),
    }

    let std_stream: std::net::TcpStream = socket.into();
    let stream = TcpStream::from_std(std_stream)?;
    stream.writable().await?;

    if let Some(so_err) = stream.take_error()? {
        return Err(so_err);
    }
    let _ = stream.set_nodelay(opts.nodelay);
    Ok(stream)
}

#[inline]
fn is_connect_in_progress(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        return code == libc::EINPROGRESS || code == libc::EALREADY || code == libc::EISCONN;
    }
    false
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::transport::tcp::TcpInboundListener;

    #[tokio::test]
    async fn test_tcp_inbound_and_outbound_mptcp_fallback_roundtrip() {
        let mut listen_opts = TcpSocketOptions::default();
        listen_opts.mptcp = true;
        listen_opts.tfo = true;

        let listener =
            TcpInboundListener::bind("127.0.0.1:0".parse().unwrap(), &listen_opts).unwrap();
        let addr = listener.local_addr();

        let server = tokio::spawn(async move {
            let (mut s, meta) = listener.accept().await.unwrap();
            assert_eq!(meta.network, "tcp");
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            s.write_all(b"pong").await.unwrap();
        });

        let mut dial_opts = TcpSocketOptions::client_default();
        dial_opts.mptcp = true;
        dial_opts.tfo = true;
        let dialer = TcpOutboundDialer::new(dial_opts);

        let mut client = dialer.connect_addr(addr).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");

        server.await.unwrap();
    }
}
