pub mod inbound;
pub mod outbound;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

#[cfg(not(target_os = "linux"))]
use socket2::{Domain, Protocol, Type};
use socket2::{SockAddr, Socket, TcpKeepalive};

pub use inbound::TcpInboundListener;
pub use outbound::TcpOutboundDialer;

/// Linux Multipath TCP protocol number (`IPPROTO_MPTCP = 262 = 0x106`, `v3.1.0` 32-bit `c_int` fix).
///
/// Must NEVER be truncated to `u8` (`262 & 0xFF == 6 == IPPROTO_TCP`).
pub const IPPROTO_MPTCP_NUM: i32 = 262;

/// Linux `TCP_FASTOPEN` listener queue length option (`SOL_TCP = 6`, `TCP_FASTOPEN = 23`).
pub const LINUX_TCP_FASTOPEN: i32 = 23;
/// Linux `TCP_FASTOPEN_CONNECT` client connect option (`SOL_TCP = 6`, `TCP_FASTOPEN_CONNECT = 30`).
pub const LINUX_TCP_FASTOPEN_CONNECT: i32 = 30;
/// Default listener TFO SYN queue depth.
pub const DEFAULT_TFO_QLEN: i32 = 256;

/// Unified TCP socket construction options shared by `tcp/inbound.rs`
/// and `tcp/outbound.rs`.
#[derive(Clone, Debug)]
pub struct TcpSocketOptions {
    pub nodelay: bool,
    pub tfo: bool,
    pub mptcp: bool,
    pub reuse_addr: bool,
    pub reuse_port: bool,
    pub ipv6_only: Option<bool>,
    pub keepalive: Option<Duration>,
    pub bind_ip: Option<IpAddr>,
    pub bind_interface: Option<String>,
    pub fwmark: Option<u32>,
    pub recv_buffer_size: Option<usize>,
    pub send_buffer_size: Option<usize>,
}

impl Default for TcpSocketOptions {
    fn default() -> Self {
        Self {
            nodelay: true,
            tfo: false,
            mptcp: false,
            reuse_addr: true,
            reuse_port: true,
            ipv6_only: None,
            keepalive: Some(Duration::from_secs(60)),
            bind_ip: None,
            bind_interface: None,
            fwmark: None,
            recv_buffer_size: None,
            send_buffer_size: None,
        }
    }
}

impl TcpSocketOptions {
    pub fn client_default() -> Self {
        Self {
            reuse_addr: false,
            reuse_port: false,
            ..Self::default()
        }
    }
}

/// Creates a non-blocking stream [`socket2::Socket`], applying the `soga v3.1.0`
/// 32-bit `IPPROTO_MPTCP = 262 (0x106)` fix on Linux with graceful fallback to `IPPROTO_TCP (6)`
/// when the host kernel lacks `CONFIG_MPTCP` or has `net.mptcp.enabled = 0`.
pub fn create_tcp_socket(target_or_bind: SocketAddr, opts: &TcpSocketOptions, is_listener: bool) -> io::Result<Socket> {
    let socket = create_raw_stream_socket(target_or_bind.is_ipv6(), opts.mptcp)?;
    apply_tcp_sockopts(&socket, target_or_bind.is_ipv6(), opts, is_listener)?;
    Ok(socket)
}

#[cfg(target_os = "linux")]
fn create_raw_stream_socket(is_ipv6: bool, mptcp: bool) -> io::Result<Socket> {
    use std::os::fd::FromRawFd;

    let domain = if is_ipv6 { libc::AF_INET6 } else { libc::AF_INET };
    let ty = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;

    if mptcp {
        // Explicit 32-bit `IPPROTO_MPTCP = 262` (`0x106`) syscall.
        // SAFETY: `libc::socket` takes pure integer parameters and returns either a newly-owned fd >= 0 or -1.
        let fd = unsafe { libc::socket(domain, ty, IPPROTO_MPTCP_NUM) };
        if fd >= 0 {
            // SAFETY: `fd` was just created with `SOCK_CLOEXEC` and is exclusively owned here.
            return Ok(unsafe { Socket::from_raw_fd(fd) });
        }
        // Seamless fallback to standard IPPROTO_TCP (6) if host kernel < 5.6 or MPTCP disabled.
    }

    // SAFETY: `libc::socket` with `IPPROTO_TCP` (6).
    let fd = unsafe { libc::socket(domain, ty, libc::IPPROTO_TCP) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is valid and exclusively owned.
    Ok(unsafe { Socket::from_raw_fd(fd) })
}

#[cfg(not(target_os = "linux"))]
fn create_raw_stream_socket(is_ipv6: bool, mptcp: bool) -> io::Result<Socket> {
    let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    if mptcp {
        // Attempt protocol 262 first in case platform supports MPTCP protocol number, else fall back cleanly to TCP (6).
        if let Ok(sock) = Socket::new(domain, Type::STREAM, Some(Protocol::from(IPPROTO_MPTCP_NUM))) {
            sock.set_nonblocking(true)?;
            return Ok(sock);
        }
    }
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

/// Applies common socket options (`TCP_NODELAY`, `SO_REUSEADDR`, `SO_REUSEPORT`, `IPV6_V6ONLY`,
/// `TCP_FASTOPEN` / `TCP_FASTOPEN_CONNECT`, keepalive, interface/fwmark binding).
pub fn apply_tcp_sockopts(
    socket: &Socket,
    is_ipv6: bool,
    opts: &TcpSocketOptions,
    is_listener: bool,
) -> io::Result<()> {
    let _ = socket.set_tcp_nodelay(opts.nodelay);

    if opts.reuse_addr {
        socket.set_reuse_address(true)?;
    }

    #[cfg(unix)]
    if is_listener && opts.reuse_port {
        let _ = socket.set_reuse_port(true);
    }

    if is_ipv6 && let Some(v6_only) = opts.ipv6_only {
        let _ = socket.set_only_v6(v6_only);
    }

    if let Some(ka_dur) = opts.keepalive {
        let ka = TcpKeepalive::new().with_time(ka_dur);
        let _ = socket.set_tcp_keepalive(&ka);
    }

    if let Some(rcv) = opts.recv_buffer_size {
        let _ = socket.set_recv_buffer_size(rcv);
    }
    if let Some(snd) = opts.send_buffer_size {
        let _ = socket.set_send_buffer_size(snd);
    }

    if opts.tfo {
        apply_tfo_option(socket, is_listener);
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

    // Optional source IP binding for outbound sockets when address family matches.
    if !is_listener && let Some(bind_ip) = opts.bind_ip {
        if bind_ip.is_ipv6() == is_ipv6 && !bind_ip.is_unspecified() {
            let bind_sa = SocketAddr::new(bind_ip, 0);
            socket.bind(&SockAddr::from(bind_sa))?;
        }
    }

    Ok(())
}

#[cfg(unix)]
fn apply_tfo_option(socket: &Socket, is_listener: bool) {
    use std::os::fd::AsRawFd;

    let fd = socket.as_raw_fd();
    #[cfg(target_os = "linux")]
    unsafe {
        if is_listener {
            let qlen: libc::c_int = DEFAULT_TFO_QLEN;
            let _ = libc::setsockopt(
                fd,
                libc::SOL_TCP,
                LINUX_TCP_FASTOPEN,
                (&raw const qlen).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        } else {
            let enable: libc::c_int = 1;
            let _ = libc::setsockopt(
                fd,
                libc::SOL_TCP,
                LINUX_TCP_FASTOPEN_CONNECT,
                (&raw const enable).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    #[cfg(target_os = "macos")]
    unsafe {
        let _ = is_listener;
        let enable: libc::c_int = 1;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_FASTOPEN,
            (&raw const enable).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

#[cfg(not(unix))]
fn apply_tfo_option(_socket: &Socket, _is_listener: bool) {}
