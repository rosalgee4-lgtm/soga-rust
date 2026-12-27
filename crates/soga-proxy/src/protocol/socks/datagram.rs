use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use parking_lot::Mutex;
use tokio::io::AsyncReadExt;
use tokio::net::UdpSocket;
use tokio::sync::Notify;

use crate::protocol::socks::addr::{decode_addr_slice, encode_addr, encoded_addr_len};
use crate::{AsyncDatagram, BoxDatagram, BoxFuture, BoxStream, TargetAddr, canonical_ip};

const MAX_UDP_PACKET_SIZE: usize = 65535;

/// RFC 1928 §7 SOCKS5 UDP Request/Response Header (`[RSV=0x0000, FRAG=0x00, ATYP, DST.ADDR, DST.PORT]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5UdpHeader {
    pub frag: u8,
    pub target: TargetAddr,
}

impl Socks5UdpHeader {
    pub fn new(target: TargetAddr) -> Self {
        Self { frag: 0, target }
    }

    /// Parses `[RSV(2B)=0, FRAG(1B)=0, ATYP, DST.ADDR, DST.PORT, DATA...]`, returning `(header, payload_slice)`.
    pub fn decode(packet: &[u8]) -> Result<(Self, &[u8])> {
        if packet.len() < 7 {
            bail!("socks5 udp datagram too short: {}", packet.len());
        }
        if packet[0] != 0 || packet[1] != 0 {
            bail!(
                "socks5 udp datagram rsv not zero: {:02x}{:02x}",
                packet[0],
                packet[1]
            );
        }
        let frag = packet[2];
        if frag != 0 {
            bail!("socks5 udp fragmentation not supported: frag={frag}");
        }
        let (target, consumed) = decode_addr_slice(&packet[3..])?;
        let header_len = 3 + consumed;
        Ok((Self { frag, target }, &packet[header_len..]))
    }

    /// Encodes `[0x00, 0x00, 0x00, ATYP, DST.ADDR, DST.PORT, PAYLOAD]` into a `BytesMut`.
    pub fn encode(target: &TargetAddr, payload: &[u8]) -> Result<BytesMut> {
        let addr_len = encoded_addr_len(target)?;
        let total = 3 + addr_len + payload.len();
        if total > MAX_UDP_PACKET_SIZE {
            bail!("udp packet too long");
        }
        let mut out = BytesMut::with_capacity(total);
        out.put_u16(0x0000);
        out.put_u8(0x00);
        encode_addr(target, &mut out)?;
        out.put_slice(payload);
        Ok(out)
    }
}

/// Server-side SOCKS5 `UDP ASSOCIATE` datagram session.
///
/// Automatically terminates when the associated TCP control stream disconnects.
pub struct Socks5InboundDatagram {
    udp: Arc<UdpSocket>,
    expected_client_ip: IpAddr,
    client_udp_peer: Mutex<Option<SocketAddr>>,
    closed: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
    _control_task: tokio::task::JoinHandle<()>,
}

impl Socks5InboundDatagram {
    pub fn new(
        udp: Arc<UdpSocket>,
        mut control_stream: BoxStream,
        expected_client_ip: IpAddr,
        declared_client_addr: Option<SocketAddr>,
    ) -> Self {
        let initial_peer = declared_client_addr.filter(|sa| !sa.ip().is_unspecified() && sa.port() != 0);
        let closed = Arc::new(AtomicBool::new(false));
        let close_notify = Arc::new(Notify::new());
        let closed_bg = Arc::clone(&closed);
        let notify_bg = Arc::clone(&close_notify);

        // RFC 1928 §7: A UDP association terminates when the TCP connection that the
        // UDP ASSOCIATE request arrived on terminates.
        let control_task = tokio::spawn(async move {
            let mut probe = [0u8; 64];
            loop {
                match control_stream.read(&mut probe).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            closed_bg.store(true, Ordering::Release);
            notify_bg.notify_waiters();
        });

        Self {
            udp,
            expected_client_ip: canonical_ip(expected_client_ip),
            client_udp_peer: Mutex::new(initial_peer),
            closed,
            close_notify,
            _control_task: control_task,
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }
}

impl Drop for Socks5InboundDatagram {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self._control_task.abort();
    }
}

impl AsyncDatagram for Socks5InboundDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "socks5 udp association closed",
                ));
            }
            let Some(peer) = *self.client_udp_peer.lock() else {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "socks5 udp client peer not yet learned",
                ));
            };
            let frame = Socks5UdpHeader::encode(target, payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            self.udp.send_to(&frame, peer).await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let mut buf = crate::buffer::PooledBuf::acquire_zeroed(65_536);
            loop {
                if self.closed.load(Ordering::Acquire) {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "socks5 tcp control connection closed",
                    ));
                }
                let notified = self.close_notify.notified();
                let (n, src) = tokio::select! {
                    biased;
                    _ = notified => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "socks5 tcp control connection closed",
                        ));
                    }
                    res = self.udp.recv_from(&mut buf) => res?,
                };

                let src_ip = canonical_ip(src.ip());
                if !self.expected_client_ip.is_unspecified() && src_ip != self.expected_client_ip {
                    // RFC 1928 §7: MUST drop any datagram arriving from any source other than the client IP.
                    continue;
                }

                let Ok((hdr, data)) = Socks5UdpHeader::decode(&buf[..n]) else {
                    continue;
                };
                *self.client_udp_peer.lock() = Some(src);
                return Ok((Bytes::copy_from_slice(data), hdr.target));
            }
        })
    }
}

/// Client-side SOCKS5 `UDP ASSOCIATE` datagram session.
pub struct Socks5OutboundDatagram {
    udp: Arc<UdpSocket>,
    relay_addr: SocketAddr,
    initial_wire_prefix: Mutex<Option<Bytes>>,
    closed: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
    _control_task: tokio::task::JoinHandle<()>,
}

impl Socks5OutboundDatagram {
    pub fn new(udp: Arc<UdpSocket>, relay_addr: SocketAddr, mut control_stream: BoxStream) -> Self {
        let closed = Arc::new(AtomicBool::new(false));
        let close_notify = Arc::new(Notify::new());
        let closed_bg = Arc::clone(&closed);
        let notify_bg = Arc::clone(&close_notify);

        let control_task = tokio::spawn(async move {
            let mut probe = [0u8; 64];
            loop {
                match control_stream.read(&mut probe).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            closed_bg.store(true, Ordering::Release);
            notify_bg.notify_waiters();
        });

        Self {
            udp,
            relay_addr,
            initial_wire_prefix: Mutex::new(None),
            closed,
            close_notify,
            _control_task: control_task,
        }
    }

    /// Attaches an outer wire prefix (e.g. Proxy Protocol v2 UDP header) prepended to the first
    /// raw UDP datagram sent to `relay_addr`.
    pub fn with_initial_wire_prefix(self, prefix: Bytes) -> Self {
        *self.initial_wire_prefix.lock() = Some(prefix);
        self
    }

    pub fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }
}

impl Drop for Socks5OutboundDatagram {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self._control_task.abort();
    }
}

impl AsyncDatagram for Socks5OutboundDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "socks5 outbound udp association closed",
                ));
            }
            let frame = Socks5UdpHeader::encode(target, payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let prefix = self.initial_wire_prefix.lock().take();
            if let Some(hdr) = prefix {
                let mut wire = BytesMut::with_capacity(hdr.len() + frame.len());
                wire.extend_from_slice(&hdr);
                wire.extend_from_slice(&frame);
                if let Err(e) = self.udp.send_to(&wire, self.relay_addr).await {
                    let mut g = self.initial_wire_prefix.lock();
                    if g.is_none() {
                        *g = Some(hdr);
                    }
                    return Err(e);
                }
            } else {
                self.udp.send_to(&frame, self.relay_addr).await?;
            }
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let mut buf = crate::buffer::PooledBuf::acquire_zeroed(65_536);
            let expected_relay_ip = canonical_ip(self.relay_addr.ip());
            let expected_relay_port = self.relay_addr.port();
            loop {
                if self.closed.load(Ordering::Acquire) {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "socks5 outbound control connection closed",
                    ));
                }
                let notified = self.close_notify.notified();
                let (n, src) = tokio::select! {
                    biased;
                    _ = notified => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "socks5 outbound control connection closed",
                        ));
                    }
                    res = self.udp.recv_from(&mut buf) => res?,
                };

                if canonical_ip(src.ip()) != expected_relay_ip
                    || src.port() != expected_relay_port
                {
                    // RFC 1928 §7: Ignore datagrams arriving from any source other than the
                    // negotiated SOCKS5 UDP relay server endpoint.
                    continue;
                }

                let Ok((hdr, data)) = Socks5UdpHeader::decode(&buf[..n]) else {
                    continue;
                };
                return Ok((Bytes::copy_from_slice(data), hdr.target));
            }
        })
    }
}

/// Server-side tunnel-encapsulated SOCKS5 UDP datagram session ().
///
/// Validates on every `send_to` and `recv_from` that `(client_ip, uid)` remains active
/// in the shared `UDP_ASSOCIATE` session table; once the client's TCP control stream closes,
/// subsequent packets fail with `"socks5 udp association closed"`.
pub struct Socks5TunnelDatagram {
    inner: BoxDatagram,
    sessions: Arc<DashMap<IpAddr, Vec<u32>>>,
    client_ip: IpAddr,
    uid: u32,
}

impl Socks5TunnelDatagram {
    pub fn new(
        inner: BoxDatagram,
        sessions: Arc<DashMap<IpAddr, Vec<u32>>>,
        client_ip: IpAddr,
        uid: u32,
    ) -> Self {
        Self {
            inner,
            sessions,
            client_ip: canonical_ip(client_ip),
            uid,
        }
    }

    /// Checks whether `(self.client_ip, self.uid)` is still registered in `self.sessions`.
    fn ensure_associated(&self) -> io::Result<()> {
        if let Some(entries) = self.sessions.get(&self.client_ip)
            && entries.contains(&self.uid)
        {
            return Ok(());
        }
        Err(io::Error::other("socks5 udp association closed"))
    }
}

impl AsyncDatagram for Socks5TunnelDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            self.ensure_associated()?;
            self.inner.send_to(payload, target).await
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let (data, target) = self.inner.recv_from().await?;
            self.ensure_associated()?;
            Ok((data, target))
        })
    }
}
