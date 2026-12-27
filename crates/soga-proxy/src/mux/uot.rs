use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Result, bail};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::buffer::PooledBuf;
use crate::{AsyncDatagram, BoxDatagram, BoxFuture, BoxStream, TargetAddr, TargetHost};

/// Magic destination domain indicating Sing-box UDP-over-TCP v1.
pub const UOT_V1_MAGIC_DOMAIN: &str = "sp.udp-over-tcp.arpa";

/// Magic destination domain indicating Sing-box UDP-over-TCP v2.
pub const UOT_V2_MAGIC_DOMAIN: &str = "sp.v2.udp-over-tcp.arpa";

/// Maximum UDP payload size framed over a UoT TCP stream (`65535 B`).
pub const MAX_UOT_DATAGRAM_LEN: usize = u16::MAX as usize;

/// Sing `AddrParser` address type byte for IPv4 (`[0x00][4B IPv4][2B BE Port]`).
pub const UOT_ATYP_IPV4: u8 = 0x00;
/// Sing `AddrParser` address type byte for IPv6 (`[0x01][16B IPv6][2B BE Port]`).
pub const UOT_ATYP_IPV6: u8 = 0x01;
/// Sing `AddrParser` address type byte for Domain (`[0x02][1B Len][Domain][2B BE Port]`).
pub const UOT_ATYP_DOMAIN: u8 = 0x02;

const UOT_READ_BUF_CAP: usize = 16 * 1024;

/// Sing-box UDP-over-TCP protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UotVersion {
    /// `sp.udp-over-tcp.arpa`: no stream handshake header; every packet carries `[UotAddr][Len: u16 BE][Payload]`.
    V1,
    /// `sp.v2.udp-over-tcp.arpa`: starts with `[isConnect: u8][SOCKS5Addr]`.
    V2,
}

/// Checks whether `target` matches either `sp.udp-over-tcp.arpa` (v1) or `sp.v2.udp-over-tcp.arpa` (v2).
pub fn detect_uot_destination(target: &TargetAddr) -> Option<UotVersion> {
    let TargetHost::Domain(domain) = &target.host else {
        return None;
    };
    if domain.eq_ignore_ascii_case(UOT_V1_MAGIC_DOMAIN) {
        Some(UotVersion::V1)
    } else if domain.eq_ignore_ascii_case(UOT_V2_MAGIC_DOMAIN) {
        Some(UotVersion::V2)
    } else {
        None
    }
}

/// Returns the encoded Sing `AddrParser` wire length for `target`.
pub fn encoded_uot_addr_len(target: &TargetAddr) -> Result<usize> {
    match &target.host {
        TargetHost::Ip(IpAddr::V4(_)) => Ok(1 + 4 + 2),
        TargetHost::Ip(IpAddr::V6(_)) => Ok(1 + 16 + 2),
        TargetHost::Domain(domain) => {
            if domain.len() > u8::MAX as usize {
                bail!("UoT domain too long: {} bytes", domain.len());
            }
            Ok(1 + 1 + domain.len() + 2)
        }
    }
}

/// Encodes `target` using Sing-box UoT `AddrParser` format (`0x00` IPv4, `0x01` IPv6, `0x02` Domain).
pub fn encode_uot_addr(target: &TargetAddr, out: &mut BytesMut) -> Result<()> {
    match &target.host {
        TargetHost::Ip(IpAddr::V4(v4)) => {
            out.reserve(7);
            out.put_u8(UOT_ATYP_IPV4);
            out.put_slice(&v4.octets());
            out.put_u16(target.port);
        }
        TargetHost::Ip(IpAddr::V6(v6)) => {
            out.reserve(19);
            out.put_u8(UOT_ATYP_IPV6);
            out.put_slice(&v6.octets());
            out.put_u16(target.port);
        }
        TargetHost::Domain(domain) => {
            if domain.len() > u8::MAX as usize {
                bail!("UoT domain too long: {} bytes", domain.len());
            }
            out.reserve(4 + domain.len());
            out.put_u8(UOT_ATYP_DOMAIN);
            out.put_u8(domain.len() as u8);
            out.put_slice(domain.as_bytes());
            out.put_u16(target.port);
        }
    }
    Ok(())
}

/// Attempts to decode a Sing `AddrParser` address from `buf` without consuming bytes on partial data.
///
/// Returns:
/// - `Ok(Some((addr, consumed_len)))` when the complete address is present;
/// - `Ok(None)` when more bytes are needed;
/// - `Err(InvalidData)` on an invalid address type or invalid UTF-8 domain.
pub fn decode_uot_addr_slice(buf: &[u8]) -> io::Result<Option<(TargetAddr, usize)>> {
    if buf.is_empty() {
        return Ok(None);
    }
    match buf[0] {
        UOT_ATYP_IPV4 => {
            if buf.len() < 7 {
                return Ok(None);
            }
            let ip = IpAddr::V4(Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]));
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok(Some((TargetAddr::new(ip, port), 7)))
        }
        UOT_ATYP_IPV6 => {
            if buf.len() < 19 {
                return Ok(None);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok(Some((TargetAddr::new(ip, port), 19)))
        }
        UOT_ATYP_DOMAIN => {
            if buf.len() < 2 {
                return Ok(None);
            }
            let dlen = buf[1] as usize;
            let total_len = 2 + dlen + 2;
            if buf.len() < total_len {
                return Ok(None);
            }
            let port = u16::from_be_bytes([buf[2 + dlen], buf[2 + dlen + 1]]);
            if dlen == 0 {
                return Ok(Some((
                    TargetAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                    total_len,
                )));
            }
            let domain = std::str::from_utf8(&buf[2..2 + dlen])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Ok(Some((TargetAddr::new(domain, port), total_len)))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown uot address type 0x{other:02x}"),
        )),
    }
}

/// Asynchronously reads one Sing `AddrParser` address (`0x00` IPv4, `0x01` IPv6, `0x02` Domain) from `reader`.
pub async fn read_uot_addr<R: AsyncRead + Unpin + ?Sized>(reader: &mut R) -> io::Result<TargetAddr> {
    let atyp = reader.read_u8().await?;
    match atyp {
        UOT_ATYP_IPV4 => {
            let mut rest = [0u8; 6];
            reader.read_exact(&mut rest).await?;
            let ip = IpAddr::V4(Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]));
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok(TargetAddr::new(ip, port))
        }
        UOT_ATYP_IPV6 => {
            let mut rest = [0u8; 18];
            reader.read_exact(&mut rest).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok(TargetAddr::new(ip, port))
        }
        UOT_ATYP_DOMAIN => {
            let dlen = reader.read_u8().await? as usize;
            let mut buf = vec![0u8; dlen + 2];
            reader.read_exact(&mut buf).await?;
            let port = u16::from_be_bytes([buf[dlen], buf[dlen + 1]]);
            if dlen == 0 {
                return Ok(TargetAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
            }
            let domain = std::str::from_utf8(&buf[..dlen])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Ok(TargetAddr::new(domain, port))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown uot address type 0x{other:02x}"),
        )),
    }
}

/// Non-destructively checks whether `buf` holds a complete UoT datagram frame.
///
/// Returns `Ok(Some((target, payload_offset, total_frame_len)))` ONLY when the entire header and
/// all `pkt_len` payload bytes are buffered in `buf`, making `recv_from` 100% cancel-safe under `tokio::select!`.
pub(crate) fn try_parse_uot_frame(
    buf: &[u8],
    connected_target: Option<&TargetAddr>,
) -> io::Result<Option<(TargetAddr, usize, usize)>> {
    let (target, addr_len) = match connected_target {
        Some(fixed) => (fixed.clone(), 0usize),
        None => match decode_uot_addr_slice(buf)? {
            Some(parsed) => parsed,
            None => return Ok(None),
        },
    };
    if buf.len() < addr_len + 2 {
        return Ok(None);
    }
    let pkt_len = u16::from_be_bytes([buf[addr_len], buf[addr_len + 1]]) as usize;
    let payload_off = addr_len + 2;
    let total_len = payload_off + pkt_len;
    if buf.len() < total_len {
        return Ok(None);
    }
    Ok(Some((target, payload_off, total_len)))
}

/// UoT v2 initial stream handshake header (`[is_connect: u8][SOCKS5TargetAddr]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UotV2Request {
    pub is_connect: bool,
    pub destination: TargetAddr,
}

impl UotV2Request {
    pub fn encode(&self, out: &mut BytesMut) -> Result<()> {
        out.put_u8(u8::from(self.is_connect));
        self.destination.encode_socks5(out)
    }

    pub async fn read_from<R: AsyncRead + Unpin + ?Sized>(reader: &mut R) -> io::Result<Self> {
        let is_connect_byte = reader.read_u8().await?;
        let destination = TargetAddr::read_socks5(reader).await?;
        Ok(Self {
            is_connect: is_connect_byte != 0,
            destination,
        })
    }

    async fn read_from_buf<R: AsyncRead + Unpin + ?Sized>(
        rbuf: &mut BytesMut,
        reader: &mut R,
    ) -> io::Result<Self> {
        loop {
            if rbuf.len() >= 2 {
                let addr_buf = &rbuf[1..];
                let maybe_addr_len = match addr_buf[0] {
                    0x01 => Some(7usize),
                    0x03 => {
                        if addr_buf.len() >= 2 {
                            Some(2 + usize::from(addr_buf[1]) + 2)
                        } else {
                            None
                        }
                    }
                    0x04 => Some(19usize),
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unknown socks5 address type {other}"),
                        ));
                    }
                };
                if let Some(addr_len) = maybe_addr_len
                    && addr_buf.len() >= addr_len
                {
                    let (destination, consumed) =
                        TargetAddr::decode_socks5_slice(&addr_buf[..addr_len])
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    let is_connect = rbuf[0] != 0;
                    rbuf.advance(1 + consumed);
                    return Ok(Self {
                        is_connect,
                        destination,
                    });
                }
            }
            rbuf.reserve(64);
            let n = reader.read_buf(rbuf).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "early eof reading UoT v2 request header",
                ));
            }
        }
    }
}

struct UotReaderState {
    rd: ReadHalf<BoxStream>,
    rbuf: BytesMut,
}

/// Bidirectional [`AsyncDatagram`] adapter framing UDP packets over a stream.
///
/// Splits the underlying [`BoxStream`] into independently locked read and write halves, using a
/// persistent cancel-safe [`BytesMut`] buffer on the receive path and thread-local [`PooledBuf`]
/// on the transmit path.
pub struct UotDatagram {
    reader: Mutex<UotReaderState>,
    writer: Mutex<WriteHalf<BoxStream>>,
    /// Present only in UoT v2 `isConnect == 1` single-target connected mode (`[Len: u16 BE][Payload]`).
    connected_target: Option<TargetAddr>,
}

impl UotDatagram {
    /// Wraps `stream` in a `UotDatagram`. When `connected_target` is `Some(addr)`, frames omit per-packet addresses.
    pub fn new(stream: BoxStream, connected_target: Option<TargetAddr>) -> Self {
        Self::with_read_buf(
            stream,
            connected_target,
            BytesMut::with_capacity(UOT_READ_BUF_CAP),
        )
    }

    fn with_read_buf(
        stream: BoxStream,
        connected_target: Option<TargetAddr>,
        rbuf: BytesMut,
    ) -> Self {
        let (rd, wr) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(UotReaderState { rd, rbuf }),
            writer: Mutex::new(wr),
            connected_target,
        }
    }

    #[inline]
    pub fn connected_target(&self) -> Option<&TargetAddr> {
        self.connected_target.as_ref()
    }
}

impl AsyncDatagram for UotDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if payload.len() > MAX_UOT_DATAGRAM_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("UoT datagram too long: {}", payload.len()),
                ));
            }

            let mut frame = PooledBuf::acquire(payload.len() + 32);
            if self.connected_target.is_none() {
                encode_uot_addr(target, &mut frame)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            }
            frame.put_u16(payload.len() as u16);
            frame.put_slice(payload);

            let mut wr = self.writer.lock().await;
            wr.write_all(&frame).await?;
            wr.flush().await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let mut state = self.reader.lock().await;
            let UotReaderState { rd, rbuf } = &mut *state;
            loop {
                if let Some((target, payload_off, total_len)) =
                    try_parse_uot_frame(rbuf, self.connected_target.as_ref())?
                {
                    let mut frame = rbuf.split_to(total_len);
                    frame.advance(payload_off);
                    return Ok((frame.freeze(), target));
                }
                rbuf.reserve(4096);
                let n = rd.read_buf(rbuf).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "UoT stream closed by peer",
                    ));
                }
            }
        })
    }
}

/// Accepts an inbound Sing-box UoT v1 or v2 TCP stream,
/// reading the v2 request header into a persistent [`BytesMut`] if `version == UotVersion::V2`
/// and returning `(BoxDatagram, initial_target)`.
pub async fn accept_uot_stream(
    mut stream: BoxStream,
    version: UotVersion,
) -> io::Result<(BoxDatagram, Option<TargetAddr>)> {
    match version {
        UotVersion::V1 => Ok((Box::new(UotDatagram::new(stream, None)), None)),
        UotVersion::V2 => {
            let mut rbuf = BytesMut::with_capacity(UOT_READ_BUF_CAP);
            let req = UotV2Request::read_from_buf(&mut rbuf, &mut stream).await?;
            let connected = if req.is_connect {
                Some(req.destination.clone())
            } else {
                None
            };
            Ok((
                Box::new(UotDatagram::with_read_buf(stream, connected, rbuf)),
                Some(req.destination),
            ))
        }
    }
}

/// Wraps an outbound TCP proxy stream (already dialed to `sp.udp-over-tcp.arpa`) as a UoT v1 [`BoxDatagram`].
pub fn connect_uot_v1(stream: BoxStream) -> BoxDatagram {
    Box::new(UotDatagram::new(stream, None))
}

/// Sends the UoT v2 request header over `stream` (already dialed to `sp.v2.udp-over-tcp.arpa`)
/// and returns a [`BoxDatagram`].
///
/// If `connect_target` is `Some(dest)`, negotiates `isConnect = 1` single-target framing;
/// if `None`, negotiates `isConnect = 0` multi-target framing.
pub async fn connect_uot_v2(
    mut stream: BoxStream,
    connect_target: Option<TargetAddr>,
) -> io::Result<BoxDatagram> {
    let (is_connect, header_dest) = match &connect_target {
        Some(dest) => (true, dest.clone()),
        None => (false, TargetAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
    };
    let req = UotV2Request {
        is_connect,
        destination: header_dest,
    };
    let mut buf = PooledBuf::acquire(64);
    req.encode(&mut buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    stream.write_all(&buf).await?;
    stream.flush().await?;

    Ok(Box::new(UotDatagram::new(stream, connect_target)))
}

/// Bidirectional datagram pump relaying packets between an inbound `client_uot` stream
/// and an outbound `remote_udp` [`AsyncDatagram`].
pub async fn serve_uot_stream(client_uot: BoxDatagram, remote_udp: BoxDatagram) -> io::Result<()> {
    let uplink = async {
        loop {
            let (payload, target) = client_uot.recv_from().await?;
            remote_udp.send_to(&payload, &target).await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), io::Error>(())
    };

    let downlink = async {
        loop {
            let (payload, source) = remote_udp.recv_from().await?;
            client_uot.send_to(&payload, &source).await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), io::Error>(())
    };

    tokio::select! {
        res = uplink => match res {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(()),
            other => other,
        },
        res = downlink => res,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn test_sing_uot_addr_parser_atyp_bytes() {
        // 0x00 = IPv4, 0x01 = IPv6, 0x02 = Domain
        let v4 = TargetAddr::new("8.8.8.8", 53);
        let mut b4 = BytesMut::new();
        encode_uot_addr(&v4, &mut b4).unwrap();
        assert_eq!(&b4[..], &[0x00, 8, 8, 8, 8, 0x00, 53]);
        assert_eq!(decode_uot_addr_slice(&b4).unwrap(), Some((v4, 7)));

        let v6 = TargetAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 853);
        let mut b6 = BytesMut::new();
        encode_uot_addr(&v6, &mut b6).unwrap();
        assert_eq!(b6[0], 0x01);
        assert_eq!(b6.len(), 19);
        assert_eq!(&b6[17..19], &853u16.to_be_bytes());
        assert_eq!(decode_uot_addr_slice(&b6).unwrap(), Some((v6, 19)));

        let dom = TargetAddr::new("dns.google", 53);
        let mut bd = BytesMut::new();
        encode_uot_addr(&dom, &mut bd).unwrap();
        assert_eq!(bd[0], 0x02);
        assert_eq!(bd[1], 10);
        assert_eq!(&bd[2..12], b"dns.google");
        assert_eq!(&bd[12..14], &53u16.to_be_bytes());
        assert_eq!(decode_uot_addr_slice(&bd).unwrap(), Some((dom, 14)));
    }

    #[tokio::test]
    async fn test_uot_v1_and_v2_connected_and_multitarget_roundtrip() {
        assert_eq!(
            detect_uot_destination(&TargetAddr::new("sp.udp-over-tcp.arpa", 0)),
            Some(UotVersion::V1)
        );
        assert_eq!(
            detect_uot_destination(&TargetAddr::new("sp.v2.udp-over-tcp.arpa", 0)),
            Some(UotVersion::V2)
        );

        // 1. UoT v1 multi-target roundtrip (IPv4 + Domain + IPv6)
        let (c1, s1) = tokio::io::duplex(4096);
        let cli_v1 = connect_uot_v1(Box::new(c1));
        let (srv_v1, init_t1) = accept_uot_stream(Box::new(s1), UotVersion::V1)
            .await
            .unwrap();
        assert!(init_t1.is_none());

        let dns_target = TargetAddr::new("8.8.8.8", 53);
        let ntp_target = TargetAddr::new("ntp.aliyun.com", 123);
        let v6_target = TargetAddr::new(IpAddr::V6("2001:4860:4860::8888".parse().unwrap()), 53);
        cli_v1.send_to(b"dns-query", &dns_target).await.unwrap();
        cli_v1.send_to(b"ntp-query", &ntp_target).await.unwrap();
        cli_v1.send_to(b"v6-query", &v6_target).await.unwrap();

        let (p1, t1) = srv_v1.recv_from().await.unwrap();
        assert_eq!(p1.as_ref(), b"dns-query");
        assert_eq!(t1, dns_target);

        let (p2, t2) = srv_v1.recv_from().await.unwrap();
        assert_eq!(p2.as_ref(), b"ntp-query");
        assert_eq!(t2, ntp_target);

        let (p3, t3) = srv_v1.recv_from().await.unwrap();
        assert_eq!(p3.as_ref(), b"v6-query");
        assert_eq!(t3, v6_target);

        // 2. UoT v2 connected single-target roundtrip (address omitted per packet)
        let (c2, s2) = tokio::io::duplex(4096);
        let fixed_dest = TargetAddr::new("1.1.1.1", 53);
        let (cli_v2_res, srv_v2_res) = tokio::join!(
            connect_uot_v2(Box::new(c2), Some(fixed_dest.clone())),
            accept_uot_stream(Box::new(s2), UotVersion::V2),
        );
        let cli_v2 = cli_v2_res.unwrap();
        let (srv_v2, init_t2) = srv_v2_res.unwrap();
        assert_eq!(init_t2, Some(fixed_dest.clone()));

        cli_v2.send_to(b"v2-fast-pkt", &fixed_dest).await.unwrap();
        let (rp, rt) = srv_v2.recv_from().await.unwrap();
        assert_eq!(rp.as_ref(), b"v2-fast-pkt");
        assert_eq!(rt, fixed_dest);
    }

    #[tokio::test]
    async fn test_uot_datagram_recv_from_cancel_safety_under_select() {
        let (mut raw_writer, raw_reader) = tokio::io::duplex(4096);
        let dgram = UotDatagram::new(Box::new(raw_reader), None);

        let target = TargetAddr::new("example.org", 5353);
        let payload = b"cancel-safe-payload-bytes-0123456789";
        let mut wire = BytesMut::new();
        encode_uot_addr(&target, &mut wire).unwrap();
        wire.put_u16(payload.len() as u16);
        wire.put_slice(payload);

        // Trickle partial header + length + partial payload across multiple cancellations!
        // Cut 1: write only 5 bytes of the domain address, cancel `recv_from`
        raw_writer.write_all(&wire[..5]).await.unwrap();
        tokio::select! {
            _ = dgram.recv_from() => panic!("must not complete on partial address"),
            _ = tokio::time::sleep(Duration::from_millis(10)) => {}
        }

        // Cut 2: write through the 2-byte length header + first 8 bytes of payload, then cancel again!
        // Previously `rbuf.consume(2)` before reading payload caused permanent stream desync here.
        let cut2 = 1 + 1 + "example.org".len() + 2 + 2 + 8;
        raw_writer.write_all(&wire[5..cut2]).await.unwrap();
        tokio::select! {
            _ = dgram.recv_from() => panic!("must not complete on partial payload"),
            _ = tokio::time::sleep(Duration::from_millis(10)) => {}
        }

        // Cut 3: write the remainder of frame 1 + frame 2 back-to-back
        let target2 = TargetAddr::new("1.1.1.1", 53);
        let mut wire2 = BytesMut::new();
        encode_uot_addr(&target2, &mut wire2).unwrap();
        wire2.put_u16(4);
        wire2.put_slice(b"next");

        raw_writer.write_all(&wire[cut2..]).await.unwrap();
        raw_writer.write_all(&wire2).await.unwrap();

        let (got1, dst1) = dgram.recv_from().await.unwrap();
        assert_eq!(dst1, target);
        assert_eq!(&got1[..], payload);

        let (got2, dst2) = dgram.recv_from().await.unwrap();
        assert_eq!(dst2, target2);
        assert_eq!(&got2[..], b"next");
    }

    #[tokio::test]
    async fn test_uot_v2_request_socks5_atyp_and_per_packet_uot_atyp_wire_bytes() {
        // 1. Verify UotV2Request encodes standard SOCKS5 ATYP bytes (1 = IPv4, 3 = Domain, 4 = IPv6)
        let req_v4 = UotV2Request {
            is_connect: true,
            destination: TargetAddr::new("8.8.4.4", 53),
        };
        let mut b_v4 = BytesMut::new();
        req_v4.encode(&mut b_v4).unwrap();
        assert_eq!(&b_v4[..], &[0x01, 0x01, 8, 8, 4, 4, 0x00, 53]);
        assert_eq!(UotV2Request::read_from(&mut &b_v4[..]).await.unwrap(), req_v4);

        let req_dom = UotV2Request {
            is_connect: true,
            destination: TargetAddr::new("dns.google", 853),
        };
        let mut b_dom = BytesMut::new();
        req_dom.encode(&mut b_dom).unwrap();
        assert_eq!(b_dom[0], 0x01);
        assert_eq!(b_dom[1], 0x03);
        assert_eq!(b_dom[2], 10);
        assert_eq!(&b_dom[3..13], b"dns.google");
        assert_eq!(&b_dom[13..15], &853u16.to_be_bytes());
        assert_eq!(UotV2Request::read_from(&mut &b_dom[..]).await.unwrap(), req_dom);

        let req_v6 = UotV2Request {
            is_connect: true,
            destination: TargetAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5353),
        };
        let mut b_v6 = BytesMut::new();
        req_v6.encode(&mut b_v6).unwrap();
        assert_eq!(b_v6[0], 0x01);
        assert_eq!(b_v6[1], 0x04);
        assert_eq!(b_v6.len(), 20);
        assert_eq!(&b_v6[18..20], &5353u16.to_be_bytes());
        assert_eq!(UotV2Request::read_from(&mut &b_v6[..]).await.unwrap(), req_v6);

        // 2. Verify UoT v2 non-connect stream writes SOCKS5 preface `[0x00, 0x01, 0,0,0,0, 0,0]`
        //    while subsequent datagrams carry Sing AddrParser ATYPs (`0x00` IPv4, `0x01` IPv6, `0x02` Domain).
        let (cli_io, mut raw_srv) = tokio::io::duplex(4096);
        let cli_v2 = connect_uot_v2(Box::new(cli_io), None).await.unwrap();

        let dst_v4 = TargetAddr::new("1.1.1.1", 53);
        let dst_v6 = TargetAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53);
        let dst_dom = TargetAddr::new("one.one.one.one", 53);
        cli_v2.send_to(b"p4", &dst_v4).await.unwrap();
        cli_v2.send_to(b"p6", &dst_v6).await.unwrap();
        cli_v2.send_to(b"pd", &dst_dom).await.unwrap();

        let mut preface = [0u8; 8];
        raw_srv.read_exact(&mut preface).await.unwrap();
        assert_eq!(preface, [0x00, 0x01, 0, 0, 0, 0, 0, 0]);

        let mut wire_rest = Vec::new();
        drop(cli_v2);
        raw_srv.read_to_end(&mut wire_rest).await.unwrap();

        // Packet 1: UoT IPv4 ATYP = 0x00
        assert_eq!(&wire_rest[..11], &[0x00, 1, 1, 1, 1, 0x00, 53, 0x00, 2, b'p', b'4']);
        // Packet 2: UoT IPv6 ATYP = 0x01
        assert_eq!(wire_rest[11], 0x01);
        let p2_end = 11 + 19 + 2 + 2;
        assert_eq!(&wire_rest[p2_end - 4..p2_end], &[0x00, 2, b'p', b'6']);
        // Packet 3: UoT Domain ATYP = 0x02
        assert_eq!(wire_rest[p2_end], 0x02);
        assert_eq!(wire_rest[p2_end + 1], 15);
        assert_eq!(&wire_rest[p2_end + 2..p2_end + 17], b"one.one.one.one");

        // 3. Verify `accept_uot_stream` handles coalesced `[UoT v2 SOCKS5 header || UoT packet]` in one write
        let (mut coalesced_cli, coalesced_srv) = tokio::io::duplex(4096);
        let mut combined = Vec::from(&preface[..]);
        combined.extend_from_slice(&wire_rest);
        coalesced_cli.write_all(&combined).await.unwrap();

        let (srv_dgram, init_dest) = accept_uot_stream(Box::new(coalesced_srv), UotVersion::V2)
            .await
            .unwrap();
        assert_eq!(
            init_dest,
            Some(TargetAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
        );
        assert_eq!(srv_dgram.recv_from().await.unwrap(), (Bytes::from_static(b"p4"), dst_v4));
        assert_eq!(srv_dgram.recv_from().await.unwrap(), (Bytes::from_static(b"p6"), dst_v6));
        assert_eq!(srv_dgram.recv_from().await.unwrap(), (Bytes::from_static(b"pd"), dst_dom));
    }
}
