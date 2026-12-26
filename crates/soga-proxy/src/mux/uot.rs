use std::io;

use anyhow::Result;
use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::buffer::{PooledBuf, SlidingReadBuf};
use crate::{AsyncDatagram, BoxDatagram, BoxFuture, BoxStream, TargetAddr, TargetHost};

/// Magic destination domain indicating Sing-box UDP-over-TCP v1.
pub const UOT_V1_MAGIC_DOMAIN: &str = "sp.udp-over-tcp.arpa";

/// Magic destination domain indicating Sing-box UDP-over-TCP v2.
pub const UOT_V2_MAGIC_DOMAIN: &str = "sp.v2.udp-over-tcp.arpa";

/// Maximum UDP payload size framed over a UoT TCP stream (`65535 B`).
pub const MAX_UOT_DATAGRAM_LEN: usize = u16::MAX as usize;

const UOT_READ_BUF_CAP: usize = 16 * 1024;

/// Sing-box UDP-over-TCP protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UotVersion {
    /// `sp.udp-over-tcp.arpa`: no stream handshake header; every packet carries `[SOCKS5Addr][Len: u16 BE][Payload]`.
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

async fn read_socks5_from_sliding_buf<R: AsyncRead + Unpin + ?Sized>(
    rbuf: &mut SlidingReadBuf,
    reader: &mut R,
) -> io::Result<TargetAddr> {
    let atyp = rbuf.fill_exact(reader, 1).await?[0];
    let total_len = match atyp {
        0x01 => 7,
        0x03 => {
            let dlen = rbuf.fill_exact(reader, 2).await?[1] as usize;
            2 + dlen + 2
        }
        0x04 => 19,
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown socks5 address type {other}"),
            ));
        }
    };
    let slice = rbuf.fill_exact(reader, total_len).await?;
    let (addr, consumed) = TargetAddr::decode_socks5_slice(slice)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    rbuf.consume(consumed);
    Ok(addr)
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

    async fn read_from_sliding_buf<R: AsyncRead + Unpin + ?Sized>(
        rbuf: &mut SlidingReadBuf,
        reader: &mut R,
    ) -> io::Result<Self> {
        let is_connect_byte = rbuf.fill_exact(reader, 1).await?[0];
        rbuf.consume(1);
        let destination = read_socks5_from_sliding_buf(rbuf, reader).await?;
        Ok(Self {
            is_connect: is_connect_byte != 0,
            destination,
        })
    }
}

struct UotReaderState {
    rd: ReadHalf<BoxStream>,
    rbuf: SlidingReadBuf,
}

/// Bidirectional [`AsyncDatagram`] adapter framing UDP packets over a stream.
///
/// Splits the underlying [`BoxStream`] into independently locked read and write halves, using
/// [`SlidingReadBuf`] on the receive path and thread-local [`PooledBuf`] on the transmit path to
/// eliminate per-datagram heap zeroing allocations.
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
            SlidingReadBuf::with_capacity(UOT_READ_BUF_CAP),
        )
    }

    fn with_read_buf(
        stream: BoxStream,
        connected_target: Option<TargetAddr>,
        rbuf: SlidingReadBuf,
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
                target
                    .encode_socks5(&mut frame)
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
            let target = match &self.connected_target {
                Some(fixed) => fixed.clone(),
                None => read_socks5_from_sliding_buf(rbuf, rd).await?,
            };
            let len_bytes = rbuf.fill_exact(rd, 2).await?;
            let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
            rbuf.consume(2);
            if len == 0 {
                return Ok((Bytes::new(), target));
            }
            let pkt_slice = rbuf.fill_exact(rd, len).await?;
            let out = Bytes::copy_from_slice(&pkt_slice[..len]);
            rbuf.consume(len);
            Ok((out, target))
        })
    }
}

/// Accepts an inbound Sing-box UoT v1 or v2 TCP stream,
/// reading the v2 request header into a reusable [`SlidingReadBuf`] if `version == UotVersion::V2`
/// and returning `(BoxDatagram, initial_target)`.
pub async fn accept_uot_stream(
    mut stream: BoxStream,
    version: UotVersion,
) -> io::Result<(BoxDatagram, Option<TargetAddr>)> {
    match version {
        UotVersion::V1 => Ok((Box::new(UotDatagram::new(stream, None)), None)),
        UotVersion::V2 => {
            let mut rbuf = SlidingReadBuf::with_capacity(UOT_READ_BUF_CAP);
            let req = UotV2Request::read_from_sliding_buf(&mut rbuf, &mut stream).await?;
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
        None => (
            false,
            TargetAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
        ),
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
    use super::*;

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

        // 1. UoT v1 multi-target roundtrip
        let (c1, s1) = tokio::io::duplex(4096);
        let cli_v1 = connect_uot_v1(Box::new(c1));
        let (srv_v1, init_t1) = accept_uot_stream(Box::new(s1), UotVersion::V1)
            .await
            .unwrap();
        assert!(init_t1.is_none());

        let dns_target = TargetAddr::new("8.8.8.8", 53);
        let ntp_target = TargetAddr::new("ntp.aliyun.com", 123);
        cli_v1.send_to(b"dns-query", &dns_target).await.unwrap();
        cli_v1.send_to(b"ntp-query", &ntp_target).await.unwrap();

        let (p1, t1) = srv_v1.recv_from().await.unwrap();
        assert_eq!(p1.as_ref(), b"dns-query");
        assert_eq!(t1, dns_target);

        let (p2, t2) = srv_v1.recv_from().await.unwrap();
        assert_eq!(p2.as_ref(), b"ntp-query");
        assert_eq!(t2, ntp_target);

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
}
