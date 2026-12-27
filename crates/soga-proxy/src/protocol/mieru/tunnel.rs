use std::io;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;

use crate::protocol::mieru::stream::MieruLogicalStream;
use crate::protocol::socks::addr::{
    ATYP_IPV4, CMD_CONNECT, CMD_UDP_ASSOCIATE, REP_COMMAND_NOT_SUPPORTED, REP_SUCCEEDED,
    SOCKS5_VERSION, encode_addr, encoded_addr_len, read_addr,
};
use crate::protocol::socks::datagram::Socks5UdpHeader;
use crate::{
    AsyncDatagram, BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, InboundOutcome, TargetAddr,
};

const MIERU_UDP_FRAME_PREFIX: u8 = 0x00;
const MIERU_UDP_FRAME_SUFFIX: u8 = 0xFF;
const MIERU_PACKET_READ_BUF_CAP: usize = 16 * 1024;

/// Maximum time allowed for a newly opened server-side Mieru logical session to finish
/// its inner SOCKS5 request header handshake (`15s`).
pub const MIERU_SESSION_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Server-side inner SOCKS5 request negotiator inside an opened Mieru logical session
/// with the default `15s` inner handshake timeout.
pub async fn accept_mieru_session_stream(
    stream: MieruLogicalStream,
    meta: ConnectionMeta,
) -> Result<InboundOutcome> {
    accept_mieru_session_stream_with_timeout(stream, meta, MIERU_SESSION_HANDSHAKE_TIMEOUT).await
}

/// Server-side inner SOCKS5 request negotiator inside an opened Mieru logical session
/// bounded by `handshake_timeout`.
pub async fn accept_mieru_session_stream_with_timeout(
    mut stream: MieruLogicalStream,
    mut meta: ConnectionMeta,
    handshake_timeout: Duration,
) -> Result<InboundOutcome> {
    tokio::time::timeout(handshake_timeout, async move {
        let mut head = [0u8; 3];
        stream.read_exact(&mut head).await?;
        if head[0] != SOCKS5_VERSION {
            bail!("unsupported mieru inner socks version: {}", head[0]);
        }
        let cmd = head[1];
        let target = read_addr(&mut stream).await?;

        match cmd {
            CMD_CONNECT => {
                let reply: [u8; 10] = [
                    SOCKS5_VERSION,
                    REP_SUCCEEDED,
                    0x00,
                    ATYP_IPV4,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                ];
                stream.write_all(&reply).await?;
                stream.flush().await?;
                meta.network = "tcp";
                meta.target = Some(target);
                Ok(InboundOutcome::Stream {
                    stream: Box::new(stream) as BoxStream,
                    meta,
                })
            }
            CMD_UDP_ASSOCIATE => {
                let reply: [u8; 10] = [
                    SOCKS5_VERSION,
                    REP_SUCCEEDED,
                    0x00,
                    ATYP_IPV4,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                ];
                stream.write_all(&reply).await?;
                stream.flush().await?;
                meta.network = "udp";
                meta.target = Some(target);
                let datagram = MieruPacketDatagram::new(Box::new(stream));
                Ok(InboundOutcome::Datagram {
                    datagram: Box::new(datagram) as BoxDatagram,
                    meta,
                })
            }
            other => {
                let reply: [u8; 10] = [
                    SOCKS5_VERSION,
                    REP_COMMAND_NOT_SUPPORTED,
                    0x00,
                    ATYP_IPV4,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                ];
                let _ = stream.write_all(&reply).await;
                bail!("unsupported mieru inner socks5 cmd: {other}");
            }
        }
    })
    .await
    .map_err(|_| anyhow!("mieru inner session handshake timed out"))?
}

/// Client-side inner SOCKS5 `CONNECT` or `UDP ASSOCIATE` handshake over a [`MieruLogicalStream`].
pub async fn client_handshake_mieru_session(
    mut stream: MieruLogicalStream,
    cmd: u8,
    target: &TargetAddr,
) -> Result<MieruLogicalStream> {
    let mut req = BytesMut::with_capacity(3 + encoded_addr_len(target)?);
    req.put_u8(SOCKS5_VERSION);
    req.put_u8(cmd);
    req.put_u8(0x00);
    encode_addr(target, &mut req)?;

    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut resp_head = [0u8; 3];
    stream.read_exact(&mut resp_head).await?;
    if resp_head[0] != SOCKS5_VERSION {
        bail!("invalid mieru inner socks5 reply version: {}", resp_head[0]);
    }
    if resp_head[1] != REP_SUCCEEDED {
        bail!(
            "mieru server rejected inner socks5 cmd 0x{cmd:02x} (rep=0x{:02x})",
            resp_head[1]
        );
    }
    let _bnd = read_addr(&mut stream).await?;
    Ok(stream)
}

struct MieruPacketReaderState {
    rd: tokio::io::ReadHalf<BoxStream>,
    rbuf: BytesMut,
}

pub struct MieruPacketDatagram {
    reader: AsyncMutex<MieruPacketReaderState>,
    write_half: AsyncMutex<tokio::io::WriteHalf<BoxStream>>,
}

impl MieruPacketDatagram {
    pub fn new(stream: BoxStream) -> Self {
        let (rh, wh) = tokio::io::split(stream);
        Self {
            reader: AsyncMutex::new(MieruPacketReaderState {
                rd: rh,
                rbuf: BytesMut::with_capacity(MIERU_PACKET_READ_BUF_CAP),
            }),
            write_half: AsyncMutex::new(wh),
        }
    }
}

impl AsyncDatagram for MieruPacketDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let socks_pkt = Socks5UdpHeader::encode(target, payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            if socks_pkt.len() > u16::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "mieru udp packet too long",
                ));
            }
            let mut wire = BytesMut::with_capacity(4 + socks_pkt.len());
            wire.put_u8(MIERU_UDP_FRAME_PREFIX);
            wire.put_u16(socks_pkt.len() as u16);
            wire.put_slice(&socks_pkt);
            wire.put_u8(MIERU_UDP_FRAME_SUFFIX);

            let mut wh = self.write_half.lock().await;
            wh.write_all(&wire).await?;
            wh.flush().await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let mut state = self.reader.lock().await;
            let MieruPacketReaderState { rd, rbuf } = &mut *state;
            loop {
                if !rbuf.is_empty() && rbuf[0] != MIERU_UDP_FRAME_PREFIX {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("mieru udp packet prefix 0x{:02x} is not 0x00", rbuf[0]),
                    ));
                }
                if rbuf.len() >= 3 {
                    let body_len = u16::from_be_bytes([rbuf[1], rbuf[2]]) as usize;
                    let total_frame_len = 3 + body_len + 1;
                    if rbuf.len() >= total_frame_len {
                        let frame = rbuf.split_to(total_frame_len);
                        let suffix = frame[3 + body_len];
                        if suffix != MIERU_UDP_FRAME_SUFFIX {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("mieru udp packet suffix 0x{suffix:02x} is not 0xFF"),
                            ));
                        }
                        let (hdr, data) = Socks5UdpHeader::decode(&frame[3..3 + body_len])
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        return Ok((Bytes::copy_from_slice(data), hdr.target));
                    }
                    rbuf.reserve(total_frame_len - rbuf.len());
                } else {
                    rbuf.reserve(4096);
                }

                let n = rd.read_buf(rbuf).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "mieru packet stream closed by peer",
                    ));
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::Ordering;

    use tokio::sync::mpsc;

    use super::*;
    use crate::protocol::mieru::stream::StreamWriteEvent;

    #[tokio::test]
    async fn test_mieru_packet_datagram_recv_from_cancel_safety_under_select() {
        let (mut raw_writer, raw_reader) = tokio::io::duplex(4096);
        let dgram = MieruPacketDatagram::new(Box::new(raw_reader));

        let target1 = TargetAddr::new("dns.quad9.net", 53);
        let payload1 = b"mieru-cancel-safe-datagram-payload-0123456789";
        let socks1 = Socks5UdpHeader::encode(&target1, payload1).unwrap();
        let mut wire1 = BytesMut::new();
        wire1.put_u8(MIERU_UDP_FRAME_PREFIX);
        wire1.put_u16(socks1.len() as u16);
        wire1.put_slice(&socks1);
        wire1.put_u8(MIERU_UDP_FRAME_SUFFIX);

        // Cut 1: write only 2 bytes of the 3-byte prefix/length header, then cancel `recv_from`
        raw_writer.write_all(&wire1[..2]).await.unwrap();
        tokio::select! {
            _ = dgram.recv_from() => panic!("must not complete on partial 3-byte header"),
            _ = tokio::time::sleep(Duration::from_millis(10)) => {}
        }

        // Cut 2: write past the 3-byte prefix + SOCKS5 address + partial payload, then cancel again!
        let cut2 = 3 + 12;
        raw_writer.write_all(&wire1[2..cut2]).await.unwrap();
        tokio::select! {
            _ = dgram.recv_from() => panic!("must not complete on partial frame body"),
            _ = tokio::time::sleep(Duration::from_millis(10)) => {}
        }

        // Cut 3: write remainder of frame 1 + full frame 2 back-to-back
        let target2 = TargetAddr::new("1.1.1.1", 53);
        let socks2 = Socks5UdpHeader::encode(&target2, b"second").unwrap();
        let mut wire2 = BytesMut::new();
        wire2.put_u8(MIERU_UDP_FRAME_PREFIX);
        wire2.put_u16(socks2.len() as u16);
        wire2.put_slice(&socks2);
        wire2.put_u8(MIERU_UDP_FRAME_SUFFIX);

        raw_writer.write_all(&wire1[cut2..]).await.unwrap();
        raw_writer.write_all(&wire2).await.unwrap();

        let (got1, dst1) = dgram.recv_from().await.unwrap();
        assert_eq!(dst1, target1);
        assert_eq!(&got1[..], payload1);

        let (got2, dst2) = dgram.recv_from().await.unwrap();
        assert_eq!(dst2, target2);
        assert_eq!(&got2[..], b"second");
    }

    #[tokio::test]
    async fn test_accept_mieru_session_stream_handshake_timeout_closes_logical_stream() {
        assert_eq!(MIERU_SESSION_HANDSHAKE_TIMEOUT, Duration::from_secs(15));

        let (tx, mut rx) = mpsc::channel::<StreamWriteEvent>(8);
        let (stream, handle) = MieruLogicalStream::pair(77, 1200, tx);
        let meta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000),
            "udp",
        );

        let err = accept_mieru_session_stream_with_timeout(
            stream,
            meta,
            Duration::from_millis(40),
        )
        .await
        .err()
        .expect("stalled inner SOCKS5 handshake must time out");
        assert!(err.to_string().contains("timed out"));
        assert!(handle.shared.closed.load(Ordering::Acquire));
        assert!(matches!(
            rx.recv().await,
            Some(StreamWriteEvent::Close { session_id: 77 })
        ));
    }
}
