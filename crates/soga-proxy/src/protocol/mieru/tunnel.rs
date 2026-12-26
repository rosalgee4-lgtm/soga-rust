use std::io;

use anyhow::{Result, bail};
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

/// Server-side inner SOCKS5 request negotiator inside an opened Mieru logical session.
pub async fn accept_mieru_session_stream(
    mut stream: MieruLogicalStream,
    mut meta: ConnectionMeta,
) -> Result<InboundOutcome> {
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

pub struct MieruPacketDatagram {
    read_half: AsyncMutex<tokio::io::ReadHalf<BoxStream>>,
    write_half: AsyncMutex<tokio::io::WriteHalf<BoxStream>>,
}

impl MieruPacketDatagram {
    pub fn new(stream: BoxStream) -> Self {
        let (rh, wh) = tokio::io::split(stream);
        Self {
            read_half: AsyncMutex::new(rh),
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
            let mut rh = self.read_half.lock().await;
            let mut prefix = [0u8; 3];
            rh.read_exact(&mut prefix).await?;
            if prefix[0] != MIERU_UDP_FRAME_PREFIX {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("mieru udp packet prefix 0x{:02x} is not 0x00", prefix[0]),
                ));
            }
            let body_len = u16::from_be_bytes([prefix[1], prefix[2]]) as usize;
            let mut body = vec![0u8; body_len + 1];
            rh.read_exact(&mut body).await?;
            let suffix = body[body_len];
            if suffix != MIERU_UDP_FRAME_SUFFIX {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("mieru udp packet suffix 0x{suffix:02x} is not 0xFF"),
                ));
            }
            let (hdr, data) = Socks5UdpHeader::decode(&body[..body_len])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Ok((Bytes::copy_from_slice(data), hdr.target))
        })
    }
}
