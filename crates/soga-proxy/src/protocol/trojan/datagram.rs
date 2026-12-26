use std::io;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::buffer::PooledBuf;
use crate::{AsyncDatagram, AsyncStream, BoxFuture, TargetAddr};

struct TrojanReaderState<S> {
    reader: ReadHalf<S>,
    rx_buf: BytesMut,
}

/// Bidirectional Trojan UDP-over-TLS datagram framing:
/// `[TargetAddr (SOCKS5)] [PayloadLen: u16 BE] [0x0D, 0x0A] [Payload]`.
pub struct TrojanDatagram<S> {
    reader: Mutex<TrojanReaderState<S>>,
    writer: Mutex<WriteHalf<S>>,
}

impl<S: AsyncStream> TrojanDatagram<S> {
    pub fn new(stream: S) -> Self {
        let (rh, wh) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(TrojanReaderState {
                reader: rh,
                rx_buf: BytesMut::with_capacity(4096),
            }),
            writer: Mutex::new(wh),
        }
    }
}

fn try_parse_trojan_udp_frame(rx_buf: &mut BytesMut) -> io::Result<Option<(Bytes, TargetAddr)>> {
    if rx_buf.is_empty() {
        return Ok(None);
    }
    let addr_len = match rx_buf[0] {
        0x01 => 7,
        0x03 => {
            if rx_buf.len() < 2 {
                return Ok(None);
            }
            let dlen = rx_buf[1] as usize;
            if dlen == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid trojan udp domain length",
                ));
            }
            1 + 1 + dlen + 2
        }
        0x04 => 19,
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid trojan udp address type 0x{other:02x}"),
            ));
        }
    };

    let hdr_len = addr_len + 4;
    if rx_buf.len() < hdr_len {
        return Ok(None);
    }
    if &rx_buf[addr_len + 2..addr_len + 4] != b"\r\n" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid trojan udp packet",
        ));
    }
    let (addr, _consumed) = TargetAddr::decode_socks5_slice(&rx_buf[..addr_len])
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let payload_len = usize::from(u16::from_be_bytes([rx_buf[addr_len], rx_buf[addr_len + 1]]));
    if rx_buf.len() < hdr_len + payload_len {
        return Ok(None);
    }

    rx_buf.advance(hdr_len);
    let payload = rx_buf.split_to(payload_len).freeze();
    Ok(Some((payload, addr)))
}

impl<S: AsyncStream + 'static> AsyncDatagram for TrojanDatagram<S> {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if payload.len() >= 65_536 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "udp packet too long",
                ));
            }

            let mut frame = PooledBuf::acquire(32 + payload.len());
            target
                .encode_socks5(&mut frame)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            frame.put_u16(payload.len() as u16);
            frame.put_slice(b"\r\n");
            frame.put_slice(payload);

            let mut writer = self.writer.lock().await;
            writer.write_all(&frame).await?;
            writer.flush().await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let mut guard = self.reader.lock().await;
            loop {
                if let Some((payload, addr)) = try_parse_trojan_udp_frame(&mut guard.rx_buf)? {
                    return Ok((payload, addr));
                }
                let TrojanReaderState { reader, rx_buf } = &mut *guard;
                rx_buf.reserve(4096);
                let n = reader.read_buf(rx_buf).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "trojan udp stream EOF",
                    ));
                }
            }
        })
    }
}
