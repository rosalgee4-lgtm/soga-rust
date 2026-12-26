use std::io;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::{AsyncDatagram, BoxFuture, BoxStream, TargetAddr};

/// Tunnel UDP datagram framing adapter (, `NetworkType == 2`).
///
/// Frames each UDP packet over an encrypted tunnel stream as:
/// `[TotalFrameLen: u16 BE][SOCKS5 TargetAddr][Raw UDP Payload]`
/// (enforcing `TotalFrameLen <= 65535`, returning `"datagram too long"` on overflow).
pub struct TunnelDatagram {
    reader: Mutex<ReadHalf<BoxStream>>,
    writer: Mutex<WriteHalf<BoxStream>>,
}

impl TunnelDatagram {
    pub fn new(stream: BoxStream) -> Self {
        let (rd, wr) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(rd),
            writer: Mutex::new(wr),
        }
    }
}

impl AsyncDatagram for TunnelDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let mut body = BytesMut::with_capacity(payload.len() + 32);
            target
                .encode_socks5(&mut body)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            body.put_slice(payload);

            if body.len() > u16::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "datagram too long",
                ));
            }

            let mut wire = BytesMut::with_capacity(2 + body.len());
            wire.put_u16(body.len() as u16);
            wire.put_slice(&body);

            let mut wr = self.writer.lock().await;
            wr.write_all(&wire).await?;
            wr.flush().await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let mut rd = self.reader.lock().await;
            let frame_len = rd.read_u16().await? as usize;
            let mut buf = BytesMut::zeroed(frame_len);
            rd.read_exact(&mut buf).await?;

            let (target, addr_consumed) = TargetAddr::decode_socks5_slice(&buf)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let payload = buf.freeze().slice(addr_consumed..);
            Ok((payload, target))
        })
    }
}
