use std::io;

use bytes::{BufMut, Bytes};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::buffer::PooledBuf;
use crate::{AsyncDatagram, AsyncStream, BoxFuture, TargetAddr};

/// Bidirectional Trojan UDP-over-TLS datagram framing:
/// `[TargetAddr (SOCKS5)] [PayloadLen: u16 BE] [0x0D, 0x0A] [Payload]`.
pub struct TrojanDatagram<S> {
    reader: Mutex<ReadHalf<S>>,
    writer: Mutex<WriteHalf<S>>,
}

impl<S: AsyncStream> TrojanDatagram<S> {
    pub fn new(stream: S) -> Self {
        let (rh, wh) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(rh),
            writer: Mutex::new(wh),
        }
    }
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
            let mut reader = self.reader.lock().await;
            let addr = TargetAddr::read_socks5(&mut *reader).await?;
            let payload_len = reader.read_u16().await? as usize;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).await?;
            if &crlf != b"\r\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid trojan udp packet",
                ));
            }
            let mut payload = PooledBuf::acquire_zeroed(payload_len);
            reader.read_exact(&mut payload[..payload_len]).await?;
            Ok((payload.freeze_prefix(payload_len), addr))
        })
    }
}
