use std::io;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::{AsyncDatagram, BoxFuture, BoxStream, TargetAddr};

struct TunnelDatagramReader {
    rd: ReadHalf<BoxStream>,
    buf: BytesMut,
}

/// Tunnel UDP datagram framing adapter (, `NetworkType == 2`).
///
/// Frames each UDP packet over an encrypted tunnel stream as:
/// `[TotalFrameLen: u16 BE][SOCKS5 TargetAddr][Raw UDP Payload]`
/// (enforcing `TotalFrameLen <= 65535`, returning `"datagram too long"` on overflow).
pub struct TunnelDatagram {
    reader: Mutex<TunnelDatagramReader>,
    writer: Mutex<WriteHalf<BoxStream>>,
}

impl TunnelDatagram {
    pub fn new(stream: BoxStream) -> Self {
        let (rd, wr) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(TunnelDatagramReader {
                rd,
                buf: BytesMut::with_capacity(4096),
            }),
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
            let mut guard = self.reader.lock().await;
            loop {
                if guard.buf.len() >= 2 {
                    let frame_len = u16::from_be_bytes([guard.buf[0], guard.buf[1]]) as usize;
                    let total_len = 2 + frame_len;
                    if guard.buf.len() >= total_len {
                        guard.buf.advance(2);
                        let frame = guard.buf.split_to(frame_len).freeze();
                        drop(guard);

                        let (target, addr_consumed) = TargetAddr::decode_socks5_slice(&frame)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        let payload = frame.slice(addr_consumed..);
                        return Ok((payload, target));
                    }
                    let needed = total_len - guard.buf.len();
                    guard.buf.reserve(needed);
                } else {
                    guard.buf.reserve(2048);
                }

                let TunnelDatagramReader { rd, buf } = &mut *guard;
                let n = rd.read_buf(buf).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF while reading tunnel UDP datagram frame",
                    ));
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn test_tunnel_datagram_recv_from_select_cancel_safe_across_partial_frames() {
        let (mut sender_raw, receiver_raw) = tokio::io::duplex(4096);
        let dgram = TunnelDatagram::new(Box::new(receiver_raw));

        // Build two back-to-back framed UDP datagrams on wire.
        let target1 = TargetAddr::new("1.1.1.1", 53);
        let payload1 = b"dns-query-first-packet";
        let mut body1 = BytesMut::new();
        target1.encode_socks5(&mut body1).unwrap();
        body1.put_slice(payload1);
        let mut wire1 = BytesMut::new();
        wire1.put_u16(body1.len() as u16);
        wire1.put_slice(&body1);

        let target2 = TargetAddr::new("dns.google", 853);
        let payload2 = b"dot-followup-second-packet";
        let mut body2 = BytesMut::new();
        target2.encode_socks5(&mut body2).unwrap();
        body2.put_slice(payload2);
        let mut wire2 = BytesMut::new();
        wire2.put_u16(body2.len() as u16);
        wire2.put_slice(&body2);

        // 1. Feed ONLY the first 1 byte of the 2-byte length prefix, then cancel `recv_from()` via `select!`.
        sender_raw.write_all(&wire1[..1]).await.unwrap();
        sender_raw.flush().await.unwrap();
        tokio::select! {
            res = dgram.recv_from() => panic!("expected pending on 1-byte header, got {res:?}"),
            _ = tokio::time::sleep(Duration::from_millis(15)) => {}
        }

        // 2. Feed the 2nd byte of the length prefix + 4 bytes of payload, then cancel `recv_from()` AGAIN!
        sender_raw.write_all(&wire1[1..6]).await.unwrap();
        sender_raw.flush().await.unwrap();
        tokio::select! {
            res = dgram.recv_from() => panic!("expected pending on partial frame, got {res:?}"),
            _ = tokio::time::sleep(Duration::from_millis(15)) => {}
        }

        // 3. Feed the rest of frame 1 coalesced with the first 5 bytes of frame 2!
        let mut coalesced = Vec::from(&wire1[6..]);
        coalesced.extend_from_slice(&wire2[..5]);
        sender_raw.write_all(&coalesced).await.unwrap();
        sender_raw.flush().await.unwrap();

        let (got_pkt1, got_tgt1) = dgram.recv_from().await.unwrap();
        assert_eq!(got_tgt1, target1);
        assert_eq!(got_pkt1.as_ref(), payload1);

        // 4. Cancel `recv_from()` while frame 2 already has 5 bytes buffered, then finish frame 2!
        tokio::select! {
            res = dgram.recv_from() => panic!("expected pending on partial frame 2, got {res:?}"),
            _ = tokio::time::sleep(Duration::from_millis(15)) => {}
        }

        sender_raw.write_all(&wire2[5..]).await.unwrap();
        sender_raw.flush().await.unwrap();

        let (got_pkt2, got_tgt2) = dgram.recv_from().await.unwrap();
        assert_eq!(got_tgt2, target2);
        assert_eq!(got_pkt2.as_ref(), payload2);
    }
}
