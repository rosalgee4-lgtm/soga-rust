use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Protobuf field 1 length-delimited wire tag (`(1 << 3) | 2 = 0x0A`, `Hunk.data`).
pub const PROTOBUF_HUNK_DATA_TAG: u8 = 0x0A;

const MAX_GRPC_FRAME_LEN: usize = 4 * 1024 * 1024;
const MAX_GRPC_WRITE_CHUNK: usize = 32 * 1024;

/// Encodes a `usize` integer as an unsigned LEB128 Protobuf varint.
#[inline]
pub fn encode_varint(mut value: usize, out: &mut BytesMut) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
            out.put_u8(byte);
        } else {
            out.put_u8(byte);
            break;
        }
    }
}

/// Computes the encoded byte length of an unsigned LEB128 Protobuf varint.
#[inline]
pub const fn varint_len(mut value: usize) -> usize {
    let mut n = 1;
    while value >= 0x80 {
        value >>= 7;
        n += 1;
    }
    n
}

/// Decodes an unsigned LEB128 Protobuf varint from `buf`, returning `(value, consumed_bytes)`.
pub fn decode_varint(buf: &[u8]) -> io::Result<(usize, usize)> {
    let mut result: usize = 0;
    let mut shift: u32 = 0;

    for (idx, &byte) in buf.iter().enumerate() {
        if shift >= usize::BITS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "gRPC protobuf varint overflow",
            ));
        }
        result |= ((byte & 0x7F) as usize) << shift;
        if (byte & 0x80) == 0 {
            return Ok((result, idx + 1));
        }
        shift += 7;
    }

    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "truncated gRPC protobuf varint",
    ))
}

/// Encodes `payload` into a 5-byte gRPC uncompressed frame header + Protobuf `Hunk` field 1:
///
/// `[0x00: 1B][MessageLen: u32 BE (4B)][0x0A: 1B][DataLen: LEB128 Varint][RawBytes]`
pub fn encode_grpc_hunk(payload: &[u8], out: &mut BytesMut) {
    let vlen = varint_len(payload.len());
    let msg_len = 1 + vlen + payload.len();
    out.reserve(5 + msg_len);
    out.put_u8(0x00); // Uncompressed gRPC message flag
    out.put_u32(msg_len as u32);
    out.put_u8(PROTOBUF_HUNK_DATA_TAG);
    encode_varint(payload.len(), out);
    out.put_slice(payload);
}

/// Decodes the Protobuf `Hunk` field 1 byte slice from a single gRPC message body (after the 5-byte gRPC prefix).
pub fn decode_grpc_hunk(mut msg_body: &[u8]) -> io::Result<Bytes> {
    let mut extracted = BytesMut::new();
    while !msg_body.is_empty() {
        let (tag, tag_consumed) = decode_varint(msg_body)?;
        msg_body = &msg_body[tag_consumed..];
        let wire_type = tag & 0x07;
        let field_num = tag >> 3;

        match wire_type {
            // Varint
            0 => {
                let (_, v_consumed) = decode_varint(msg_body)?;
                msg_body = &msg_body[v_consumed..];
            }
            // 64-bit
            1 => {
                if msg_body.len() < 8 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated protobuf 64-bit field",
                    ));
                }
                msg_body = &msg_body[8..];
            }
            // Length-delimited (`field 1` = `Hunk.data`)
            2 => {
                let (len, len_consumed) = decode_varint(msg_body)?;
                msg_body = &msg_body[len_consumed..];
                if msg_body.len() < len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated gRPC Hunk bytes field",
                    ));
                }
                if field_num == 1 && len > 0 {
                    extracted.extend_from_slice(&msg_body[..len]);
                }
                msg_body = &msg_body[len..];
            }
            // 32-bit
            5 => {
                if msg_body.len() < 4 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated protobuf 32-bit field",
                    ));
                }
                msg_body = &msg_body[4..];
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported protobuf wire type {other} in gRPC Tun frame"),
                ));
            }
        }
    }
    Ok(extracted.freeze())
}

/// Asynchronous gRPC `GunService/Tun` framing stream over any [`AsyncRead`] + [`AsyncWrite`]
/// carrier (typically [`crate::transport::h2::H2Stream`]).
pub struct GrpcStream<S> {
    inner: S,
    read_raw: BytesMut,
    decoded_queue: VecDeque<Bytes>,
    write_buf: BytesMut,
    write_waker: Option<Waker>,
    eof: bool,
}

impl<S> GrpcStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            read_raw: BytesMut::with_capacity(16 * 1024),
            decoded_queue: VecDeque::new(),
            write_buf: BytesMut::with_capacity(16 * 1024),
            write_waker: None,
            eof: false,
        }
    }

    #[inline]
    fn set_write_waker(&mut self, waker: &Waker) {
        if !self.write_waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            self.write_waker = Some(waker.clone());
        }
    }

    #[inline]
    pub fn inner(&self) -> &S {
        &self.inner
    }

    #[inline]
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncWrite + Unpin> GrpcStream<S> {
    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "gRPC underlying stream returned 0 on write",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_buf.advance(n),
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for GrpcStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if let Some(front) = this.decoded_queue.front_mut() {
                let take = front.len().min(buf.remaining());
                buf.put_slice(&front[..take]);
                front.advance(take);
                if front.is_empty() {
                    this.decoded_queue.pop_front();
                }
                return Poll::Ready(Ok(()));
            }

            if this.eof {
                return Poll::Ready(Ok(()));
            }

            while this.read_raw.len() >= 5 {
                let compressed = this.read_raw[0];
                if compressed != 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "compressed gRPC Tun frames are not supported",
                    )));
                }
                let msg_len = u32::from_be_bytes([
                    this.read_raw[1],
                    this.read_raw[2],
                    this.read_raw[3],
                    this.read_raw[4],
                ]) as usize;
                if msg_len > MAX_GRPC_FRAME_LEN {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("gRPC frame exceeds limit: {msg_len}"),
                    )));
                }
                if this.read_raw.len() < 5 + msg_len {
                    break;
                }

                this.read_raw.advance(5);
                let msg_body = this.read_raw.split_to(msg_len);
                let data = decode_grpc_hunk(&msg_body)?;
                if !data.is_empty() {
                    this.decoded_queue.push_back(data);
                }
            }

            if !this.decoded_queue.is_empty() {
                continue;
            }

            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        if !this.read_raw.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated gRPC frame at stream EOF",
                            )));
                        }
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.read_raw.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GrpcStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if !this.write_buf.is_empty() {
            match this.poll_drain_write_buf(cx) {
                Poll::Pending => {
                    this.set_write_waker(cx.waker());
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    this.write_waker = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {}
            }
        }

        if buf.is_empty() {
            this.write_waker = None;
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf.len().min(MAX_GRPC_WRITE_CHUNK);
        encode_grpc_hunk(&buf[..chunk_len], &mut this.write_buf);

        if let Poll::Ready(Err(e)) = this.poll_drain_write_buf(cx) {
            this.write_waker = None;
            return Poll::Ready(Err(e));
        }
        this.write_waker = None;
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write_buf(cx) {
            Poll::Pending => {
                this.set_write_waker(cx.waker());
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => {
                this.write_waker = None;
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(())) => {}
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => {
                this.set_write_waker(cx.waker());
                Poll::Pending
            }
            Poll::Ready(res) => {
                this.write_waker = None;
                Poll::Ready(res)
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write_buf(cx) {
            Poll::Pending => {
                this.set_write_waker(cx.waker());
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => {
                this.write_waker = None;
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(())) => {}
        }
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            Poll::Pending => {
                this.set_write_waker(cx.waker());
                Poll::Pending
            }
            Poll::Ready(res) => {
                this.write_waker = None;
                Poll::Ready(res)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn test_grpc_protobuf_varint_hunk_codec_and_stream() {
        // 300-byte payload exercises multi-byte LEB128 varint (300 = 0xAC 0x02)
        let raw = vec![0x7Bu8; 300];
        let mut wire = BytesMut::new();
        encode_grpc_hunk(&raw, &mut wire);
        assert_eq!(wire[0], 0x00);
        assert_eq!(u32::from_be_bytes([wire[1], wire[2], wire[3], wire[4]]), 303);
        assert_eq!(wire[5], 0x0A);
        assert_eq!(&wire[6..8], &[0xAC, 0x02]);

        let decoded = decode_grpc_hunk(&wire[5..]).unwrap();
        assert_eq!(decoded.as_ref(), raw.as_slice());

        // Full bidirectional GrpcStream test
        let (a, b) = tokio::io::duplex(64 * 1024);
        let mut cli = GrpcStream::new(a);
        let mut srv = GrpcStream::new(b);

        let large = vec![0x33u8; 40_000];
        cli.write_all(&large).await.unwrap();
        cli.flush().await.unwrap();

        let mut received = vec![0u8; 40_000];
        srv.read_exact(&mut received).await.unwrap();
        assert_eq!(received, large);
    }

    #[tokio::test]
    async fn test_grpc_stream_partial_write_backpressure_and_smaller_follow_up() {
        let (a, b) = tokio::io::duplex(32);
        let mut cli = GrpcStream::new(a);
        let mut srv = GrpcStream::new(b);

        let reader = tokio::spawn(async move {
            let mut got = vec![0u8; 203];
            srv.read_exact(&mut got).await.unwrap();
            got
        });

        cli.write_all(&[0x99u8; 200]).await.unwrap();
        cli.write_all(b"xyz").await.unwrap();
        cli.shutdown().await.unwrap();

        let got = reader.await.unwrap();
        assert_eq!(&got[..200], &[0x99u8; 200]);
        assert_eq!(&got[200..], b"xyz");
    }

    #[tokio::test]
    async fn test_grpc_stream_split_duplex64_concurrent_read_never_clobbers_write_waker() {
        use std::time::Duration;

        let (a, b) = tokio::io::duplex(64);
        let srv = GrpcStream::new(a);
        let mut peer = GrpcStream::new(b);
        let (mut srv_rd, mut srv_wr) = tokio::io::split(srv);

        let big = vec![0x4Du8; 8192];
        let expected = big.clone();

        let (tx, rx) = tokio::sync::oneshot::channel();
        let w_task = tokio::spawn(async move {
            let _ = tx.send(());
            srv_wr.write_all(&big).await.unwrap();
            srv_wr.flush().await.unwrap();
            srv_wr.shutdown().await.unwrap();
        });
        rx.await.unwrap();
        tokio::task::yield_now().await;

        let r_task = tokio::spawn(async move {
            let mut got = [0u8; 4];
            srv_rd.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"ping");
        });
        tokio::task::yield_now().await;

        peer.write_all(b"ping").await.unwrap();
        peer.flush().await.unwrap();
        r_task.await.unwrap();

        let mut downloaded = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), peer.read_to_end(&mut downloaded))
            .await
            .expect("GrpcStream split write task deadlocked on clobbered write_waker")
            .unwrap();
        w_task.await.unwrap();
        assert_eq!(downloaded, expected);
    }
}
