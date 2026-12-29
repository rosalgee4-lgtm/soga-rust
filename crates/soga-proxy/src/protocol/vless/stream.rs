use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use super::header::{VLESS_VERSION, encode_vless_response_header};
use crate::buffer::{PooledBuf, SlidingReadBuf};
use crate::{AsyncDatagram, AsyncStream, BoxFuture, TargetAddr};

enum ClientResponseState {
    Ready,
    WaitHeader { buf: SlidingReadBuf },
}

/// VLESS v0 stream wrapper:
/// - Server coalesces the 2-byte `[0x00, 0x00]` response header into the first write/flush.
/// - Client strips `[0x00, addons_len, addons...]` lazily on the first read via [`SlidingReadBuf`].
pub struct VlessStream<S> {
    inner: S,
    server_pending_resp: Option<([u8; 2], usize)>,
    coalesce_buf: BytesMut,
    coalesce_offset: usize,
    client_resp: ClientResponseState,
    client_leftover: Bytes,
}

impl<S> VlessStream<S> {
    pub fn new_server(inner: S) -> Self {
        Self {
            inner,
            server_pending_resp: Some((encode_vless_response_header(), 0)),
            coalesce_buf: BytesMut::new(),
            coalesce_offset: 0,
            client_resp: ClientResponseState::Ready,
            client_leftover: Bytes::new(),
        }
    }

    pub fn new_client(inner: S) -> Self {
        Self {
            inner,
            server_pending_resp: None,
            coalesce_buf: BytesMut::new(),
            coalesce_offset: 0,
            client_resp: ClientResponseState::WaitHeader {
                buf: SlidingReadBuf::with_capacity(64),
            },
            client_leftover: Bytes::new(),
        }
    }
}

impl<S: AsyncWrite + Unpin> VlessStream<S> {
    fn poll_drain_coalesced(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.coalesce_offset < self.coalesce_buf.len() {
            let slice = &self.coalesce_buf[self.coalesce_offset..];
            match Pin::new(&mut self.inner).poll_write(cx, slice) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vless underlying write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.coalesce_offset += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !self.coalesce_buf.is_empty() {
            self.coalesce_buf.clear();
            self.coalesce_offset = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VlessStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;

        if let ClientResponseState::WaitHeader { buf: sbuf } = &mut this.client_resp {
            match sbuf.poll_fill_exact(cx, &mut this.inner, 2) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
            let head = sbuf.as_slice();
            if head[0] != VLESS_VERSION {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected vless response version",
                )));
            }
            let addon_len = head[1] as usize;
            if addon_len > 0 {
                match sbuf.poll_fill_exact(cx, &mut this.inner, 2 + addon_len) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            sbuf.consume(2 + addon_len);
            this.client_leftover = sbuf.take_remaining();
            this.client_resp = ClientResponseState::Ready;
        }

        if !this.client_leftover.is_empty() {
            let n = buf.remaining().min(this.client_leftover.len());
            buf.put_slice(&this.client_leftover[..n]);
            this.client_leftover.advance(n);
            return Poll::Ready(Ok(()));
        }

        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VlessStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.coalesce_buf.is_empty() {
            match this.poll_drain_coalesced(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        if let Some((hdr, _)) = this.server_pending_resp.take() {
            let take = buf.len().min(16 * 1024);
            this.coalesce_buf.reserve(2 + take);
            this.coalesce_buf.extend_from_slice(&hdr);
            this.coalesce_buf.extend_from_slice(&buf[..take]);
            let _ = this.poll_drain_coalesced(cx)?;
            return Poll::Ready(Ok(take));
        }

        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some((hdr, _)) = this.server_pending_resp.take() {
            this.coalesce_buf.extend_from_slice(&hdr);
        }
        if !this.coalesce_buf.is_empty() {
            match this.poll_drain_coalesced(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some((hdr, _)) = this.server_pending_resp.take() {
            this.coalesce_buf.extend_from_slice(&hdr);
        }
        if !this.coalesce_buf.is_empty() {
            match this.poll_drain_coalesced(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

struct VlessUdpReaderState<S> {
    reader: ReadHalf<VlessStream<S>>,
    rx_buf: BytesMut,
}

/// VLESS v0 UDP datagram channel (`Cmd = 2`): frames each UDP packet as `[Len: u16 BE][Payload]`.
pub struct VlessUdpDatagram<S> {
    target: TargetAddr,
    reader: Mutex<VlessUdpReaderState<S>>,
    writer: Mutex<WriteHalf<VlessStream<S>>>,
}

impl<S: AsyncStream> VlessUdpDatagram<S> {
    pub fn new_server(inner: S, target: TargetAddr) -> Self {
        let vs = VlessStream::new_server(inner);
        let (rh, wh) = tokio::io::split(vs);
        Self {
            target,
            reader: Mutex::new(VlessUdpReaderState {
                reader: rh,
                rx_buf: BytesMut::with_capacity(4096),
            }),
            writer: Mutex::new(wh),
        }
    }

    pub fn new_client(inner: S, target: TargetAddr) -> Self {
        let vs = VlessStream::new_client(inner);
        let (rh, wh) = tokio::io::split(vs);
        Self {
            target,
            reader: Mutex::new(VlessUdpReaderState {
                reader: rh,
                rx_buf: BytesMut::with_capacity(4096),
            }),
            writer: Mutex::new(wh),
        }
    }
}

impl<S: AsyncStream + 'static> AsyncDatagram for VlessUdpDatagram<S> {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if payload.len() > usize::from(u16::MAX) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "vless udp packet exceeds u16 maximum",
                ));
            }
            let mut frame = PooledBuf::acquire(2 + payload.len());
            frame.put_u16(payload.len() as u16);
            frame.put_slice(payload);

            let mut w = self.writer.lock().await;
            w.write_all(&frame).await?;
            w.flush().await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let mut guard = self.reader.lock().await;
            loop {
                if guard.rx_buf.len() >= 2 {
                    let len = usize::from(u16::from_be_bytes([guard.rx_buf[0], guard.rx_buf[1]]));
                    if guard.rx_buf.len() >= 2 + len {
                        guard.rx_buf.advance(2);
                        let payload = guard.rx_buf.split_to(len).freeze();
                        return Ok((payload, self.target.clone()));
                    }
                }
                let VlessUdpReaderState { reader, rx_buf } = &mut *guard;
                rx_buf.reserve(4096);
                let n = reader.read_buf(rx_buf).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "vless udp stream EOF",
                    ));
                }
            }
        })
    }
}

const XUDP_SESSION_ID: u16 = 1;
const XUDP_STATUS_NEW: u8 = 0x01;
const XUDP_STATUS_KEEP: u8 = 0x02;
const XUDP_STATUS_END: u8 = 0x03;
const XUDP_STATUS_KEEPALIVE: u8 = 0x04;
const XUDP_OPT_DATA: u8 = 0x01;
const XUDP_NET_TCP: u8 = 0x01;
const XUDP_NET_UDP: u8 = 0x02;

struct XudpWriterState<S> {
    writer: WriteHalf<S>,
    opened: bool,
}

struct XudpReaderState<S> {
    reader: ReadHalf<S>,
    rx_buf: BytesMut,
    ended: bool,
}

/// Client-side VLESS/VMess Mux.Cool / XUDP full-cone datagram adapter (`Cmd = 0x03` / `v1.mux.cool:666`).
///
/// Frames the first outbound packet as `SessionId = 1, Status = New (0x01), Net = UDP (0x02)` with destination
/// address, frames subsequent packets as `SessionId = 1, Status = Keep (0x02), Net = UDP (0x02)` with per-packet
/// destination address, and decodes server XUDP replies back into `(Bytes, TargetAddr)`.
pub struct VlessXudpDatagram<S> {
    default_target: parking_lot::Mutex<Option<TargetAddr>>,
    reader: Mutex<XudpReaderState<S>>,
    writer: Mutex<XudpWriterState<S>>,
}

impl<S: AsyncStream> VlessXudpDatagram<S> {
    pub fn new(inner: S, initial_target: Option<TargetAddr>) -> Self {
        let (rh, wh) = tokio::io::split(inner);
        Self {
            default_target: parking_lot::Mutex::new(initial_target),
            reader: Mutex::new(XudpReaderState {
                reader: rh,
                rx_buf: BytesMut::with_capacity(4096),
                ended: false,
            }),
            writer: Mutex::new(XudpWriterState {
                writer: wh,
                opened: false,
            }),
        }
    }
}

enum ParsedXudpFrame {
    NeedMore,
    Frame {
        session_id: u16,
        status: u8,
        pkt_addr: Option<TargetAddr>,
        payload: Option<Bytes>,
    },
}

fn try_parse_xudp_frame(rx_buf: &mut BytesMut) -> io::Result<ParsedXudpFrame> {
    if rx_buf.len() < 2 {
        return Ok(ParsedXudpFrame::NeedMore);
    }
    let meta_len = usize::from(u16::from_be_bytes([rx_buf[0], rx_buf[1]]));
    if !(4..=2048).contains(&meta_len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid xudp metadata length {meta_len}"),
        ));
    }
    if rx_buf.len() < 2 + meta_len {
        return Ok(ParsedXudpFrame::NeedMore);
    }

    let session_id = u16::from_be_bytes([rx_buf[2], rx_buf[3]]);
    let status = rx_buf[4];
    let option = rx_buf[5];
    let has_data = (option & XUDP_OPT_DATA) != 0;

    let data_len = if has_data {
        if rx_buf.len() < 2 + meta_len + 2 {
            return Ok(ParsedXudpFrame::NeedMore);
        }
        let dlen = usize::from(u16::from_be_bytes([
            rx_buf[2 + meta_len],
            rx_buf[2 + meta_len + 1],
        ]));
        if rx_buf.len() < 2 + meta_len + 2 + dlen {
            return Ok(ParsedXudpFrame::NeedMore);
        }
        dlen
    } else {
        0
    };

    let mut pkt_addr = None;
    if (status == XUDP_STATUS_NEW || status == XUDP_STATUS_KEEP) && meta_len > 4 {
        let net = rx_buf[2 + 4];
        if net == XUDP_NET_UDP || net == XUDP_NET_TCP {
            let (addr, _consumed) =
                TargetAddr::decode_v2ray_slice(&rx_buf[2 + 5..2 + meta_len])
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            pkt_addr = Some(addr);
        }
    }

    rx_buf.advance(2 + meta_len);
    let payload = if has_data {
        rx_buf.advance(2);
        Some(rx_buf.split_to(data_len).freeze())
    } else {
        None
    };

    Ok(ParsedXudpFrame::Frame {
        session_id,
        status,
        pkt_addr,
        payload,
    })
}

impl<S: AsyncStream + 'static> AsyncDatagram for VlessXudpDatagram<S> {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if payload.len() > usize::from(u16::MAX) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "vless xudp packet exceeds u16 maximum",
                ));
            }

            let mut guard = self.writer.lock().await;
            let status = if !guard.opened {
                let mut def = self.default_target.lock();
                if def.is_none() {
                    *def = Some(target.clone());
                }
                XUDP_STATUS_NEW
            } else {
                XUDP_STATUS_KEEP
            };

            let mut meta = BytesMut::with_capacity(32);
            meta.put_u16(XUDP_SESSION_ID);
            meta.put_u8(status);
            meta.put_u8(XUDP_OPT_DATA);
            meta.put_u8(XUDP_NET_UDP);
            target
                .encode_v2ray(&mut meta)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

            let mut wire = PooledBuf::acquire(2 + meta.len() + 2 + payload.len());
            wire.put_u16(meta.len() as u16);
            wire.put_slice(&meta);
            wire.put_u16(payload.len() as u16);
            wire.put_slice(payload);

            guard.writer.write_all(&wire).await?;
            guard.writer.flush().await?;
            guard.opened = true;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let mut guard = self.reader.lock().await;
            if guard.ended {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "vless xudp session ended",
                ));
            }

            loop {
                match try_parse_xudp_frame(&mut guard.rx_buf)? {
                    ParsedXudpFrame::NeedMore => {
                        let XudpReaderState { reader, rx_buf, .. } = &mut *guard;
                        rx_buf.reserve(4096);
                        let n = reader.read_buf(rx_buf).await?;
                        if n == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "vless xudp stream EOF",
                            ));
                        }
                    }
                    ParsedXudpFrame::Frame {
                        session_id,
                        status,
                        pkt_addr,
                        payload: payload_opt,
                    } => match status {
                        XUDP_STATUS_KEEPALIVE => continue,
                        XUDP_STATUS_END => {
                            if session_id == XUDP_SESSION_ID {
                                guard.ended = true;
                                if let Some(payload) = payload_opt
                                    && !payload.is_empty()
                                {
                                    let addr = pkt_addr
                                        .or_else(|| self.default_target.lock().clone())
                                        .unwrap_or_else(|| TargetAddr::new("0.0.0.0", 0));
                                    return Ok((payload, addr));
                                }
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "vless xudp session ended",
                                ));
                            }
                        }
                        XUDP_STATUS_NEW | XUDP_STATUS_KEEP => {
                            if session_id == XUDP_SESSION_ID {
                                if let Some(ref addr) = pkt_addr {
                                    let mut def = self.default_target.lock();
                                    if def.is_none() {
                                        *def = Some(addr.clone());
                                    }
                                }
                                if let Some(payload) = payload_opt {
                                    let addr = pkt_addr
                                        .or_else(|| self.default_target.lock().clone())
                                        .unwrap_or_else(|| TargetAddr::new("0.0.0.0", 0));
                                    return Ok((payload, addr));
                                }
                            }
                        }
                        other => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unknown vless xudp frame status {other}"),
                            ));
                        }
                    },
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
    async fn test_vless_stream_split_poll_read_never_steals_write_waker_when_backpressured() {
        // Tiny 4-byte duplex pipe forces immediate write backpressure (`Poll::Pending`) on first coalesced write.
        let (mut cli_pipe, srv_pipe) = tokio::io::duplex(4);
        let srv_vless = VlessStream::new_server(srv_pipe);
        let (mut srv_rd, mut srv_wr) = tokio::io::split(srv_vless);

        // Writer task queues `[0x00, 0x00] + b"0123456789"` (12B > 4B) and parks in `flush()`.
        let writer_task = tokio::spawn(async move {
            srv_wr.write_all(b"0123456789").await.unwrap();
            srv_wr.flush().await.unwrap();
            srv_wr
        });

        // Yield so `writer_task` registers its write waker in `duplex`, then start a concurrent `poll_read`
        // on `srv_rd` (which uses a separate reader task waker via `tokio::io::split`).
        tokio::task::yield_now().await;
        let reader_task = tokio::spawn(async move {
            let mut rbuf = [0u8; 4];
            srv_rd.read_exact(&mut rbuf).await.unwrap();
            rbuf
        });
        tokio::task::yield_now().await;

        // Drain all 12 bytes from client side; if `poll_read` stole the write waker, `writer_task` would deadlock!
        let mut received = [0u8; 12];
        tokio::time::timeout(Duration::from_secs(2), cli_pipe.read_exact(&mut received))
            .await
            .expect("VlessStream writer hung because poll_read stole the write waker")
            .unwrap();
        assert_eq!(&received[..2], &[0x00, 0x00]);
        assert_eq!(&received[2..], b"0123456789");

        let _ = tokio::time::timeout(Duration::from_secs(2), writer_task)
            .await
            .expect("VlessStream flush must complete once pipe drains")
            .unwrap();
        cli_pipe.write_all(b"ping").await.unwrap();
        let rbuf = reader_task.await.unwrap();
        assert_eq!(&rbuf, b"ping");
    }
}
