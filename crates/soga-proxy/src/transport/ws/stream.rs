use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::BoxStream;

const OPCODE_CONTINUATION: u8 = 0x00;
const OPCODE_TEXT: u8 = 0x01;
const OPCODE_BINARY: u8 = 0x02;
const OPCODE_CLOSE: u8 = 0x08;
const OPCODE_PING: u8 = 0x09;
const OPCODE_PONG: u8 = 0x0A;

const MAX_WS_FRAME_PAYLOAD: usize = 4 * 1024 * 1024;
const MAX_OUTGOING_CHUNK: usize = 16 * 1024;

/// Applies 4-byte RFC 6455 XOR masking key in place.
#[inline]
pub fn apply_ws_mask(data: &mut [u8], mask: [u8; 4]) {
    let mask_u32 = u32::from_ne_bytes(mask);
    if mask_u32 == 0 {
        return;
    }
    for (idx, byte) in data.iter_mut().enumerate() {
        *byte ^= mask[idx & 3];
    }
}

/// Encodes a single RFC 6455 WebSocket frame into `dst`.
pub fn encode_ws_frame(opcode: u8, payload: &[u8], mask_client: bool, dst: &mut BytesMut) {
    let len = payload.len();
    dst.reserve(14 + len);
    dst.put_u8(0x80 | (opcode & 0x0F)); // FIN = 1

    let mask_bit = if mask_client { 0x80 } else { 0x00 };
    if len <= 125 {
        dst.put_u8(mask_bit | (len as u8));
    } else if len <= u16::MAX as usize {
        dst.put_u8(mask_bit | 126);
        dst.put_u16(len as u16);
    } else {
        dst.put_u8(mask_bit | 127);
        dst.put_u64(len as u64);
    }

    if mask_client {
        let mut mask = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask);
        dst.put_slice(&mask);
        let start = dst.len();
        dst.put_slice(payload);
        apply_ws_mask(&mut dst[start..start + len], mask);
    } else {
        dst.put_slice(payload);
    }
}

/// Attempt to decode a single RFC 6455 frame from `src`.
/// Returns `Ok(Some((opcode, fin, unmasked_payload)))` when a full frame is present.
pub fn try_decode_ws_frame(src: &mut BytesMut) -> io::Result<Option<(u8, bool, Bytes)>> {
    if src.len() < 2 {
        return Ok(None);
    }

    let b0 = src[0];
    let b1 = src[1];
    let fin = (b0 & 0x80) != 0;
    let opcode = b0 & 0x0F;
    let masked = (b1 & 0x80) != 0;
    let len_code = (b1 & 0x7F) as usize;

    let mut hdr_len = 2usize;
    let payload_len = if len_code <= 125 {
        len_code
    } else if len_code == 126 {
        if src.len() < 4 {
            return Ok(None);
        }
        hdr_len += 2;
        u16::from_be_bytes([src[2], src[3]]) as usize
    } else {
        if src.len() < 10 {
            return Ok(None);
        }
        hdr_len += 8;
        let raw_len = u64::from_be_bytes(src[2..10].try_into().unwrap());
        if opcode >= 0x08 && (!fin || raw_len > 125) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid websocket control frame",
            ));
        }
        if raw_len > MAX_WS_FRAME_PAYLOAD as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("WebSocket frame exceeds limit: {raw_len}"),
            ));
        }
        raw_len as usize
    };

    if opcode >= 0x08 && (!fin || payload_len > 125) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid websocket control frame",
        ));
    }

    if payload_len > MAX_WS_FRAME_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("WebSocket frame exceeds limit: {payload_len}"),
        ));
    }

    let mask_offset = hdr_len;
    if masked {
        hdr_len += 4;
    }

    let total_len = hdr_len + payload_len;
    if src.len() < total_len {
        return Ok(None);
    }

    let mask = if masked {
        [
            src[mask_offset],
            src[mask_offset + 1],
            src[mask_offset + 2],
            src[mask_offset + 3],
        ]
    } else {
        [0u8; 4]
    };

    src.advance(hdr_len);
    let mut payload = src.split_to(payload_len);
    if masked {
        apply_ws_mask(&mut payload, mask);
    }

    let out_bytes = if opcode >= 0x08 {
        // Detach <= 125B control payloads so `pending_pong` never pins `read_raw`'s 16 KiB backing buffer.
        Bytes::copy_from_slice(&payload)
    } else {
        payload.freeze()
    };

    Ok(Some((opcode, fin, out_bytes)))
}

/// Full RFC 6455 asynchronous WebSocket byte stream (, dispatch table).
///
/// Supports Binary (`0x02`), Text (`0x01`), and Continuation (`0x00`) data frames,
/// client 4-byte XOR masking, automatic `Ping (0x09) -> Pong (0x0A)` replies, and graceful `Close (0x08)`.
pub struct WsStream<S = BoxStream> {
    inner: S,
    is_client: bool,
    read_raw: BytesMut,
    decoded_queue: VecDeque<Bytes>,
    write_buf: BytesMut,
    control_outbox: BytesMut,
    pending_pong: Option<Bytes>,
    write_waker: Option<Waker>,
    control_woke_writer: bool,
    read_eof: bool,
    close_sent: bool,
}

impl<S> WsStream<S> {
    /// Creates a new `WsStream` with any trailing bytes pre-read right after the HTTP `101` response/request.
    pub fn new(inner: S, is_client: bool, pre_read_wire_bytes: Bytes) -> Self {
        let mut read_raw = BytesMut::with_capacity(16 * 1024);
        if !pre_read_wire_bytes.is_empty() {
            read_raw.extend_from_slice(&pre_read_wire_bytes);
        }
        Self {
            inner,
            is_client,
            read_raw,
            decoded_queue: VecDeque::new(),
            write_buf: BytesMut::with_capacity(16 * 1024),
            control_outbox: BytesMut::new(),
            pending_pong: None,
            write_waker: None,
            control_woke_writer: false,
            read_eof: false,
            close_sent: false,
        }
    }

    #[inline]
    fn set_write_waker(&mut self, waker: &Waker) {
        if !self.write_waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            self.write_waker = Some(waker.clone());
            self.control_woke_writer = false;
        }
    }

    #[inline]
    fn clear_write_waker(&mut self) {
        self.write_waker = None;
        self.control_woke_writer = false;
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

impl<S: AsyncWrite + Unpin> WsStream<S> {
    #[inline]
    fn has_pending_control(&self) -> bool {
        !self.control_outbox.is_empty() || (!self.close_sent && self.pending_pong.is_some())
    }

    fn poll_drain_outboxes(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "WebSocket underlying write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_buf.advance(n),
            }
        }
        if !self.write_buf.is_empty() {
            // unreachable, kept explicit
        } else {
            self.write_buf.clear();
        }

        loop {
            if self.control_outbox.is_empty() {
                self.control_outbox.clear();
                if !self.close_sent
                    && let Some(pong_payload) = self.pending_pong.take()
                {
                    encode_ws_frame(
                        OPCODE_PONG,
                        &pong_payload,
                        self.is_client,
                        &mut self.control_outbox,
                    );
                } else {
                    break;
                }
            }

            while !self.control_outbox.is_empty() {
                match Pin::new(&mut self.inner).poll_write(cx, &self.control_outbox) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "WebSocket control write returned 0",
                        )));
                    }
                    Poll::Ready(Ok(n)) => self.control_outbox.advance(n),
                }
            }
            self.control_outbox.clear();
        }

        self.control_woke_writer = false;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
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

            if this.read_eof {
                return Poll::Ready(Ok(()));
            }

            let mut newly_queued_control = false;
            while let Some((opcode, _fin, payload)) = try_decode_ws_frame(&mut this.read_raw)? {
                match opcode {
                    OPCODE_BINARY | OPCODE_TEXT | OPCODE_CONTINUATION => {
                        if !payload.is_empty() {
                            this.decoded_queue.push_back(payload);
                        }
                    }
                    OPCODE_PING => {
                        // Single-slot Pong coalescing (`..`): overwrite any unsent
                        // `pending_pong` so Ping floods under slow/blocked writes consume O(1) RAM.
                        if !this.close_sent {
                            this.pending_pong = Some(payload);
                            newly_queued_control = true;
                        }
                    }
                    OPCODE_PONG => {}
                    OPCODE_CLOSE => {
                        this.read_eof = true;
                        this.pending_pong = None;
                        if !this.close_sent {
                            this.close_sent = true;
                            encode_ws_frame(
                                OPCODE_CLOSE,
                                &[],
                                this.is_client,
                                &mut this.control_outbox,
                            );
                            newly_queued_control = true;
                        }
                        break;
                    }
                    other => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unsupported WebSocket opcode 0x{other:02x}"),
                        )));
                    }
                }
            }

            if this.has_pending_control() {
                if let Some(ref w) = this.write_waker {
                    // Never clobber an active suspended writer's waker on `inner`, and never
                    // self-wake when read and write share the same single-task waker.
                    if newly_queued_control
                        && !this.control_woke_writer
                        && !w.will_wake(cx.waker())
                    {
                        this.control_woke_writer = true;
                        w.wake_by_ref();
                    }
                } else if this.write_buf.is_empty() {
                    let _ = this.poll_drain_outboxes(cx);
                    let _ = Pin::new(&mut this.inner).poll_flush(cx);
                }
            }

            if !this.decoded_queue.is_empty() || this.read_eof {
                continue;
            }

            this.read_raw.reserve(4096);
            let mut tmp = [0u8; 4096];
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
                                "truncated WebSocket frame at EOF",
                            )));
                        }
                        this.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.read_raw.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if !this.write_buf.is_empty() || this.has_pending_control() {
            match this.poll_drain_outboxes(cx) {
                Poll::Pending => {
                    this.set_write_waker(cx.waker());
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    this.clear_write_waker();
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {}
            }
        }

        if buf.is_empty() {
            this.clear_write_waker();
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf.len().min(MAX_OUTGOING_CHUNK);
        encode_ws_frame(
            OPCODE_BINARY,
            &buf[..chunk_len],
            this.is_client,
            &mut this.write_buf,
        );

        if let Poll::Ready(Err(e)) = this.poll_drain_outboxes(cx) {
            this.clear_write_waker();
            return Poll::Ready(Err(e));
        }
        this.clear_write_waker();
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_outboxes(cx) {
            Poll::Pending => {
                this.set_write_waker(cx.waker());
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => {
                this.clear_write_waker();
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
                this.clear_write_waker();
                Poll::Ready(res)
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.close_sent {
            this.close_sent = true;
            this.pending_pong = None;
            encode_ws_frame(
                OPCODE_CLOSE,
                &[],
                this.is_client,
                &mut this.control_outbox,
            );
        }
        match this.poll_drain_outboxes(cx) {
            Poll::Pending => {
                this.set_write_waker(cx.waker());
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => {
                this.clear_write_waker();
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
                this.clear_write_waker();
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
    async fn test_ws_stream_masking_ping_pong_and_large_frames() {
        let (c_raw, s_raw) = tokio::io::duplex(64 * 1024);
        let mut client = WsStream::new(c_raw, true, Bytes::new());
        let mut server = WsStream::new(s_raw, false, Bytes::new());

        // Inject a client Ping frame directly into server's read buffer to verify automatic Pong!
        let mut ping_wire = BytesMut::new();
        encode_ws_frame(OPCODE_PING, b"keepalive", true, &mut ping_wire);
        let payload = vec![0x5Au8; 20_000]; // spans 16 KiB + 4 KiB frames (tests 16-bit length & masking)

        let srv_task = tokio::spawn(async move {
            let mut got = vec![0u8; 20_000];
            server.read_exact(&mut got).await.unwrap();
            assert_eq!(got.len(), 20_000);
            assert!(got.iter().all(|&b| b == 0x5A));
            server.write_all(b"ws-response-ok").await.unwrap();
            server.shutdown().await.unwrap();
        });

        client.inner_mut().write_all(&ping_wire).await.unwrap();
        client.write_all(&payload).await.unwrap();
        client.flush().await.unwrap();

        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"ws-response-ok");

        srv_task.await.unwrap();
    }

    #[test]
    fn test_ws_control_frame_125b_and_fin_validation() {
        // 1. 126-byte PING must fail with exact `"invalid websocket control frame"`
        let mut oversized_ping = BytesMut::new();
        encode_ws_frame(OPCODE_PING, &[0x41u8; 126], true, &mut oversized_ping);
        let err = try_decode_ws_frame(&mut oversized_ping).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "invalid websocket control frame");

        // 2. Fragmented (`FIN = 0`) PING must fail with exact `"invalid websocket control frame"`
        let mut frag_ping = BytesMut::from(&[0x09u8, 0x04, b'p', b'i', b'n', b'g'][..]);
        let err_frag = try_decode_ws_frame(&mut frag_ping).unwrap_err();
        assert_eq!(err_frag.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err_frag.to_string(), "invalid websocket control frame");

        // 3. 125-byte FIN=1 PING remains valid
        let mut max_valid_ping = BytesMut::new();
        encode_ws_frame(OPCODE_PING, &[0x42u8; 125], false, &mut max_valid_ping);
        let (op, fin, body) = try_decode_ws_frame(&mut max_valid_ping).unwrap().unwrap();
        assert_eq!(op, OPCODE_PING);
        assert!(fin);
        assert_eq!(body.len(), 125);
    }

    struct BlockableTransport {
        rx: VecDeque<u8>,
        tx: Vec<u8>,
        write_blocked: bool,
    }

    impl AsyncRead for BlockableTransport {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.rx.is_empty() {
                return Poll::Pending;
            }
            let take = self.rx.len().min(buf.remaining());
            for _ in 0..take {
                buf.put_slice(&[self.rx.pop_front().unwrap()]);
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for BlockableTransport {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.write_blocked {
                return Poll::Pending;
            }
            self.tx.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.write_blocked {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn test_ws_5000_ping_flood_under_blocked_write_coalesces_single_pong() {
        use std::task::{RawWaker, RawWakerVTable, Waker};

        fn noop_waker() -> Waker {
            fn clone(_: *const ()) -> RawWaker {
                RawWaker::new(std::ptr::null(), &VTABLE)
            }
            fn noop(_: *const ()) {}
            static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
            unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
        }

        let mut wire_pings = BytesMut::new();
        // Feed 5,000 PING frames in 100 chunks of 50 frames while the write side is completely blocked!
        let transport = BlockableTransport {
            rx: VecDeque::new(),
            tx: Vec::new(),
            write_blocked: true,
        };
        let mut ws = WsStream::new(transport, false, Bytes::new());
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        for idx in 0..5_000u32 {
            wire_pings.clear();
            let tag = format!("ping-{idx:04}");
            encode_ws_frame(OPCODE_PING, tag.as_bytes(), true, &mut wire_pings);
            ws.inner_mut().rx.extend(&wire_pings[..]);

            let mut out = [0u8; 64];
            let mut rb = ReadBuf::new(&mut out);
            assert!(matches!(Pin::new(&mut ws).poll_read(&mut cx, &mut rb), Poll::Pending));

            assert!(
                ws.control_outbox.len() <= 139,
                "control_outbox exceeded single control frame bound: {}",
                ws.control_outbox.len()
            );
            assert!(
                ws.control_outbox.capacity() <= 256,
                "control_outbox capacity grew unboundedly at ping #{idx}: {}",
                ws.control_outbox.capacity()
            );
            assert!(
                ws.read_raw.capacity() <= 32 * 1024,
                "read_raw capacity grew unboundedly at ping #{idx}: {}",
                ws.read_raw.capacity()
            );
        }

        // Unblock writes and flush: the in-flight first Pong AND the latest coalesced Pong (`ping-4999`) must flush cleanly!
        ws.inner_mut().write_blocked = false;
        assert!(matches!(Pin::new(&mut ws).poll_flush(&mut cx), Poll::Ready(Ok(()))));
        assert!(ws.control_outbox.is_empty());
        assert!(ws.pending_pong.is_none());

        let mut sent_wire = BytesMut::from(&ws.inner().tx[..]);
        let mut decoded_pongs = Vec::new();
        while let Some((op, fin, body)) = try_decode_ws_frame(&mut sent_wire).unwrap() {
            assert_eq!(op, OPCODE_PONG);
            assert!(fin);
            decoded_pongs.push(body);
        }
        assert!(decoded_pongs.len() <= 2);
        assert_eq!(decoded_pongs.last().unwrap().as_ref(), b"ping-4999");
    }

    #[test]
    fn test_ws_poll_write_blocked_then_pong_drain_and_smaller_buf_no_dup_no_panic() {
        use std::task::{RawWaker, RawWakerVTable, Waker};

        fn noop_waker() -> Waker {
            fn clone(_: *const ()) -> RawWaker {
                RawWaker::new(std::ptr::null(), &VTABLE)
            }
            fn noop(_: *const ()) {}
            static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
            unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
        }

        let transport = BlockableTransport {
            rx: VecDeque::new(),
            tx: Vec::new(),
            write_blocked: true,
        };
        let mut ws = WsStream::new(transport, false, Bytes::new());
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        // 1. Write 100 bytes while underlying transport is blocked: immediately commits into write_buf and returns Ok(100)!
        let big = [0xAAu8; 100];
        assert_eq!(
            match Pin::new(&mut ws).poll_write(&mut cx, &big) {
                Poll::Ready(Ok(n)) => n,
                other => panic!("expected Ready(Ok(100)), got {other:?}"),
            },
            100
        );

        // 2. While still blocked, subsequent write with smaller buffer returns Pending (backpressure preserved).
        let small = [0xBBu8; 5];
        assert!(matches!(
            Pin::new(&mut ws).poll_write(&mut cx, &small),
            Poll::Pending
        ));

        // 3. Unblock transport and trigger poll_read with an incoming Ping (drains write_buf + Pong!).
        let mut ping_wire = BytesMut::new();
        encode_ws_frame(OPCODE_PING, b"hi", true, &mut ping_wire);
        ws.inner_mut().rx.extend(&ping_wire[..]);
        ws.inner_mut().write_blocked = false;
        let mut rbuf = [0u8; 16];
        let mut rb = ReadBuf::new(&mut rbuf);
        let _ = Pin::new(&mut ws).poll_read(&mut cx, &mut rb);

        // 4. Now write the smaller 5-byte buffer: must return Ok(5) (<= small.len()) and emit NO duplicate 100-byte frame!
        assert_eq!(
            match Pin::new(&mut ws).poll_write(&mut cx, &small) {
                Poll::Ready(Ok(n)) => n,
                other => panic!("expected Ready(Ok(5)), got {other:?}"),
            },
            5
        );

        let mut wire = BytesMut::from(&ws.inner().tx[..]);
        let (op1, _, b1) = try_decode_ws_frame(&mut wire).unwrap().unwrap();
        assert_eq!(op1, OPCODE_BINARY);
        assert_eq!(b1.as_ref(), &big[..]);

        let (op2, _, b2) = try_decode_ws_frame(&mut wire).unwrap().unwrap();
        assert_eq!(op2, OPCODE_PONG);
        assert_eq!(b2.as_ref(), b"hi");

        let (op3, _, b3) = try_decode_ws_frame(&mut wire).unwrap().unwrap();
        assert_eq!(op3, OPCODE_BINARY);
        assert_eq!(b3.as_ref(), &small[..]);
        assert!(wire.is_empty());
    }

    #[tokio::test]
    async fn test_ws_split_duplex64_concurrent_read_and_ping_never_clobbers_write_waker() {
        use std::time::Duration;

        let (c_raw, s_raw) = tokio::io::duplex(64);
        let mut cli = WsStream::new(c_raw, true, Bytes::new());
        let srv = WsStream::new(s_raw, false, Bytes::new());
        let (mut srv_rd, mut srv_wr) = tokio::io::split(srv);

        let large = vec![0x6Bu8; 8192];
        let expected = large.clone();

        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let writer_task = tokio::spawn(async move {
            let _ = started_tx.send(());
            srv_wr.write_all(&large).await.unwrap();
            srv_wr.flush().await.unwrap();
            srv_wr.shutdown().await.unwrap();
        });

        started_rx.await.unwrap();
        tokio::task::yield_now().await;

        let reader_task = tokio::spawn(async move {
            let mut got = [0u8; 5];
            srv_rd.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello");
        });

        tokio::task::yield_now().await;
        // Inject a client Ping + Binary data frame while `srv_wr` is blocked on the full 64B pipe!
        let mut ping_and_data = BytesMut::new();
        encode_ws_frame(OPCODE_PING, b"k", true, &mut ping_and_data);
        encode_ws_frame(OPCODE_BINARY, b"hello", true, &mut ping_and_data);
        cli.inner_mut().write_all(&ping_and_data).await.unwrap();
        reader_task.await.unwrap();

        let mut downloaded = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), cli.read_to_end(&mut downloaded))
            .await
            .expect("WsStream split write task deadlocked on clobbered write_waker")
            .unwrap();
        writer_task.await.unwrap();
        assert_eq!(downloaded, expected);
    }

    #[tokio::test]
    async fn test_ws_single_task_blocked_duplex64_ping_never_self_wakes() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Wake, Waker};

        struct CountingWake(AtomicUsize);

        impl Wake for CountingWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }

            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let (mut cli_raw, srv_raw) = tokio::io::duplex(64);
        let mut srv = WsStream::new(srv_raw, false, Bytes::new());

        let wake_state = Arc::new(CountingWake(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wake_state));
        let mut cx = Context::from_waker(&waker);

        // 1. Fill the 64-byte duplex pipe from the server side and suspend `poll_write`,
        // registering the single-task waker as `srv.write_waker`.
        let chunk = [0x55u8; 256];
        assert!(matches!(
            Pin::new(&mut srv).poll_write(&mut cx, &chunk),
            Poll::Ready(Ok(256))
        ));
        assert!(matches!(
            Pin::new(&mut srv).poll_write(&mut cx, &chunk),
            Poll::Pending
        ));
        assert!(srv.write_waker.is_some());
        assert_eq!(wake_state.0.load(Ordering::SeqCst), 0);

        // 2. Client stops reading downlink and sends a WebSocket PING frame.
        let mut ping_wire = BytesMut::new();
        encode_ws_frame(OPCODE_PING, b"ping-probe", true, &mut ping_wire);
        cli_raw.write_all(&ping_wire).await.unwrap();
        cli_raw.flush().await.unwrap();

        // 3. Single-task relay polls BOTH `poll_write` and `poll_read` with the SAME `cx`
        // across repeated polls: must return `Poll::Pending` with ZERO self-wakes!
        for _ in 0..3 {
            let wr_poll = Pin::new(&mut srv).poll_write(&mut cx, &chunk);
            assert!(matches!(wr_poll, Poll::Pending));

            let mut rbuf_mem = [0u8; 64];
            let mut rb = ReadBuf::new(&mut rbuf_mem);
            let rd_poll = Pin::new(&mut srv).poll_read(&mut cx, &mut rb);
            assert!(matches!(rd_poll, Poll::Pending));
            assert_eq!(rb.filled().len(), 0);
            assert_eq!(
                wake_state.0.load(Ordering::SeqCst),
                0,
                "single-task poll_read after PING under full write pipe must never self-wake"
            );
        }
        assert!(srv.has_pending_control());

        // 4. Once client resumes draining downlink, the single-task waker IS woken by the pipe
        // and flushes both the queued binary frame and the coalesced PONG cleanly.
        let mut drained_raw = [0u8; 512];
        let n = cli_raw.read(&mut drained_raw).await.unwrap();
        assert!(n > 0);
        assert!(
            wake_state.0.load(Ordering::SeqCst) >= 1,
            "underlying pipe drain must wake the suspended single-task waker"
        );
    }
}
