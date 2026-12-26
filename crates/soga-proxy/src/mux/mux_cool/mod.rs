pub mod xudp;

use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::task::{Context, Poll};

use anyhow::{Result, bail};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use parking_lot::Mutex as SyncMutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_util::sync::{CancellationToken, PollSender};

use self::xudp::{
    DETACHED_XUDP_SESSION_ID, GlobalXudpLease, XudpDatagram, XudpGlobalRegistry,
    XudpInboundPacket, XudpSplitTransport, non_zero_global_id,
};
use crate::buffer::PooledBuf;
use crate::{BoxStream, ConnectionMeta, InboundOutcome, TargetAddr};

/// Mux.Cool `Option` flag indicating a `[DataLen: u16 BE][Payload]` block follows the metadata (`0x01`).
pub const MUX_OPTION_DATA: u8 = 0x01;
/// Mux.Cool `Option` flag indicating abnormal reset / error on `End` (`0x02`).
pub const MUX_OPTION_ERROR: u8 = 0x02;

/// Per-substream bounded receive window budget (`256 KiB = 262,144 B`) exerting async backpressure.
pub const MUX_SUBSTREAM_WINDOW_BYTES: usize = 256 * 1024;
/// Maximum payload bytes packed into a single `Mux.Cool` TCP `Keep` wire frame (`16,128 B = 0x3F00`, `<= u16::MAX`).
pub const MUX_MAX_FRAME_PAYLOAD_BYTES: usize = 16_128;

/// V2Ray / Xray `Mux.Cool` session status byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MuxStatus {
    New = 0x01,
    Keep = 0x02,
    End = 0x03,
    KeepAlive = 0x04,
}

impl MuxStatus {
    pub fn from_byte(b: u8) -> io::Result<Self> {
        match b {
            0x01 => Ok(Self::New),
            0x02 => Ok(Self::Keep),
            0x03 => Ok(Self::End),
            0x04 => Ok(Self::KeepAlive),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid mux status {other}"),
            )),
        }
    }
}

/// Mux.Cool network transport type (`0x01 = TCP`, `0x02 = UDP`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MuxNetwork {
    Tcp = 0x01,
    Udp = 0x02,
}

impl MuxNetwork {
    pub fn from_byte(b: u8) -> io::Result<Self> {
        match b {
            0x01 => Ok(Self::Tcp),
            0x02 => Ok(Self::Udp),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid Mux.Cool network byte 0x{other:02x}"),
            )),
        }
    }
}

/// Decoded V2Ray/Xray `Mux.Cool` + `XUDP` wire frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MuxFrame {
    pub session_id: u16,
    pub status: MuxStatus,
    pub option: u8,
    pub network: Option<MuxNetwork>,
    pub target: Option<TargetAddr>,
    pub global_id: Option<[u8; 8]>,
    pub payload: Bytes,
}

impl MuxFrame {
    pub fn new_tcp(session_id: u16, target: TargetAddr, initial_data: Bytes) -> Self {
        let option = if initial_data.is_empty() {
            0
        } else {
            MUX_OPTION_DATA
        };
        Self {
            session_id,
            status: MuxStatus::New,
            option,
            network: Some(MuxNetwork::Tcp),
            target: Some(target),
            global_id: None,
            payload: initial_data,
        }
    }

    pub fn new_udp(
        session_id: u16,
        target: TargetAddr,
        global_id: Option<[u8; 8]>,
        payload: Bytes,
    ) -> Self {
        Self {
            session_id,
            status: MuxStatus::New,
            option: MUX_OPTION_DATA,
            network: Some(MuxNetwork::Udp),
            target: Some(target),
            global_id,
            payload,
        }
    }

    pub fn keep_tcp(session_id: u16, data: Bytes) -> Self {
        Self {
            session_id,
            status: MuxStatus::Keep,
            option: MUX_OPTION_DATA,
            network: None,
            target: None,
            global_id: None,
            payload: data,
        }
    }

    pub fn keep_udp(
        session_id: u16,
        target: TargetAddr,
        global_id: Option<[u8; 8]>,
        payload: Bytes,
    ) -> Self {
        Self {
            session_id,
            status: MuxStatus::Keep,
            option: MUX_OPTION_DATA,
            network: Some(MuxNetwork::Udp),
            target: Some(target),
            global_id,
            payload,
        }
    }

    pub fn end(session_id: u16, is_error: bool) -> Self {
        Self {
            session_id,
            status: MuxStatus::End,
            option: if is_error { MUX_OPTION_ERROR } else { 0 },
            network: None,
            target: None,
            global_id: None,
            payload: Bytes::new(),
        }
    }

    pub fn keep_alive() -> Self {
        Self {
            session_id: 0,
            status: MuxStatus::KeepAlive,
            option: 0,
            network: None,
            target: None,
            global_id: None,
            payload: Bytes::new(),
        }
    }

    /// Serializes this `Mux.Cool` / `XUDP` frame into `out`.
    pub fn encode(&self, out: &mut BytesMut) -> Result<()> {
        if self.payload.len() > u16::MAX as usize {
            bail!(
                "Mux.Cool frame payload exceeds 65535 bytes: {}",
                self.payload.len()
            );
        }

        let mut meta = BytesMut::with_capacity(64);
        meta.put_u16(self.session_id);
        meta.put_u8(self.status as u8);
        let mut opt = self.option;
        if !self.payload.is_empty() {
            opt |= MUX_OPTION_DATA;
        }
        meta.put_u8(opt);

        if matches!(self.status, MuxStatus::New | MuxStatus::Keep)
            && let (Some(net), Some(addr)) = (self.network, &self.target)
        {
            meta.put_u8(net as u8);
            addr.encode_v2ray(&mut meta)?;
            if net == MuxNetwork::Udp
                && let Some(gid) = &self.global_id
            {
                meta.put_slice(gid);
            }
        }

        if meta.len() > u16::MAX as usize {
            bail!("Mux.Cool metadata too large: {}", meta.len());
        }

        out.reserve(2 + meta.len() + 2 + self.payload.len());
        out.put_u16(meta.len() as u16);
        out.put_slice(&meta);

        if (opt & MUX_OPTION_DATA) != 0 {
            out.put_u16(self.payload.len() as u16);
            out.put_slice(&self.payload);
        }

        Ok(())
    }

    /// Reads and decodes one `Mux.Cool` / `XUDP` frame from `reader`.
    /// Returns `Ok(None)` on clean stream EOF before the 2-byte `MetaLen` prefix.
    pub async fn read_from<R: AsyncRead + Unpin + ?Sized>(
        reader: &mut R,
    ) -> io::Result<Option<Self>> {
        let mut len_buf = [0u8; 2];
        match reader.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }

        let meta_len = u16::from_be_bytes(len_buf) as usize;
        if meta_len < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid mux metadata length {meta_len}"),
            ));
        }

        let mut meta = PooledBuf::acquire_zeroed(meta_len);
        reader.read_exact(&mut meta[..meta_len]).await?;

        let session_id = u16::from_be_bytes([meta[0], meta[1]]);
        let status = MuxStatus::from_byte(meta[2])?;
        let option = meta[3];

        let mut network = None;
        let mut target = None;
        let mut global_id = None;

        if meta_len > 4 && matches!(status, MuxStatus::New | MuxStatus::Keep) {
            let net = MuxNetwork::from_byte(meta[4])?;
            network = Some(net);
            let (addr, consumed) = TargetAddr::decode_v2ray_slice(&meta[5..meta_len])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            target = Some(addr);
            let rem_offset = 5 + consumed;
            // XUDP appends an 8-byte GlobalID right after the V2Ray destination address on `New` frames.
            if net == MuxNetwork::Udp && meta_len >= rem_offset + 8 {
                let mut gid = [0u8; 8];
                gid.copy_from_slice(&meta[rem_offset..rem_offset + 8]);
                global_id = Some(gid);
            }
        }

        let payload = if (option & MUX_OPTION_DATA) != 0 {
            let data_len = reader.read_u16().await? as usize;
            if data_len > 0 {
                let mut data = BytesMut::with_capacity(data_len);
                while data.len() < data_len {
                    let rem = (data_len - data.len()) as u64;
                    let n = (&mut *reader).take(rem).read_buf(&mut data).await?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "early eof while reading mux frame payload",
                        ));
                    }
                }
                data.freeze()
            } else {
                Bytes::new()
            }
        } else {
            Bytes::new()
        };

        Ok(Some(Self {
            session_id,
            status,
            option,
            network,
            target,
            global_id,
            payload,
        }))
    }
}

#[derive(Default)]
pub(crate) struct PendingMuxCloses {
    queue: SyncMutex<VecDeque<MuxFrame>>,
    notify: Notify,
}

impl PendingMuxCloses {
    pub(crate) fn push(&self, frame: MuxFrame) {
        self.queue.lock().push_back(frame);
        self.notify.notify_one();
    }

    pub(crate) fn pop(&self) -> Option<MuxFrame> {
        self.queue.lock().pop_front()
    }
}

pub(crate) fn enqueue_mux_frame_reliable(
    out_tx: &mpsc::Sender<MuxFrame>,
    pending_closes: Option<&Arc<PendingMuxCloses>>,
    frame: MuxFrame,
) {
    if let Err(mpsc::error::TrySendError::Full(frame)) = out_tx.try_send(frame) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let tx = out_tx.clone();
            let closes = pending_closes.cloned();
            handle.spawn(async move {
                if let Err(mpsc::error::SendError(f)) = tx.send(frame).await
                    && let Some(c) = closes
                {
                    c.push(f);
                }
            });
        } else if let Some(closes) = pending_closes {
            closes.push(frame);
        }
    }
}

pub(crate) struct InboundTcpChunk {
    data: Bytes,
    _permit: Option<OwnedSemaphorePermit>,
}

/// Multiplexed TCP sub-stream with per-stream semaphore backpressure.
pub struct MuxTcpSubStream {
    session_id: u16,
    rx: mpsc::UnboundedReceiver<io::Result<InboundTcpChunk>>,
    current: Option<InboundTcpChunk>,
    out_tx: mpsc::Sender<MuxFrame>,
    poll_sender: PollSender<MuxFrame>,
    pending_closes: Arc<PendingMuxCloses>,
    window: Arc<Semaphore>,
    peer_closed: Arc<AtomicBool>,
    eof: bool,
    closed_tx: bool,
}

impl MuxTcpSubStream {
    pub(crate) fn new(
        session_id: u16,
        rx: mpsc::UnboundedReceiver<io::Result<InboundTcpChunk>>,
        out_tx: mpsc::Sender<MuxFrame>,
        pending_closes: Arc<PendingMuxCloses>,
        window: Arc<Semaphore>,
        peer_closed: Arc<AtomicBool>,
    ) -> Self {
        let poll_sender = PollSender::new(out_tx.clone());
        Self {
            session_id,
            rx,
            current: None,
            out_tx,
            poll_sender,
            pending_closes,
            window,
            peer_closed,
            eof: false,
            closed_tx: false,
        }
    }

    #[inline]
    pub const fn session_id(&self) -> u16 {
        self.session_id
    }
}

impl Drop for MuxTcpSubStream {
    fn drop(&mut self) {
        self.window.close();
        if !self.closed_tx {
            self.closed_tx = true;
            self.poll_sender.abort_send();
            if !self.peer_closed.load(Ordering::Acquire) {
                enqueue_mux_frame_reliable(
                    &self.out_tx,
                    Some(&self.pending_closes),
                    MuxFrame::end(self.session_id, false),
                );
            }
        }
    }
}

impl AsyncRead for MuxTcpSubStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if let Some(mut chunk) = this.current.take()
                && !chunk.data.is_empty()
            {
                let take = chunk.data.len().min(buf.remaining());
                buf.put_slice(&chunk.data[..take]);
                chunk.data.advance(take);
                if !chunk.data.is_empty() {
                    this.current = Some(chunk);
                }
                // Dropping `chunk` automatically returns its `OwnedSemaphorePermit` credits to `window`.
                return Poll::Ready(Ok(()));
            }

            match this.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    this.eof = true;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.data.is_empty() {
                        continue;
                    }
                    this.current = Some(chunk);
                }
            }
        }
    }
}

impl AsyncWrite for MuxTcpSubStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if this.closed_tx || this.peer_closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Mux.Cool substream closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if std::task::ready!(this.poll_sender.poll_reserve(cx)).is_err() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Mux.Cool parent session writer closed",
            )));
        }

        if this.peer_closed.load(Ordering::Acquire) {
            this.poll_sender.abort_send();
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Mux.Cool substream closed by peer",
            )));
        }

        let chunk_len = buf.len().min(MUX_MAX_FRAME_PAYLOAD_BYTES);
        let frame = MuxFrame::keep_tcp(this.session_id, Bytes::copy_from_slice(&buf[..chunk_len]));

        this.poll_sender.send_item(frame).map_err(|_| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Mux.Cool parent session writer closed",
            )
        })?;
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.peer_closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Mux.Cool substream closed by peer",
            )));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.closed_tx {
            if this.peer_closed.load(Ordering::Acquire) {
                this.closed_tx = true;
                this.poll_sender.close();
            } else if std::task::ready!(this.poll_sender.poll_reserve(cx)).is_ok() {
                this.closed_tx = true;
                let _ = this
                    .poll_sender
                    .send_item(MuxFrame::end(this.session_id, false));
                this.poll_sender.close();
            } else {
                this.closed_tx = true;
                this.poll_sender.close();
            }
        }
        Poll::Ready(Ok(()))
    }
}

enum TcpChunkDelivery {
    Delivered,
    SubstreamClosed,
    SessionCancelled,
}

/// Asynchronously delivers a TCP payload chunk to a substream with bounded semaphore backpressure.
///
/// Awaits window permits when the substream has `256 KiB` unread data queued (preventing premature
/// `MuxStatus::End(error)` resets during large file uploads) while racing against substream close
/// (`tx.closed()` / `window.close()`) and parent session cancellation to guarantee zero deadlocks.
async fn deliver_mux_tcp_chunk(
    tx: &mpsc::UnboundedSender<io::Result<InboundTcpChunk>>,
    window: &Arc<Semaphore>,
    session_cancel: &CancellationToken,
    payload: Bytes,
) -> TcpChunkDelivery {
    if tx.is_closed() {
        return TcpChunkDelivery::SubstreamClosed;
    }
    if payload.is_empty() {
        return TcpChunkDelivery::Delivered;
    }
    let needed = payload
        .len()
        .min(MUX_SUBSTREAM_WINDOW_BYTES)
        .try_into()
        .unwrap_or(MUX_SUBSTREAM_WINDOW_BYTES as u32);

    let permit = match Arc::clone(window).try_acquire_many_owned(needed) {
        Ok(p) => p,
        Err(tokio::sync::TryAcquireError::Closed) => return TcpChunkDelivery::SubstreamClosed,
        Err(tokio::sync::TryAcquireError::NoPermits) => {
            tokio::select! {
                _ = session_cancel.cancelled() => return TcpChunkDelivery::SessionCancelled,
                _ = tx.closed() => return TcpChunkDelivery::SubstreamClosed,
                acq = Arc::clone(window).acquire_many_owned(needed) => match acq {
                    Ok(p) => p,
                    Err(_) => return TcpChunkDelivery::SubstreamClosed,
                },
            }
        }
    };

    if tx
        .send(Ok(InboundTcpChunk {
            data: payload,
            _permit: Some(permit),
        }))
        .is_err()
    {
        return TcpChunkDelivery::SubstreamClosed;
    }
    TcpChunkDelivery::Delivered
}

/// Delivers an XUDP datagram without blocking the parent Mux frame-reader loop.
/// Returns `false` if the receiver is closed and the session should be removed.
fn try_deliver_mux_udp_packet(
    tx: &mpsc::Sender<XudpInboundPacket>,
    payload: Bytes,
    target: TargetAddr,
) -> bool {
    if tx.is_closed() {
        return false;
    }
    if payload.is_empty() {
        return true;
    }
    match tx.try_send(XudpInboundPacket { payload, target }) {
        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => true,
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

enum ActiveSubSession {
    Tcp {
        tx: mpsc::UnboundedSender<io::Result<InboundTcpChunk>>,
        window: Arc<Semaphore>,
        peer_closed: Arc<AtomicBool>,
    },
    Udp {
        tx: mpsc::Sender<XudpInboundPacket>,
        default_target: TargetAddr,
        global_id: Option<[u8; 8]>,
        active_session_id: Option<Arc<AtomicU32>>,
    },
}

/// Spawns an inbound V2Ray/Xray `Mux.Cool` + `XUDP` demultiplexer task over `stream`,
/// returning [`InboundOutcome::MultiplexedSessions`] yielding child `Stream` and `Datagram` outcomes
/// and reusing [`XudpDatagram`] NAT sessions across sub-streams carrying the same non-zero 8-byte `GlobalID`.
pub fn accept_mux_cool(stream: BoxStream, mut base_meta: ConnectionMeta) -> InboundOutcome {
    base_meta.clear_vision_direct();
    let (session_tx, session_rx) = mpsc::channel::<InboundOutcome>(128);
    let (out_tx, mut out_rx) = mpsc::channel::<MuxFrame>(256);
    let pending_closes = Arc::new(PendingMuxCloses::default());
    let session_cancel = CancellationToken::new();

    let transport = Arc::new(XudpSplitTransport::new(stream));
    let transport_wr = Arc::clone(&transport);
    let closes_wr = Arc::clone(&pending_closes);
    let cancel_wr = session_cancel.clone();

    // Outbound frame writer loop backed by `XudpSplitTransport` + `PooledBuf`
    tokio::spawn(async move {
        loop {
            let notified = closes_wr.notify.notified();
            let next_frame = if let Ok(frame) = out_rx.try_recv() {
                Some(frame)
            } else if let Some(close_frame) = closes_wr.pop() {
                Some(close_frame)
            } else {
                tokio::select! {
                    _ = cancel_wr.cancelled() => closes_wr.pop(),
                    _ = notified => match closes_wr.pop() {
                        Some(f) => Some(f),
                        None => continue,
                    },
                    res = out_rx.recv() => match res {
                        Some(f) => Some(f),
                        None => closes_wr.pop(),
                    },
                }
            };
            let Some(frame) = next_frame else {
                break;
            };
            let flush_now = out_rx.is_empty() && closes_wr.queue.lock().is_empty();
            if transport_wr
                .write_frame_unflushed(&frame, flush_now)
                .await
                .is_err()
            {
                break;
            }
            if cancel_wr.is_cancelled() && out_rx.is_empty() && closes_wr.queue.lock().is_empty() {
                break;
            }
        }
        cancel_wr.cancel();
        let _ = transport_wr.shutdown_writer().await;
    });

    // Inbound frame reader & sub-session router loop with session-scoped `XudpGlobalRegistry`
    tokio::spawn(async move {
        let mut sessions: HashMap<u16, ActiveSubSession> = HashMap::new();
        let xudp_registry = XudpGlobalRegistry::new();

        loop {
            let read_res = tokio::select! {
                _ = session_cancel.cancelled() => break,
                res = transport.read_frame() => res,
            };
            let Ok(Some(frame)) = read_res else {
                break;
            };

            match frame.status {
                MuxStatus::KeepAlive => continue,
                MuxStatus::New => {
                    let Some(net) = frame.network else {
                        continue;
                    };
                    let Some(target) = frame.target.clone() else {
                        continue;
                    };

                    match net {
                        MuxNetwork::Tcp => {
                            let window = Arc::new(Semaphore::new(MUX_SUBSTREAM_WINDOW_BYTES));
                            let peer_closed = Arc::new(AtomicBool::new(false));
                            let (sub_tx, sub_rx) = mpsc::unbounded_channel();

                            let substream = MuxTcpSubStream::new(
                                frame.session_id,
                                sub_rx,
                                out_tx.clone(),
                                Arc::clone(&pending_closes),
                                Arc::clone(&window),
                                Arc::clone(&peer_closed),
                            );

                            match deliver_mux_tcp_chunk(
                                &sub_tx,
                                &window,
                                &session_cancel,
                                frame.payload,
                            )
                            .await
                            {
                                TcpChunkDelivery::Delivered => {}
                                TcpChunkDelivery::SubstreamClosed => {
                                    enqueue_mux_frame_reliable(
                                        &out_tx,
                                        Some(&pending_closes),
                                        MuxFrame::end(frame.session_id, false),
                                    );
                                    continue;
                                }
                                TcpChunkDelivery::SessionCancelled => break,
                            }

                            sessions.insert(
                                frame.session_id,
                                ActiveSubSession::Tcp {
                                    tx: sub_tx,
                                    window,
                                    peer_closed,
                                },
                            );

                            let mut sub_meta = base_meta.clone();
                            sub_meta.network = "tcp";
                            sub_meta.target = Some(target);

                            if session_tx
                                .send(InboundOutcome::Stream {
                                    stream: Box::new(substream),
                                    meta: sub_meta,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        MuxNetwork::Udp => {
                            if let Some(gid) = non_zero_global_id(frame.global_id) {
                                match xudp_registry.attach_or_create_session(
                                    gid,
                                    frame.session_id,
                                    &out_tx,
                                ) {
                                    GlobalXudpLease::Reused(binding) => {
                                        if try_deliver_mux_udp_packet(
                                            &binding.tx,
                                            frame.payload,
                                            target.clone(),
                                        ) {
                                            sessions.insert(
                                                frame.session_id,
                                                ActiveSubSession::Udp {
                                                    tx: binding.tx,
                                                    default_target: target,
                                                    global_id: Some(gid),
                                                    active_session_id: Some(
                                                        binding.active_session_id,
                                                    ),
                                                },
                                            );
                                        } else {
                                            enqueue_mux_frame_reliable(
                                                &out_tx,
                                                Some(&pending_closes),
                                                MuxFrame::end(frame.session_id, false),
                                            );
                                        }
                                    }
                                    GlobalXudpLease::Created { binding, datagram } => {
                                        let _ = try_deliver_mux_udp_packet(
                                            &binding.tx,
                                            frame.payload,
                                            target.clone(),
                                        );
                                        sessions.insert(
                                            frame.session_id,
                                            ActiveSubSession::Udp {
                                                tx: binding.tx,
                                                default_target: target.clone(),
                                                global_id: Some(gid),
                                                active_session_id: Some(binding.active_session_id),
                                            },
                                        );

                                        let mut sub_meta = base_meta.clone();
                                        sub_meta.network = "udp";
                                        sub_meta.target = Some(target);
                                        if session_tx
                                            .send(InboundOutcome::Datagram {
                                                datagram: Box::new(datagram),
                                                meta: sub_meta,
                                            })
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                            } else {
                                let (udp_tx, udp_rx) = mpsc::channel(128);
                                let active_sid =
                                    Arc::new(AtomicU32::new(u32::from(frame.session_id)));
                                let _ = try_deliver_mux_udp_packet(
                                    &udp_tx,
                                    frame.payload,
                                    target.clone(),
                                );

                                sessions.insert(
                                    frame.session_id,
                                    ActiveSubSession::Udp {
                                        tx: udp_tx,
                                        default_target: target.clone(),
                                        global_id: None,
                                        active_session_id: Some(Arc::clone(&active_sid)),
                                    },
                                );

                                let mut sub_meta = base_meta.clone();
                                sub_meta.network = "udp";
                                sub_meta.target = Some(target);
                                let dgram = XudpDatagram::with_shared_session_id(
                                    active_sid,
                                    frame.global_id,
                                    udp_rx,
                                    out_tx.clone(),
                                );

                                if session_tx
                                    .send(InboundOutcome::Datagram {
                                        datagram: Box::new(dgram),
                                        meta: sub_meta,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                }
                MuxStatus::Keep => {
                    if let Some(sub) = sessions.get(&frame.session_id) {
                        enum KeepRoute {
                            Tcp(
                                mpsc::UnboundedSender<io::Result<InboundTcpChunk>>,
                                Arc<Semaphore>,
                            ),
                            Udp(bool),
                        }
                        let route = match sub {
                            ActiveSubSession::Tcp { tx, window, .. } => {
                                KeepRoute::Tcp(tx.clone(), Arc::clone(window))
                            }
                            ActiveSubSession::Udp {
                                tx,
                                default_target,
                                global_id,
                                active_session_id,
                            } => {
                                if let Some(active_sid) = active_session_id {
                                    active_sid
                                        .store(u32::from(frame.session_id), Ordering::Release);
                                }
                                if let Some(gid) = global_id {
                                    xudp_registry.touch_session(gid);
                                }
                                let dest =
                                    frame.target.unwrap_or_else(|| default_target.clone());
                                KeepRoute::Udp(try_deliver_mux_udp_packet(
                                    tx,
                                    frame.payload.clone(),
                                    dest,
                                ))
                            }
                        };

                        let mut remove_sub = false;
                        match route {
                            KeepRoute::Tcp(tx, window) => {
                                match deliver_mux_tcp_chunk(
                                    &tx,
                                    &window,
                                    &session_cancel,
                                    frame.payload,
                                )
                                .await
                                {
                                    TcpChunkDelivery::Delivered => {}
                                    TcpChunkDelivery::SubstreamClosed => remove_sub = true,
                                    TcpChunkDelivery::SessionCancelled => break,
                                }
                            }
                            KeepRoute::Udp(delivered) => {
                                if !delivered {
                                    remove_sub = true;
                                }
                            }
                        }

                        if remove_sub {
                            sessions.remove(&frame.session_id);
                            enqueue_mux_frame_reliable(
                                &out_tx,
                                Some(&pending_closes),
                                MuxFrame::end(frame.session_id, false),
                            );
                        }
                    } else if frame.network == Some(MuxNetwork::Udp)
                        && let (Some(target), Some(gid)) =
                            (frame.target.clone(), non_zero_global_id(frame.global_id))
                    {
                        // Re-attach or initialize a GlobalID XUDP session opened directly via `Keep` frame.
                        match xudp_registry.attach_or_create_session(gid, frame.session_id, &out_tx)
                        {
                            GlobalXudpLease::Reused(binding) => {
                                if try_deliver_mux_udp_packet(
                                    &binding.tx,
                                    frame.payload,
                                    target.clone(),
                                ) {
                                    sessions.insert(
                                        frame.session_id,
                                        ActiveSubSession::Udp {
                                            tx: binding.tx,
                                            default_target: target,
                                            global_id: Some(gid),
                                            active_session_id: Some(binding.active_session_id),
                                        },
                                    );
                                } else {
                                    enqueue_mux_frame_reliable(
                                        &out_tx,
                                        Some(&pending_closes),
                                        MuxFrame::end(frame.session_id, false),
                                    );
                                }
                            }
                            GlobalXudpLease::Created { binding, datagram } => {
                                let _ = try_deliver_mux_udp_packet(
                                    &binding.tx,
                                    frame.payload,
                                    target.clone(),
                                );
                                sessions.insert(
                                    frame.session_id,
                                    ActiveSubSession::Udp {
                                        tx: binding.tx,
                                        default_target: target.clone(),
                                        global_id: Some(gid),
                                        active_session_id: Some(binding.active_session_id),
                                    },
                                );

                                let mut sub_meta = base_meta.clone();
                                sub_meta.network = "udp";
                                sub_meta.target = Some(target);
                                if session_tx
                                    .send(InboundOutcome::Datagram {
                                        datagram: Box::new(datagram),
                                        meta: sub_meta,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                }
                MuxStatus::End => {
                    if let Some(removed) = sessions.remove(&frame.session_id) {
                        match removed {
                            ActiveSubSession::Tcp {
                                tx,
                                window,
                                peer_closed,
                            } => {
                                peer_closed.store(true, Ordering::Release);
                                window.close();
                                if (frame.option & MUX_OPTION_ERROR) != 0 {
                                    let _ = tx.send(Err(io::Error::new(
                                        io::ErrorKind::ConnectionReset,
                                        "Mux.Cool remote session reset with error option",
                                    )));
                                }
                            }
                            ActiveSubSession::Udp {
                                global_id: Some(gid),
                                active_session_id: Some(active_sid),
                                ..
                            } => {
                                let _ = active_sid.compare_exchange(
                                    u32::from(frame.session_id),
                                    DETACHED_XUDP_SESSION_ID,
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                );
                                xudp_registry.touch_session(&gid);
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        for (_, sub) in sessions.drain() {
            if let ActiveSubSession::Tcp {
                window,
                peer_closed,
                ..
            } = sub
            {
                peer_closed.store(true, Ordering::Release);
                window.close();
            }
        }
        session_cancel.cancel();
    });

    InboundOutcome::MultiplexedSessions {
        sessions: session_rx,
    }
}

/// Outbound `Mux.Cool` + `XUDP` client multiplexer opening concurrent TCP and UDP sub-sessions
/// over a single established proxy stream.
pub struct MuxCoolClient {
    next_id: AtomicU16,
    out_tx: mpsc::Sender<MuxFrame>,
    pending_closes: Arc<PendingMuxCloses>,
    sessions: Arc<SyncMutex<HashMap<u16, ActiveSubSession>>>,
    alive: Arc<AtomicBool>,
}

impl MuxCoolClient {
    /// Spawns background reader and writer tasks over `stream` and returns a multiplexed client handle.
    pub fn new(stream: BoxStream) -> Self {
        let (out_tx, mut out_rx) = mpsc::channel::<MuxFrame>(256);
        let pending_closes = Arc::new(PendingMuxCloses::default());
        let sessions: Arc<SyncMutex<HashMap<u16, ActiveSubSession>>> =
            Arc::new(SyncMutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let client_cancel = CancellationToken::new();

        let (mut reader, mut writer) = tokio::io::split(stream);
        let alive_wr = Arc::clone(&alive);
        let closes_wr = Arc::clone(&pending_closes);
        let cancel_wr = client_cancel.clone();

        tokio::spawn(async move {
            let mut buf = BytesMut::with_capacity(16 * 1024);
            loop {
                let notified = closes_wr.notify.notified();
                let next_frame = if let Ok(frame) = out_rx.try_recv() {
                    Some(frame)
                } else if let Some(close_frame) = closes_wr.pop() {
                    Some(close_frame)
                } else {
                    tokio::select! {
                        _ = cancel_wr.cancelled() => closes_wr.pop(),
                        _ = notified => match closes_wr.pop() {
                            Some(f) => Some(f),
                            None => continue,
                        },
                        res = out_rx.recv() => match res {
                            Some(f) => Some(f),
                            None => closes_wr.pop(),
                        },
                    }
                };
                let Some(frame) = next_frame else {
                    break;
                };
                buf.clear();
                if frame.encode(&mut buf).is_err() || writer.write_all(&buf).await.is_err() {
                    break;
                }
                if out_rx.is_empty()
                    && closes_wr.queue.lock().is_empty()
                    && writer.flush().await.is_err()
                {
                    break;
                }
                if cancel_wr.is_cancelled()
                    && out_rx.is_empty()
                    && closes_wr.queue.lock().is_empty()
                {
                    break;
                }
            }
            alive_wr.store(false, Ordering::Release);
            cancel_wr.cancel();
            let _ = writer.shutdown().await;
        });

        let sessions_rd = Arc::clone(&sessions);
        let alive_rd = Arc::clone(&alive);
        let out_tx_rd = out_tx.clone();
        let closes_rd = Arc::clone(&pending_closes);
        let cancel_rd = client_cancel;
        tokio::spawn(async move {
            loop {
                let read_res = tokio::select! {
                    _ = cancel_rd.cancelled() => break,
                    res = MuxFrame::read_from(&mut reader) => res,
                };
                let Ok(Some(frame)) = read_res else {
                    break;
                };
                match frame.status {
                    MuxStatus::KeepAlive | MuxStatus::New => continue,
                    MuxStatus::Keep => {
                        enum SubDispatch {
                            Tcp(
                                mpsc::UnboundedSender<io::Result<InboundTcpChunk>>,
                                Arc<Semaphore>,
                            ),
                            Udp(mpsc::Sender<XudpInboundPacket>, TargetAddr),
                        }
                        let sub = {
                            let guard = sessions_rd.lock();
                            match guard.get(&frame.session_id) {
                                Some(ActiveSubSession::Tcp { tx, window, .. }) => {
                                    Some(SubDispatch::Tcp(tx.clone(), Arc::clone(window)))
                                }
                                Some(ActiveSubSession::Udp {
                                    tx, default_target, ..
                                }) => Some(SubDispatch::Udp(tx.clone(), default_target.clone())),
                                None => None,
                            }
                        };

                        match sub {
                            Some(SubDispatch::Tcp(tx, window)) => {
                                match deliver_mux_tcp_chunk(
                                    &tx,
                                    &window,
                                    &cancel_rd,
                                    frame.payload,
                                )
                                .await
                                {
                                    TcpChunkDelivery::Delivered => {}
                                    TcpChunkDelivery::SubstreamClosed => {
                                        sessions_rd.lock().remove(&frame.session_id);
                                        enqueue_mux_frame_reliable(
                                            &out_tx_rd,
                                            Some(&closes_rd),
                                            MuxFrame::end(frame.session_id, false),
                                        );
                                    }
                                    TcpChunkDelivery::SessionCancelled => break,
                                }
                            }
                            Some(SubDispatch::Udp(udp_tx, def_target)) => {
                                let dest = frame.target.unwrap_or(def_target);
                                if !try_deliver_mux_udp_packet(&udp_tx, frame.payload, dest) {
                                    sessions_rd.lock().remove(&frame.session_id);
                                    enqueue_mux_frame_reliable(
                                        &out_tx_rd,
                                        Some(&closes_rd),
                                        MuxFrame::end(frame.session_id, false),
                                    );
                                }
                            }
                            None => {}
                        }
                    }
                    MuxStatus::End => {
                        let removed = sessions_rd.lock().remove(&frame.session_id);
                        if let Some(ActiveSubSession::Tcp {
                            tx,
                            window,
                            peer_closed,
                        }) = removed
                        {
                            peer_closed.store(true, Ordering::Release);
                            window.close();
                            if (frame.option & MUX_OPTION_ERROR) != 0 {
                                let _ = tx.send(Err(io::Error::new(
                                    io::ErrorKind::ConnectionReset,
                                    "Mux.Cool server reset substream",
                                )));
                            }
                        }
                    }
                }
            }
            alive_rd.store(false, Ordering::Release);
            let remaining: HashMap<u16, ActiveSubSession> =
                std::mem::take(&mut *sessions_rd.lock());
            for (_, sub) in remaining {
                if let ActiveSubSession::Tcp {
                    window,
                    peer_closed,
                    ..
                } = sub
                {
                    peer_closed.store(true, Ordering::Release);
                    window.close();
                }
            }
            cancel_rd.cancel();
        });

        Self {
            next_id: AtomicU16::new(1),
            out_tx,
            pending_closes,
            sessions,
            alive,
        }
    }

    #[inline]
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    fn alloc_session_id(&self) -> u16 {
        loop {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    /// Opens a new multiplexed TCP sub-stream targeting `target`.
    pub async fn open_tcp(&self, target: TargetAddr) -> Result<MuxTcpSubStream> {
        if !self.is_alive() {
            bail!("Mux.Cool client session is closed");
        }
        let id = self.alloc_session_id();
        let window = Arc::new(Semaphore::new(MUX_SUBSTREAM_WINDOW_BYTES));
        let peer_closed = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::unbounded_channel();
        self.sessions.lock().insert(
            id,
            ActiveSubSession::Tcp {
                tx,
                window: Arc::clone(&window),
                peer_closed: Arc::clone(&peer_closed),
            },
        );

        let new_frame = MuxFrame::new_tcp(id, target, Bytes::new());
        if self.out_tx.send(new_frame).await.is_err() {
            self.sessions.lock().remove(&id);
            bail!("failed to send Mux.Cool New TCP frame");
        }

        Ok(MuxTcpSubStream::new(
            id,
            rx,
            self.out_tx.clone(),
            Arc::clone(&self.pending_closes),
            window,
            peer_closed,
        ))
    }

    /// Opens a new multiplexed XUDP datagram session with optional 8-byte Full-Cone `global_id`.
    pub async fn open_xudp(
        &self,
        initial_target: TargetAddr,
        global_id: Option<[u8; 8]>,
    ) -> Result<XudpDatagram> {
        if !self.is_alive() {
            bail!("Mux.Cool client session is closed");
        }
        let id = self.alloc_session_id();
        let (tx, rx) = mpsc::channel(128);
        self.sessions.lock().insert(
            id,
            ActiveSubSession::Udp {
                tx,
                default_target: initial_target.clone(),
                global_id,
                active_session_id: None,
            },
        );

        let new_frame = MuxFrame {
            session_id: id,
            status: MuxStatus::New,
            option: 0,
            network: Some(MuxNetwork::Udp),
            target: Some(initial_target),
            global_id,
            payload: Bytes::new(),
        };
        if self.out_tx.send(new_frame).await.is_err() {
            self.sessions.lock().remove(&id);
            bail!("failed to send Mux.Cool New XUDP frame");
        }

        Ok(XudpDatagram::new(id, global_id, rx, self.out_tx.clone()))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn test_mux_cool_tcp_and_xudp_multiplexing_roundtrip() {
        let (client_io, server_io) = tokio::io::duplex(32 * 1024);
        let meta = ConnectionMeta::new("192.0.2.10:12345".parse().unwrap(), "tcp");

        let InboundOutcome::MultiplexedSessions { mut sessions } =
            accept_mux_cool(Box::new(server_io), meta)
        else {
            panic!("expected MultiplexedSessions");
        };

        let client = MuxCoolClient::new(Box::new(client_io));

        // 1. Open TCP substream + echo payload
        let tcp_dest = TargetAddr::new("example.com", 443);
        let mut sub_cli = client.open_tcp(tcp_dest.clone()).await.unwrap();
        sub_cli.write_all(b"hello-mux-cool").await.unwrap();

        let Some(InboundOutcome::Stream {
            stream: mut sub_srv,
            meta: srv_meta,
        }) = sessions.recv().await
        else {
            panic!("expected TCP Stream outcome");
        };
        assert_eq!(srv_meta.target, Some(tcp_dest));

        let mut rbuf = [0u8; 14];
        sub_srv.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf, b"hello-mux-cool");
        sub_srv.write_all(b"reply-mux-cool").await.unwrap();

        let mut cbuf = [0u8; 14];
        sub_cli.read_exact(&mut cbuf).await.unwrap();
        assert_eq!(&cbuf, b"reply-mux-cool");

        // 2. Open XUDP substream with 8-byte GlobalID and test multi-target Full-Cone packets
        let gid = xudp::compute_xudp_global_id(&[0x42; 32], "10.0.0.2:54321".parse().unwrap());
        let udp_dest1 = TargetAddr::new("1.1.1.1", 53);
        let udp_dest2 = TargetAddr::new("8.8.4.4", 53);
        let xudp_cli = client
            .open_xudp(udp_dest1.clone(), Some(gid))
            .await
            .unwrap();
        assert_eq!(xudp_cli.global_id(), Some(gid));

        use crate::AsyncDatagram;
        xudp_cli.send_to(b"stun-binding-1", &udp_dest1).await.unwrap();
        xudp_cli.send_to(b"stun-binding-2", &udp_dest2).await.unwrap();

        let Some(InboundOutcome::Datagram {
            datagram: xudp_srv, ..
        }) = sessions.recv().await
        else {
            panic!("expected XUDP Datagram outcome");
        };
        let (p1, t1) = xudp_srv.recv_from().await.unwrap();
        assert_eq!(p1.as_ref(), b"stun-binding-1");
        assert_eq!(t1, udp_dest1);

        let (p2, t2) = xudp_srv.recv_from().await.unwrap();
        assert_eq!(p2.as_ref(), b"stun-binding-2");
        assert_eq!(t2, udp_dest2);

        xudp_srv.send_to(b"stun-resp", &udp_dest2).await.unwrap();
        let (pr, tr) = xudp_cli.recv_from().await.unwrap();
        assert_eq!(pr.as_ref(), b"stun-resp");
        assert_eq!(tr, udp_dest2);
    }

    #[tokio::test]
    async fn test_xudp_vision_session_id_zero_roundtrip_without_downlink_global_id() {
        let (client_io, server_io) = tokio::io::duplex(32 * 1024);
        let meta = ConnectionMeta::new("192.0.2.88:34567".parse().unwrap(), "tcp");

        let InboundOutcome::MultiplexedSessions { mut sessions } =
            accept_mux_cool(Box::new(server_io), meta)
        else {
            panic!("expected MultiplexedSessions");
        };

        let raw_cli = XudpSplitTransport::new(client_io);
        let gid = xudp::compute_xudp_global_id(&[0x55; 32], "10.0.0.9:53000".parse().unwrap());
        let dns_a = TargetAddr::new("8.8.8.8", 53);
        let dns_b = TargetAddr::new("1.1.1.1", 53);

        // Xray / sing-box / mihomo VLESS+Vision XUDP uses SessionID = 0!
        raw_cli
            .write_frame(&MuxFrame::new_udp(
                0,
                dns_a.clone(),
                Some(gid),
                Bytes::from_static(b"q1-sid0"),
            ))
            .await
            .unwrap();
        raw_cli
            .write_frame(&MuxFrame::keep_udp(
                0,
                dns_b.clone(),
                None,
                Bytes::from_static(b"q2-sid0"),
            ))
            .await
            .unwrap();

        let Some(InboundOutcome::Datagram {
            datagram: xudp_srv, ..
        }) = sessions.recv().await
        else {
            panic!("expected XUDP Datagram outcome for SessionID = 0");
        };

        let (p1, t1) = xudp_srv.recv_from().await.unwrap();
        assert_eq!(&p1[..], b"q1-sid0");
        assert_eq!(t1, dns_a);

        let (p2, t2) = xudp_srv.recv_from().await.unwrap();
        assert_eq!(&p2[..], b"q2-sid0");
        assert_eq!(t2, dns_b);

        // Server downlink reply on SessionID = 0 must arrive with session_id = 0 and global_id = None!
        xudp_srv.send_to(b"ans-sid0", &dns_a).await.unwrap();
        let reply_frame = raw_cli.read_frame().await.unwrap().unwrap();
        assert_eq!(reply_frame.session_id, 0);
        assert_eq!(reply_frame.status, MuxStatus::Keep);
        assert_eq!(reply_frame.target, Some(dns_a));
        assert_eq!(
            reply_frame.global_id, None,
            "server -> client XUDP Keep frame must not carry trailing 8B GlobalID"
        );
        assert_eq!(&reply_frame.payload[..], b"ans-sid0");

        // Dropping server XudpDatagram with SessionID = 0 must emit End(0)
        drop(xudp_srv);
        let end_frame = raw_cli.read_frame().await.unwrap().unwrap();
        assert_eq!(end_frame.session_id, 0);
        assert_eq!(end_frame.status, MuxStatus::End);
    }

    #[tokio::test]
    async fn test_xudp_global_id_cross_substream_nat_session_reuse() {
        use crate::AsyncDatagram;

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let meta = ConnectionMeta::new("192.0.2.55:44444".parse().unwrap(), "tcp");

        let InboundOutcome::MultiplexedSessions { mut sessions } =
            accept_mux_cool(Box::new(server_io), meta)
        else {
            panic!("expected MultiplexedSessions");
        };

        let client = MuxCoolClient::new(Box::new(client_io));
        let gid = xudp::compute_xudp_global_id(&[0xAB; 32], "10.0.0.88:60000".parse().unwrap());
        assert_ne!(gid, [0u8; 8]);

        let stun_a = TargetAddr::new("1.1.1.1", 3478);
        let stun_b = TargetAddr::new("8.8.8.8", 19302);

        // 1. Substream #1 opens with `GlobalID = gid`
        let sub1 = client.open_xudp(stun_a.clone(), Some(gid)).await.unwrap();
        let sid1 = sub1.session_id();
        sub1.send_to(b"sub1-uplink", &stun_a).await.unwrap();

        let Some(InboundOutcome::Datagram {
            datagram: srv_nat_session,
            ..
        }) = sessions.recv().await
        else {
            panic!("expected initial XUDP Datagram outcome");
        };

        let (pkt1, tgt1) = srv_nat_session.recv_from().await.unwrap();
        assert_eq!(pkt1.as_ref(), b"sub1-uplink");
        assert_eq!(tgt1, stun_a);

        srv_nat_session
            .send_to(b"sub1-downlink", &stun_a)
            .await
            .unwrap();
        let (rep1, rep_tgt1) = sub1.recv_from().await.unwrap();
        assert_eq!(rep1.as_ref(), b"sub1-downlink");
        assert_eq!(rep_tgt1, stun_a);

        // 2. Close substream #1 (`Drop` sends `MuxStatus::End` for `sid1`)
        drop(sub1);
        tokio::task::yield_now().await;

        // 3. Open substream #2 carrying the SAME `GlobalID = gid`
        let sub2 = client.open_xudp(stun_b.clone(), Some(gid)).await.unwrap();
        let sid2 = sub2.session_id();
        assert_ne!(sid1, sid2);
        sub2.send_to(b"sub2-uplink-reconnected", &stun_b)
            .await
            .unwrap();

        // Must seamlessly arrive on the EXISTING `srv_nat_session` without spawning a second Datagram outcome!
        let (pkt2, tgt2) = srv_nat_session.recv_from().await.unwrap();
        assert_eq!(pkt2.as_ref(), b"sub2-uplink-reconnected");
        assert_eq!(tgt2, stun_b);
        assert!(
            sessions.try_recv().is_err(),
            "reconnecting with identical GlobalID must reuse the existing NAT session"
        );

        // Server downlink sent via the SAME `srv_nat_session` must route back over `sid2` to `sub2`!
        srv_nat_session
            .send_to(b"sub2-downlink-rebound", &stun_b)
            .await
            .unwrap();
        let (rep2, rep_tgt2) = sub2.recv_from().await.unwrap();
        assert_eq!(rep2.as_ref(), b"sub2-downlink-rebound");
        assert_eq!(rep_tgt2, stun_b);

        // 4. All-zero `[0u8; 8]` GlobalID must NOT attach to `gid` and must allocate a distinct session!
        let sub_zero = client
            .open_xudp(stun_a.clone(), Some([0u8; 8]))
            .await
            .unwrap();
        sub_zero.send_to(b"ephemeral-pkt", &stun_a).await.unwrap();
        let Some(InboundOutcome::Datagram {
            datagram: srv_ephemeral,
            ..
        }) = sessions.recv().await
        else {
            panic!("all-zero GlobalID must create a separate ephemeral Datagram session");
        };
        let (ep_pkt, ep_tgt) = srv_ephemeral.recv_from().await.unwrap();
        assert_eq!(ep_pkt.as_ref(), b"ephemeral-pkt");
        assert_eq!(ep_tgt, stun_a);
    }

    #[tokio::test]
    async fn test_mux_cool_large_upload_backpressure_without_reset_and_end_aborts_write() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let meta = ConnectionMeta::new("192.0.2.99:55555".parse().unwrap(), "tcp");

        let InboundOutcome::MultiplexedSessions { mut sessions } =
            accept_mux_cool(Box::new(server_io), meta)
        else {
            panic!("expected MultiplexedSessions");
        };

        let client = MuxCoolClient::new(Box::new(client_io));

        // 1. Large 1 MiB upload (> 4 * MUX_SUBSTREAM_WINDOW_BYTES) to a slow server consumer
        //    must smoothly exert TCP backpressure and deliver 100% of bytes WITHOUT ConnectionReset!
        let mut up_cli = client
            .open_tcp(TargetAddr::new("upload.example", 443))
            .await
            .unwrap();
        let Some(InboundOutcome::Stream {
            stream: mut up_srv,
            ..
        }) = sessions.recv().await
        else {
            panic!("expected upload substream");
        };

        let upload_size = 4 * MUX_SUBSTREAM_WINDOW_BYTES; // 1 MiB
        let upload_data: Vec<u8> = (0..upload_size).map(|i| (i % 251) as u8).collect();
        let expected_upload = upload_data.clone();

        let writer = tokio::spawn(async move {
            up_cli.write_all(&upload_data).await.unwrap();
            up_cli.shutdown().await.unwrap();
        });

        // Pause briefly so the 256 KiB substream semaphore saturates and enters `.acquire_many_owned().await`
        tokio::time::sleep(Duration::from_millis(25)).await;

        let mut received = Vec::with_capacity(upload_size);
        up_srv.read_to_end(&mut received).await.unwrap();
        writer.await.unwrap();
        assert_eq!(received.len(), expected_upload.len());
        assert_eq!(received, expected_upload);

        // 2. (#36) Because client called `shutdown()` (sending `MuxStatus::End`), server's `poll_write`
        //    must immediately fail with `BrokenPipe` so cancelled downloads stop immediately!
        let write_err = up_srv.write(b"late-downlink").await.unwrap_err();
        assert_eq!(write_err.kind(), io::ErrorKind::BrokenPipe);

        // 3. Dropping a backpressured substream must immediately wake semaphore acquisition without deadlock!
        let mut stalled_cli = client
            .open_tcp(TargetAddr::new("stalled.example", 80))
            .await
            .unwrap();
        let Some(InboundOutcome::Stream {
            stream: stalled_srv,
            ..
        }) = sessions.recv().await
        else {
            panic!("expected stalled substream");
        };
        let mut healthy_cli = client
            .open_tcp(TargetAddr::new("healthy.example", 443))
            .await
            .unwrap();
        let Some(InboundOutcome::Stream {
            stream: mut healthy_srv,
            ..
        }) = sessions.recv().await
        else {
            panic!("expected healthy substream");
        };

        let flood_task = tokio::spawn(async move {
            let big = vec![0x77u8; MUX_SUBSTREAM_WINDOW_BYTES + 64 * 1024];
            let _ = stalled_cli.write_all(&big).await;
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(stalled_srv);
        let _ = flood_task.await;

        tokio::time::timeout(Duration::from_secs(2), async {
            healthy_cli.write_all(b"sibling-alive!").await.unwrap();
            let mut got = [0u8; 14];
            healthy_srv.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"sibling-alive!");
        })
        .await
        .expect("dropping stalled substream must immediately unblock Mux frame reader");
    }
}
