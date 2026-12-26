use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll, Waker};

use anyhow::{Result, bail};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::PollSender;

use crate::BoxStream;

pub const YAMUX_VERSION: u8 = 0;

pub const YAMUX_TYPE_DATA: u8 = 0x00;
pub const YAMUX_TYPE_WINDOW_UPDATE: u8 = 0x01;
pub const YAMUX_TYPE_PING: u8 = 0x02;
pub const YAMUX_TYPE_GO_AWAY: u8 = 0x03;

pub const YAMUX_FLAG_SYN: u16 = 0x0001;
pub const YAMUX_FLAG_ACK: u16 = 0x0002;
pub const YAMUX_FLAG_FIN: u16 = 0x0004;
pub const YAMUX_FLAG_RST: u16 = 0x0008;

/// Initial Yamux stream window (`256 KiB`).
pub const YAMUX_INITIAL_WINDOW: u32 = 256 * 1024;
/// Maximum per-stream Yamux credit window (`4 MiB = `).
pub const YAMUX_MAX_WINDOW: u32 = 4 * 1024 * 1024;
const YAMUX_MAX_CHUNK: usize = 32 * 1024;

/// 12-byte big-endian Yamux frame (`[ver=0: u8][type: u8][flags: u16 BE][stream_id: u32 BE][length: u32 BE]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YamuxFrame {
    pub frame_type: u8,
    pub flags: u16,
    pub stream_id: u32,
    /// For `Data` (`0x00`): payload length; for `WindowUpdate` (`0x01`): credit delta; for `Ping` (`0x02`): opaque value.
    pub length_or_delta: u32,
    pub payload: Bytes,
}

impl YamuxFrame {
    pub fn data(flags: u16, stream_id: u32, payload: Bytes) -> Self {
        Self {
            frame_type: YAMUX_TYPE_DATA,
            flags,
            stream_id,
            length_or_delta: payload.len() as u32,
            payload,
        }
    }

    pub fn window_update(flags: u16, stream_id: u32, delta: u32) -> Self {
        Self {
            frame_type: YAMUX_TYPE_WINDOW_UPDATE,
            flags,
            stream_id,
            length_or_delta: delta,
            payload: Bytes::new(),
        }
    }

    pub fn ping(flags: u16, opaque: u32) -> Self {
        Self {
            frame_type: YAMUX_TYPE_PING,
            flags,
            stream_id: 0,
            length_or_delta: opaque,
            payload: Bytes::new(),
        }
    }

    pub fn encode(&self, out: &mut BytesMut) {
        let len_field = if self.frame_type == YAMUX_TYPE_DATA {
            self.payload.len() as u32
        } else {
            self.length_or_delta
        };
        out.reserve(12 + self.payload.len());
        out.put_u8(YAMUX_VERSION);
        out.put_u8(self.frame_type);
        out.put_u16(self.flags);
        out.put_u32(self.stream_id);
        out.put_u32(len_field);
        if self.frame_type == YAMUX_TYPE_DATA && !self.payload.is_empty() {
            out.put_slice(&self.payload);
        }
    }

    pub async fn read_from<R: AsyncRead + Unpin + ?Sized>(
        reader: &mut R,
    ) -> io::Result<Option<Self>> {
        let mut hdr = [0u8; 12];
        match reader.read_exact(&mut hdr).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }

        if hdr[0] != YAMUX_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported Yamux version {}", hdr[0]),
            ));
        }

        let frame_type = hdr[1];
        let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
        let stream_id = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let length_or_delta = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);

        let payload = if frame_type == YAMUX_TYPE_DATA && length_or_delta > 0 {
            if length_or_delta > YAMUX_MAX_WINDOW {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Yamux data frame exceeds 4 MiB max window: {length_or_delta}"),
                ));
            }
            let mut body = BytesMut::zeroed(length_or_delta as usize);
            reader.read_exact(&mut body).await?;
            body.freeze()
        } else {
            Bytes::new()
        };

        Ok(Some(Self {
            frame_type,
            flags,
            stream_id,
            length_or_delta,
            payload,
        }))
    }
}

#[derive(Default)]
pub(crate) struct PendingYamuxCloses {
    queue: Mutex<VecDeque<YamuxFrame>>,
    notify: Notify,
}

impl PendingYamuxCloses {
    fn push(&self, frame: YamuxFrame) {
        self.queue.lock().push_back(frame);
        self.notify.notify_one();
    }

    fn pop(&self) -> Option<YamuxFrame> {
        self.queue.lock().pop_front()
    }
}

struct YamuxStreamInner {
    rx_queue: VecDeque<Bytes>,
    rx_buffered_bytes: usize,
    peer_fin: bool,
    rx_error: Option<io::Error>,
    peer_reset: bool,
    local_closed: bool,
    tunnel_closed: bool,
    read_waker: Option<Waker>,
    send_window: u32,
    write_win_waker: Option<Waker>,
}

pub(crate) struct YamuxStreamState {
    inner: Mutex<YamuxStreamInner>,
}

impl YamuxStreamState {
    pub(crate) fn new(initial_send_window: u32) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(YamuxStreamInner {
                rx_queue: VecDeque::new(),
                rx_buffered_bytes: 0,
                peer_fin: false,
                rx_error: None,
                peer_reset: false,
                local_closed: false,
                tunnel_closed: false,
                read_waker: None,
                send_window: initial_send_window,
                write_win_waker: None,
            }),
        })
    }

    pub(crate) fn push_rx(&self, payload: Bytes) -> std::result::Result<bool, ()> {
        if payload.is_empty() {
            return Ok(!self.inner.lock().local_closed);
        }
        let len = payload.len();
        let mut guard = self.inner.lock();
        if guard.local_closed || guard.tunnel_closed || guard.peer_reset {
            return Ok(false);
        }
        if guard.rx_buffered_bytes.saturating_add(len) > YAMUX_MAX_WINDOW as usize {
            guard.rx_queue.clear();
            guard.rx_buffered_bytes = 0;
            guard.rx_error = Some(io::Error::new(
                io::ErrorKind::InvalidData,
                "Yamux stream exceeded 4 MiB receive window",
            ));
            let rw = guard.read_waker.take();
            let ww = guard.write_win_waker.take();
            drop(guard);
            if let Some(w) = rw {
                w.wake();
            }
            if let Some(w) = ww {
                w.wake();
            }
            return Err(());
        }
        guard.rx_buffered_bytes += len;
        guard.rx_queue.push_back(payload);
        let waker = guard.read_waker.take();
        drop(guard);
        if let Some(w) = waker {
            w.wake();
        }
        Ok(true)
    }

    pub(crate) fn add_send_window(&self, delta: u32) {
        if delta == 0 {
            return;
        }
        let waker = {
            let mut guard = self.inner.lock();
            guard.send_window = guard.send_window.saturating_add(delta);
            guard.write_win_waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn on_peer_fin(&self) -> bool {
        let (waker, local_closed) = {
            let mut guard = self.inner.lock();
            guard.peer_fin = true;
            (guard.read_waker.take(), guard.local_closed)
        };
        if let Some(w) = waker {
            w.wake();
        }
        local_closed
    }

    pub(crate) fn on_peer_reset(&self) {
        let (rw, ww) = {
            let mut guard = self.inner.lock();
            guard.rx_queue.clear();
            guard.rx_buffered_bytes = 0;
            guard.peer_reset = true;
            guard.rx_error = Some(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "Yamux stream reset by peer",
            ));
            (guard.read_waker.take(), guard.write_win_waker.take())
        };
        if let Some(w) = rw {
            w.wake();
        }
        if let Some(w) = ww {
            w.wake();
        }
    }

    fn on_tunnel_closed(&self) {
        let (rw, ww) = {
            let mut guard = self.inner.lock();
            guard.tunnel_closed = true;
            guard.peer_fin = true;
            (guard.read_waker.take(), guard.write_win_waker.take())
        };
        if let Some(w) = rw {
            w.wake();
        }
        if let Some(w) = ww {
            w.wake();
        }
    }

    fn on_local_drop(&self) {
        let mut guard = self.inner.lock();
        guard.local_closed = true;
        guard.rx_queue.clear();
        guard.rx_buffered_bytes = 0;
    }

    fn is_fully_closed(&self) -> bool {
        let guard = self.inner.lock();
        guard.local_closed && (guard.peer_fin || guard.peer_reset || guard.rx_error.is_some())
    }
}

/// Multiplexed Yamux child stream with 4 MiB bounded credit-based window control.
pub struct YamuxSubStream {
    stream_id: u32,
    state: Arc<YamuxStreamState>,
    current: Bytes,
    out_tx: mpsc::Sender<YamuxFrame>,
    poll_sender: PollSender<YamuxFrame>,
    upd_poll_sender: PollSender<YamuxFrame>,
    pending_closes: Arc<PendingYamuxCloses>,
    unreplenished_read: u32,
    eof: bool,
    fin_sent: bool,
}

impl YamuxSubStream {
    fn new(
        stream_id: u32,
        state: Arc<YamuxStreamState>,
        out_tx: mpsc::Sender<YamuxFrame>,
        pending_closes: Arc<PendingYamuxCloses>,
    ) -> Self {
        let poll_sender = PollSender::new(out_tx.clone());
        let upd_poll_sender = PollSender::new(out_tx.clone());
        Self {
            stream_id,
            state,
            current: Bytes::new(),
            out_tx,
            poll_sender,
            upd_poll_sender,
            pending_closes,
            unreplenished_read: 0,
            eof: false,
            fin_sent: false,
        }
    }

    #[inline]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }

    #[inline]
    pub const fn unacked_consumed(&self) -> u32 {
        self.unreplenished_read
    }
}

impl Drop for YamuxSubStream {
    fn drop(&mut self) {
        self.state.on_local_drop();
        self.upd_poll_sender.abort_send();
        if !self.fin_sent {
            self.fin_sent = true;
            self.poll_sender.abort_send();
            let fin = YamuxFrame::data(YAMUX_FLAG_FIN, self.stream_id, Bytes::new());
            if let Err(mpsc::error::TrySendError::Full(fin)) = self.out_tx.try_send(fin) {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let tx = self.out_tx.clone();
                    let closes = Arc::clone(&self.pending_closes);
                    handle.spawn(async move {
                        if let Err(mpsc::error::SendError(f)) = tx.send(fin).await {
                            closes.push(f);
                        }
                    });
                } else {
                    self.pending_closes.push(fin);
                }
            }
        }
    }
}

impl AsyncRead for YamuxSubStream {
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
            if !this.current.is_empty() {
                let take = this.current.len().min(buf.remaining());
                buf.put_slice(&this.current[..take]);
                this.current.advance(take);

                this.unreplenished_read = this.unreplenished_read.saturating_add(take as u32);
                if this.unreplenished_read >= YAMUX_INITIAL_WINDOW / 2 {
                    let delta = this.unreplenished_read.min(YAMUX_MAX_WINDOW);
                    if this
                        .out_tx
                        .try_send(YamuxFrame::window_update(0, this.stream_id, delta))
                        .is_ok()
                    {
                        this.unreplenished_read = this.unreplenished_read.saturating_sub(delta);
                        this.upd_poll_sender.abort_send();
                    }
                }
                return Poll::Ready(Ok(()));
            }

            {
                let mut guard = this.state.inner.lock();
                if let Some(err) = guard.rx_error.take() {
                    this.eof = true;
                    return Poll::Ready(Err(err));
                }
                if let Some(chunk) = guard.rx_queue.pop_front() {
                    guard.rx_buffered_bytes = guard.rx_buffered_bytes.saturating_sub(chunk.len());
                    if !chunk.is_empty() {
                        this.current = chunk;
                    }
                    continue;
                }
                if guard.peer_fin {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                if !guard
                    .read_waker
                    .as_ref()
                    .is_some_and(|w| w.will_wake(cx.waker()))
                {
                    guard.read_waker = Some(cx.waker().clone());
                }
            }

            // Reliably flush any deferred `WINDOW_UPDATE` that hit a full `out_tx`,
            // registering `cx.waker()` on `upd_poll_sender` while `out_tx` remains full.
            if this.unreplenished_read >= YAMUX_INITIAL_WINDOW / 2 {
                let delta = this.unreplenished_read.min(YAMUX_MAX_WINDOW);
                if this
                    .out_tx
                    .try_send(YamuxFrame::window_update(0, this.stream_id, delta))
                    .is_ok()
                {
                    this.unreplenished_read = this.unreplenished_read.saturating_sub(delta);
                    this.upd_poll_sender.abort_send();
                } else if let Poll::Ready(Ok(())) = this.upd_poll_sender.poll_reserve(cx) {
                    let upd = YamuxFrame::window_update(0, this.stream_id, delta);
                    if this.upd_poll_sender.send_item(upd).is_ok() {
                        this.unreplenished_read = this.unreplenished_read.saturating_sub(delta);
                    }
                }
            }

            return Poll::Pending;
        }
    }
}

impl AsyncWrite for YamuxSubStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if this.fin_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Yamux stream already shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        {
            let mut guard = this.state.inner.lock();
            if guard.peer_reset {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "Yamux stream reset by peer",
                )));
            }
            if guard.tunnel_closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Yamux parent tunnel closed",
                )));
            }
            if guard.send_window == 0 {
                if !guard
                    .write_win_waker
                    .as_ref()
                    .is_some_and(|w| w.will_wake(cx.waker()))
                {
                    guard.write_win_waker = Some(cx.waker().clone());
                }
                return Poll::Pending;
            }
        }

        if std::task::ready!(this.poll_sender.poll_reserve(cx)).is_err() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Yamux parent tunnel closed",
            )));
        }

        let take = {
            let mut guard = this.state.inner.lock();
            if guard.peer_reset {
                this.poll_sender.abort_send();
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "Yamux stream reset by peer",
                )));
            }
            if guard.tunnel_closed {
                this.poll_sender.abort_send();
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Yamux parent tunnel closed",
                )));
            }
            if guard.send_window == 0 {
                this.poll_sender.abort_send();
                if !guard
                    .write_win_waker
                    .as_ref()
                    .is_some_and(|w| w.will_wake(cx.waker()))
                {
                    guard.write_win_waker = Some(cx.waker().clone());
                }
                return Poll::Pending;
            }
            let n = buf
                .len()
                .min(YAMUX_MAX_CHUNK)
                .min(guard.send_window as usize);
            guard.send_window -= n as u32;
            n
        };

        let frame = YamuxFrame::data(0, this.stream_id, Bytes::copy_from_slice(&buf[..take]));

        this.poll_sender.send_item(frame).map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "Yamux parent tunnel closed")
        })?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.fin_sent {
            if std::task::ready!(this.poll_sender.poll_reserve(cx)).is_ok() {
                this.fin_sent = true;
                let _ = this.poll_sender.send_item(YamuxFrame::data(
                    YAMUX_FLAG_FIN,
                    this.stream_id,
                    Bytes::new(),
                ));
                this.poll_sender.close();
            } else {
                this.fin_sent = true;
                this.poll_sender.close();
            }
        }
        Poll::Ready(Ok(()))
    }
}

async fn run_yamux_writer_loop<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut out_rx: mpsc::Receiver<YamuxFrame>,
    pending_closes: Arc<PendingYamuxCloses>,
) {
    let mut buf = BytesMut::with_capacity(16 * 1024);
    loop {
        let notified = pending_closes.notify.notified();
        let next_frame = if let Ok(frame) = out_rx.try_recv() {
            Some(frame)
        } else if let Some(close_frame) = pending_closes.pop() {
            Some(close_frame)
        } else {
            tokio::select! {
                _ = notified => match pending_closes.pop() {
                    Some(f) => Some(f),
                    None => continue,
                },
                res = out_rx.recv() => match res {
                    Some(f) => Some(f),
                    None => pending_closes.pop(),
                },
            }
        };

        let Some(frame) = next_frame else {
            break;
        };
        buf.clear();
        frame.encode(&mut buf);
        if writer.write_all(&buf).await.is_err() {
            break;
        }
        if out_rx.is_empty() && pending_closes.queue.lock().is_empty() && writer.flush().await.is_err() {
            break;
        }
    }
    let _ = writer.shutdown().await;
}

/// Spawns an inbound Yamux session demultiplexer over `stream`,
/// returning a receiver of accepted [`BoxStream`] sub-streams.
pub fn accept_yamux(stream: BoxStream) -> mpsc::Receiver<BoxStream> {
    let (accept_tx, accept_rx) = mpsc::channel::<BoxStream>(128);
    let (out_tx, out_rx) = mpsc::channel::<YamuxFrame>(256);
    let pending_closes = Arc::new(PendingYamuxCloses::default());

    let (mut reader, writer) = tokio::io::split(stream);
    let closes_w = Arc::clone(&pending_closes);

    tokio::spawn(async move {
        run_yamux_writer_loop(writer, out_rx, closes_w).await;
    });

    tokio::spawn(async move {
        let mut streams: HashMap<u32, Arc<YamuxStreamState>> = HashMap::new();

        while let Ok(Some(frame)) = YamuxFrame::read_from(&mut reader).await {
            if frame.frame_type == YAMUX_TYPE_PING {
                if (frame.flags & YAMUX_FLAG_SYN) != 0 {
                    let _ = out_tx
                        .send(YamuxFrame::ping(YAMUX_FLAG_ACK, frame.length_or_delta))
                        .await;
                }
                continue;
            }
            if frame.frame_type == YAMUX_TYPE_GO_AWAY {
                break;
            }

            if (frame.flags & YAMUX_FLAG_SYN) != 0
                && frame.stream_id != 0
                && !streams.contains_key(&frame.stream_id)
            {
                streams.retain(|_, st| !st.is_fully_closed());
                let syn_delta = if frame.frame_type == YAMUX_TYPE_WINDOW_UPDATE {
                    frame.length_or_delta
                } else {
                    0
                };
                let init_send_win = YAMUX_INITIAL_WINDOW.saturating_add(syn_delta);
                let state = YamuxStreamState::new(init_send_win);
                if frame.frame_type == YAMUX_TYPE_DATA && !frame.payload.is_empty() {
                    let _ = state.push_rx(frame.payload.clone());
                }
                streams.insert(frame.stream_id, Arc::clone(&state));

                // Acknowledge stream creation + grant up to 4 MiB credit window
                let _ = out_tx
                    .send(YamuxFrame::window_update(
                        YAMUX_FLAG_ACK,
                        frame.stream_id,
                        YAMUX_MAX_WINDOW - YAMUX_INITIAL_WINDOW,
                    ))
                    .await;

                let sub = YamuxSubStream::new(
                    frame.stream_id,
                    state,
                    out_tx.clone(),
                    Arc::clone(&pending_closes),
                );
                if accept_tx.send(Box::new(sub)).await.is_err() {
                    break;
                }
            } else if frame.frame_type == YAMUX_TYPE_WINDOW_UPDATE && frame.length_or_delta > 0 {
                if let Some(state) = streams.get(&frame.stream_id) {
                    state.add_send_window(frame.length_or_delta);
                }
            } else if frame.frame_type == YAMUX_TYPE_DATA && !frame.payload.is_empty() {
                if let Some(state) = streams.get(&frame.stream_id).cloned() {
                    match state.push_rx(frame.payload) {
                        Ok(true) => {}
                        Ok(false) => {
                            streams.remove(&frame.stream_id);
                        }
                        Err(()) => {
                            streams.remove(&frame.stream_id);
                            let rst =
                                YamuxFrame::window_update(YAMUX_FLAG_RST, frame.stream_id, 0);
                            if let Err(mpsc::error::TrySendError::Full(f)) = out_tx.try_send(rst) {
                                pending_closes.push(f);
                            }
                        }
                    }
                }
            }

            if (frame.flags & YAMUX_FLAG_RST) != 0 {
                if let Some(state) = streams.remove(&frame.stream_id) {
                    state.on_peer_reset();
                }
            } else if (frame.flags & YAMUX_FLAG_FIN) != 0 {
                let remove = streams
                    .get(&frame.stream_id)
                    .is_some_and(|st| st.on_peer_fin());
                if remove {
                    streams.remove(&frame.stream_id);
                }
            }
        }

        for (_, st) in streams.drain() {
            st.on_tunnel_closed();
        }
    });

    accept_rx
}

/// Outbound Yamux client session opening odd-numbered client sub-streams (`1, 3, 5...`).
pub struct YamuxClient {
    next_stream_id: AtomicU32,
    out_tx: mpsc::Sender<YamuxFrame>,
    pending_closes: Arc<PendingYamuxCloses>,
    streams: Arc<Mutex<HashMap<u32, Arc<YamuxStreamState>>>>,
    alive: Arc<AtomicBool>,
}

impl YamuxClient {
    pub fn new(stream: BoxStream) -> Self {
        let (out_tx, out_rx) = mpsc::channel::<YamuxFrame>(256);
        let pending_closes = Arc::new(PendingYamuxCloses::default());
        let streams: Arc<Mutex<HashMap<u32, Arc<YamuxStreamState>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));

        let (mut reader, writer) = tokio::io::split(stream);
        let alive_w = Arc::clone(&alive);
        let closes_w = Arc::clone(&pending_closes);
        tokio::spawn(async move {
            run_yamux_writer_loop(writer, out_rx, closes_w).await;
            alive_w.store(false, Ordering::Release);
        });

        let streams_r = Arc::clone(&streams);
        let out_tx_r = out_tx.clone();
        let closes_r = Arc::clone(&pending_closes);
        let alive_r = Arc::clone(&alive);
        tokio::spawn(async move {
            while let Ok(Some(frame)) = YamuxFrame::read_from(&mut reader).await {
                if frame.frame_type == YAMUX_TYPE_PING {
                    if (frame.flags & YAMUX_FLAG_SYN) != 0 {
                        let _ = out_tx_r
                            .send(YamuxFrame::ping(YAMUX_FLAG_ACK, frame.length_or_delta))
                            .await;
                    }
                    continue;
                }
                if frame.frame_type == YAMUX_TYPE_GO_AWAY {
                    break;
                }
                if frame.frame_type == YAMUX_TYPE_WINDOW_UPDATE && frame.length_or_delta > 0 {
                    if let Some(state) = streams_r.lock().get(&frame.stream_id).cloned() {
                        state.add_send_window(frame.length_or_delta);
                    }
                } else if frame.frame_type == YAMUX_TYPE_DATA && !frame.payload.is_empty() {
                    let state = streams_r.lock().get(&frame.stream_id).cloned();
                    if let Some(state) = state {
                        match state.push_rx(frame.payload) {
                            Ok(true) => {}
                            Ok(false) => {
                                streams_r.lock().remove(&frame.stream_id);
                            }
                            Err(()) => {
                                streams_r.lock().remove(&frame.stream_id);
                                let rst = YamuxFrame::window_update(
                                    YAMUX_FLAG_RST,
                                    frame.stream_id,
                                    0,
                                );
                                if let Err(mpsc::error::TrySendError::Full(f)) =
                                    out_tx_r.try_send(rst)
                                {
                                    closes_r.push(f);
                                }
                            }
                        }
                    }
                }
                if (frame.flags & YAMUX_FLAG_RST) != 0 {
                    if let Some(state) = streams_r.lock().remove(&frame.stream_id) {
                        state.on_peer_reset();
                    }
                } else if (frame.flags & YAMUX_FLAG_FIN) != 0 {
                    let mut guard = streams_r.lock();
                    let remove = guard
                        .get(&frame.stream_id)
                        .is_some_and(|st| st.on_peer_fin());
                    if remove {
                        guard.remove(&frame.stream_id);
                    }
                }
            }
            alive_r.store(false, Ordering::Release);
            let remaining: Vec<Arc<YamuxStreamState>> =
                streams_r.lock().drain().map(|(_, st)| st).collect();
            for st in remaining {
                st.on_tunnel_closed();
            }
        });

        Self {
            next_stream_id: AtomicU32::new(1),
            out_tx,
            pending_closes,
            streams,
            alive,
        }
    }

    pub async fn open_stream(&self) -> Result<YamuxSubStream> {
        if !self.alive.load(Ordering::Acquire) {
            bail!("Yamux client tunnel is closed");
        }
        let sid = self.next_stream_id.fetch_add(2, Ordering::Relaxed);
        let state = YamuxStreamState::new(YAMUX_INITIAL_WINDOW);
        {
            let mut guard = self.streams.lock();
            guard.retain(|_, st| !st.is_fully_closed());
            guard.insert(sid, Arc::clone(&state));
        }

        let syn = YamuxFrame::window_update(
            YAMUX_FLAG_SYN,
            sid,
            YAMUX_MAX_WINDOW - YAMUX_INITIAL_WINDOW,
        );
        if self.out_tx.send(syn).await.is_err() {
            self.streams.lock().remove(&sid);
            bail!("failed to send Yamux SYN frame");
        }
        Ok(YamuxSubStream::new(
            sid,
            state,
            self.out_tx.clone(),
            Arc::clone(&self.pending_closes),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_yamux_window_credit_preserved_and_fin_delivered_when_out_tx_full() {
        let (out_tx, mut out_rx) = mpsc::channel::<YamuxFrame>(1);
        let pending_closes = Arc::new(PendingYamuxCloses::default());
        let state = YamuxStreamState::new(YAMUX_INITIAL_WINDOW);

        let mut sub =
            YamuxSubStream::new(7, Arc::clone(&state), out_tx.clone(), Arc::clone(&pending_closes));

        // Saturate out_tx (capacity 1) with a dummy ping frame.
        out_tx.try_send(YamuxFrame::ping(0, 123)).unwrap();

        // Feed >= YAMUX_INITIAL_WINDOW / 2 (128 KiB) bytes into sub and read them while out_tx is FULL!
        let big_len = (YAMUX_INITIAL_WINDOW / 2) as usize + 1024;
        assert_eq!(state.push_rx(Bytes::from(vec![0x55u8; big_len])), Ok(true));
        let mut read_back = vec![0u8; big_len];
        sub.read_exact(&mut read_back).await.unwrap();

        // Because out_tx was full, unreplenished_read MUST NOT have been wiped to 0!
        assert_eq!(sub.unreplenished_read, big_len as u32);
        assert_eq!(sub.unacked_consumed(), big_len as u32);

        // Drain the blocking ping frame, then read 1 more byte: WindowUpdate with full accumulated delta must emit!
        let _ = out_rx.recv().await.unwrap();
        assert_eq!(state.push_rx(Bytes::from_static(b"x")), Ok(true));
        let mut one = [0u8; 1];
        sub.read_exact(&mut one).await.unwrap();
        assert_eq!(sub.unreplenished_read, 0);

        let win_upd = out_rx.recv().await.unwrap();
        assert_eq!(win_upd.frame_type, YAMUX_TYPE_WINDOW_UPDATE);
        assert_eq!(win_upd.stream_id, 7);
        assert_eq!(win_upd.length_or_delta, (big_len + 1) as u32);

        // Re-saturate out_tx and drop `sub`: FIN must STILL be reliably delivered!
        out_tx.try_send(YamuxFrame::ping(0, 456)).unwrap();
        drop(sub);

        let first = out_rx.recv().await.unwrap();
        assert_eq!(first.frame_type, YAMUX_TYPE_PING);

        let fin = tokio::select! {
            Some(f) = out_rx.recv() => f,
            _ = pending_closes.notify.notified() => pending_closes.pop().unwrap(),
        };
        assert_eq!(fin.stream_id, 7);
        assert_ne!(fin.flags & YAMUX_FLAG_FIN, 0);
    }

    #[tokio::test]
    async fn test_yamux_poll_write_select_cancel_then_smaller_buf_no_panic() {
        let (out_tx, mut out_rx) = mpsc::channel::<YamuxFrame>(1);
        let pending_closes = Arc::new(PendingYamuxCloses::default());
        let state = YamuxStreamState::new(YAMUX_INITIAL_WINDOW);
        let mut sub = YamuxSubStream::new(9, state, out_tx.clone(), pending_closes);

        // Fill the 1-slot channel so next poll_write blocks on poll_reserve.
        out_tx.try_send(YamuxFrame::ping(0, 1)).unwrap();

        let large = [0xAAu8; 4096];
        // Start and cancel a 4096-byte write via select!
        tokio::select! {
            biased;
            _ = sub.write(&large) => panic!("write should have been pending"),
            _ = std::future::ready(()) => {}
        }

        // Free space, then write a tiny 3-byte slice: must return Ok(3), never Ok(4096)!
        let _ = out_rx.recv().await.unwrap();
        let small = [0xBBu8; 3];
        let n = sub.write(&small).await.unwrap();
        assert_eq!(n, 3);

        let frame = out_rx.recv().await.unwrap();
        assert_eq!(frame.payload.as_ref(), &small[..]);
    }

    #[tokio::test]
    async fn test_yamux_deferred_window_update_flushes_without_extra_rx_and_poll_write_respects_send_window() {
        use std::time::Duration;

        // 1. `#79`: When peer exhausted its send window and stopped sending while `out_tx` was full,
        // freeing `out_tx` capacity wakes `poll_read` via `upd_poll_sender` and flushes `WINDOW_UPDATE`!
        {
            let (out_tx, mut out_rx) = mpsc::channel::<YamuxFrame>(1);
            let pending_closes = Arc::new(PendingYamuxCloses::default());
            let state = YamuxStreamState::new(YAMUX_INITIAL_WINDOW);
            let mut sub = YamuxSubStream::new(15, Arc::clone(&state), out_tx.clone(), pending_closes);

            out_tx.try_send(YamuxFrame::ping(0, 99)).unwrap();
            let win_bytes = YAMUX_INITIAL_WINDOW as usize;
            assert_eq!(state.push_rx(Bytes::from(vec![0x66u8; win_bytes])), Ok(true));
            let mut read_all = vec![0u8; win_bytes];
            sub.read_exact(&mut read_all).await.unwrap();
            assert_eq!(sub.unacked_consumed(), YAMUX_INITIAL_WINDOW);

            let waiter = tokio::spawn(async move {
                let mut next = [0u8; 3];
                sub.read_exact(&mut next).await.unwrap();
                assert_eq!(&next, b"eof");
            });
            tokio::task::yield_now().await;

            // Drain the blocking ping frame -> `upd_poll_sender` wakes `poll_read` and sends `WINDOW_UPDATE`!
            let p = out_rx.recv().await.unwrap();
            assert_eq!(p.frame_type, YAMUX_TYPE_PING);

            let upd = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
                .await
                .expect("YamuxSubStream must emit deferred WINDOW_UPDATE once out_tx drains")
                .unwrap();
            assert_eq!(upd.frame_type, YAMUX_TYPE_WINDOW_UPDATE);
            assert_eq!(upd.stream_id, 15);
            assert_eq!(upd.length_or_delta, YAMUX_INITIAL_WINDOW);

            assert_eq!(state.push_rx(Bytes::from_static(b"eof")), Ok(true));
            waiter.await.unwrap();
        }

        // 2. `#80`: Standard Yamux peer opens stream with 256 KiB initial window (`delta = 0`);
        // server `poll_write` suspends once 256 KiB are in flight and resumes upon `WINDOW_UPDATE`!
        {
            let (mut raw_cli, raw_srv) = tokio::io::duplex(512 * 1024);
            let mut accept_rx = accept_yamux(Box::new(raw_srv));

            let mut wire = BytesMut::new();
            YamuxFrame::window_update(YAMUX_FLAG_SYN, 5, 0).encode(&mut wire);
            raw_cli.write_all(&wire).await.unwrap();

            let mut srv_sub = accept_rx.recv().await.unwrap();
            let ack = YamuxFrame::read_from(&mut raw_cli).await.unwrap().unwrap();
            assert_eq!(ack.frame_type, YAMUX_TYPE_WINDOW_UPDATE);
            assert_ne!(ack.flags & YAMUX_FLAG_ACK, 0);

            // Server writes full 256 KiB initial window
            let full = vec![0xCCu8; YAMUX_INITIAL_WINDOW as usize];
            srv_sub.write_all(&full).await.unwrap();

            // Next write MUST suspend (`Poll::Pending`) because client hasn't sent `WINDOW_UPDATE` yet!
            let tail = [0xDDu8; 512];
            let blocked =
                tokio::time::timeout(Duration::from_millis(60), srv_sub.write(&tail)).await;
            assert!(
                blocked.is_err(),
                "Yamux poll_write must suspend when send_window == 0"
            );

            // Drain the 256 KiB on raw client and send `WINDOW_UPDATE(delta = 4096)`
            let mut drained = 0usize;
            while drained < full.len() {
                let f = YamuxFrame::read_from(&mut raw_cli).await.unwrap().unwrap();
                assert_eq!(f.frame_type, YAMUX_TYPE_DATA);
                drained += f.payload.len();
            }
            wire.clear();
            YamuxFrame::window_update(0, 5, 4096).encode(&mut wire);
            raw_cli.write_all(&wire).await.unwrap();

            // Suspended write immediately wakes and completes!
            tokio::time::timeout(Duration::from_secs(2), srv_sub.write_all(&tail))
                .await
                .expect("WINDOW_UPDATE must wake suspended Yamux writer")
                .unwrap();

            let tail_frame = YamuxFrame::read_from(&mut raw_cli).await.unwrap().unwrap();
            assert_eq!(tail_frame.payload.as_ref(), &tail[..]);
        }
    }
}
