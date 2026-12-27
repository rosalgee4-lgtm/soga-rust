use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use anyhow::{Result, bail};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::PollSender;

use crate::BoxStream;

pub const SMUX_CMD_SYN: u8 = 0;
pub const SMUX_CMD_FIN: u8 = 1;
pub const SMUX_CMD_PSH: u8 = 2;
pub const SMUX_CMD_NOP: u8 = 3;
pub const SMUX_CMD_UPD: u8 = 4;

/// Default Smux v2 per-stream receive window (`256 KiB`).
pub const SMUX_DEFAULT_WINDOW: u32 = 256 * 1024;
/// Maximum buffered unread bytes per Smux sub-stream (`4 MiB`).
pub const SMUX_MAX_STREAM_BUFFER: usize = 4 * 1024 * 1024;
/// Maximum buffered unread bytes across an entire Smux session (`16 MiB`).
pub const SMUX_MAX_SESSION_BUFFER: usize = 16 * 1024 * 1024;
/// Periodic Smux `cmdNOP` keepalive interval (`10s`, well inside `xtaci/smux`'s `30s` timeout).
pub const SMUX_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const SMUX_MAX_FRAME_DATA: usize = 32 * 1024;

/// 8-byte little-endian Smux v1/v2 frame (`[ver: u8][cmd: u8][length: u16 LE][stream_id: u32 LE]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmuxFrame {
    pub version: u8,
    pub cmd: u8,
    pub stream_id: u32,
    pub payload: Bytes,
}

impl SmuxFrame {
    pub fn encode(&self, out: &mut BytesMut) {
        out.reserve(8 + self.payload.len());
        out.put_u8(self.version);
        out.put_u8(self.cmd);
        out.put_u16_le(self.payload.len() as u16);
        out.put_u32_le(self.stream_id);
        out.put_slice(&self.payload);
    }

    pub async fn read_from<R: AsyncRead + Unpin + ?Sized>(
        reader: &mut R,
    ) -> io::Result<Option<Self>> {
        let mut hdr = [0u8; 8];
        match reader.read_exact(&mut hdr).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }

        let version = hdr[0];
        if version != 1 && version != 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported Smux version {version}"),
            ));
        }
        let cmd = hdr[1];
        let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
        let stream_id = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);

        let mut payload = BytesMut::zeroed(len);
        if len > 0 {
            reader.read_exact(&mut payload).await?;
        }

        Ok(Some(Self {
            version,
            cmd,
            stream_id,
            payload: payload.freeze(),
        }))
    }

    pub fn nop(version: u8) -> Self {
        Self {
            version,
            cmd: SMUX_CMD_NOP,
            stream_id: 0,
            payload: Bytes::new(),
        }
    }

    pub fn upd_v2(stream_id: u32, consumed: u32, window: u32) -> Self {
        let mut b = BytesMut::with_capacity(8);
        b.put_u32_le(consumed);
        b.put_u32_le(window);
        Self {
            version: 2,
            cmd: SMUX_CMD_UPD,
            stream_id,
            payload: b.freeze(),
        }
    }

    pub fn parse_upd_payload(&self) -> io::Result<(u32, u32)> {
        if self.payload.len() < 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Smux v2 UPD payload too short: {}", self.payload.len()),
            ));
        }
        let consumed = u32::from_le_bytes([
            self.payload[0],
            self.payload[1],
            self.payload[2],
            self.payload[3],
        ]);
        let window = u32::from_le_bytes([
            self.payload[4],
            self.payload[5],
            self.payload[6],
            self.payload[7],
        ]);
        Ok((consumed, window))
    }
}

#[derive(Default)]
pub(crate) struct PendingSmuxCloses {
    queue: Mutex<VecDeque<SmuxFrame>>,
    notify: Notify,
}

impl PendingSmuxCloses {
    fn push(&self, frame: SmuxFrame) {
        self.queue.lock().push_back(frame);
        self.notify.notify_one();
    }

    fn pop(&self) -> Option<SmuxFrame> {
        self.queue.lock().pop_front()
    }
}

struct SmuxStreamInner {
    rx_queue: VecDeque<Bytes>,
    rx_buffered_bytes: usize,
    peer_fin: bool,
    rx_error: Option<io::Error>,
    local_closed: bool,
    tunnel_closed: bool,
    read_waker: Option<Waker>,
    peer_consumed: u32,
    peer_window: u32,
    write_win_waker: Option<Waker>,
}

pub(crate) struct SmuxStreamState {
    inner: Mutex<SmuxStreamInner>,
    rx_space_notify: Notify,
    session_buffered: Arc<AtomicUsize>,
    session_space_notify: Arc<Notify>,
}

impl SmuxStreamState {
    pub(crate) fn new(
        session_buffered: Arc<AtomicUsize>,
        session_space_notify: Arc<Notify>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(SmuxStreamInner {
                rx_queue: VecDeque::new(),
                rx_buffered_bytes: 0,
                peer_fin: false,
                rx_error: None,
                local_closed: false,
                tunnel_closed: false,
                read_waker: None,
                peer_consumed: 0,
                peer_window: SMUX_DEFAULT_WINDOW,
                write_win_waker: None,
            }),
            rx_space_notify: Notify::new(),
            session_buffered,
            session_space_notify,
        })
    }

    async fn push_rx_v1(&self, payload: Bytes) -> bool {
        if payload.is_empty() {
            return !self.inner.lock().local_closed;
        }
        if payload.len() > SMUX_MAX_STREAM_BUFFER {
            self.fail_overflow("Smux v1 frame exceeds 4 MiB stream buffer limit");
            return false;
        }
        loop {
            let stream_notified = self.rx_space_notify.notified();
            let session_notified = self.session_space_notify.notified();
            {
                let mut guard = self.inner.lock();
                if guard.local_closed
                    || guard.tunnel_closed
                    || guard.peer_fin
                    || guard.rx_error.is_some()
                {
                    return false;
                }
                let len = payload.len();
                if guard.rx_buffered_bytes.saturating_add(len) <= SMUX_MAX_STREAM_BUFFER
                    && self
                        .session_buffered
                        .load(Ordering::Acquire)
                        .saturating_add(len)
                        <= SMUX_MAX_SESSION_BUFFER
                {
                    guard.rx_buffered_bytes += len;
                    self.session_buffered.fetch_add(len, Ordering::AcqRel);
                    guard.rx_queue.push_back(payload);
                    let waker = guard.read_waker.take();
                    drop(guard);
                    if let Some(w) = waker {
                        w.wake();
                    }
                    return true;
                }
            }
            tokio::select! {
                _ = stream_notified => {}
                _ = session_notified => {}
            }
        }
    }

    fn push_rx_v2(&self, payload: Bytes) -> std::result::Result<bool, ()> {
        if payload.is_empty() {
            return Ok(!self.inner.lock().local_closed);
        }
        let len = payload.len();
        let mut guard = self.inner.lock();
        if guard.local_closed || guard.tunnel_closed {
            return Ok(false);
        }
        // Smux v2 enforces strict per-stream flow control (`SMUX_DEFAULT_WINDOW = 256 KiB`,
        // `SMUX_MAX_STREAM_BUFFER = 4 MiB`); do not kill new v2 streams on `SMUX_MAX_SESSION_BUFFER`
        // (`16 MiB` = 64 * `256 KiB`) when sibling streams hold valid advertised window bytes.
        if guard.rx_buffered_bytes.saturating_add(len) > SMUX_MAX_STREAM_BUFFER {
            drop(guard);
            self.fail_overflow("Smux v2 stream exceeded 4 MiB bounded receive buffer");
            return Err(());
        }
        guard.rx_buffered_bytes += len;
        self.session_buffered.fetch_add(len, Ordering::AcqRel);
        guard.rx_queue.push_back(payload);
        let waker = guard.read_waker.take();
        drop(guard);
        if let Some(w) = waker {
            w.wake();
        }
        Ok(true)
    }

    fn fail_overflow(&self, msg: &'static str) {
        let (rw, ww, drained) = {
            let mut guard = self.inner.lock();
            guard.rx_queue.clear();
            let drained = std::mem::replace(&mut guard.rx_buffered_bytes, 0);
            if drained > 0 {
                self.session_buffered.fetch_sub(drained, Ordering::AcqRel);
            }
            guard.rx_error = Some(io::Error::new(io::ErrorKind::InvalidData, msg));
            (guard.read_waker.take(), guard.write_win_waker.take(), drained)
        };
        if let Some(w) = rw {
            w.wake();
        }
        if let Some(w) = ww {
            w.wake();
        }
        self.rx_space_notify.notify_waiters();
        if drained > 0 {
            self.session_space_notify.notify_waiters();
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
        self.rx_space_notify.notify_waiters();
        local_closed
    }

    fn on_peer_upd(&self, consumed: u32, window: u32) {
        let waker = {
            let mut guard = self.inner.lock();
            if consumed.wrapping_sub(guard.peer_consumed) < 0x8000_0000 {
                guard.peer_consumed = consumed;
            }
            guard.peer_window = window;
            guard.write_win_waker.take()
        };
        if let Some(w) = waker {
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
        self.rx_space_notify.notify_waiters();
        self.session_space_notify.notify_waiters();
    }

    fn on_local_drop(&self) {
        let drained = {
            let mut guard = self.inner.lock();
            guard.local_closed = true;
            guard.rx_queue.clear();
            let drained = std::mem::replace(&mut guard.rx_buffered_bytes, 0);
            if drained > 0 {
                self.session_buffered.fetch_sub(drained, Ordering::AcqRel);
            }
            drained
        };
        self.rx_space_notify.notify_waiters();
        if drained > 0 {
            self.session_space_notify.notify_waiters();
        }
    }

    fn is_fully_closed(&self) -> bool {
        let guard = self.inner.lock();
        guard.local_closed && (guard.peer_fin || guard.rx_error.is_some())
    }
}

/// Multiplexed Smux v1/v2 child stream with bounded receive buffering and v2 window flow control.
pub struct SmuxSubStream {
    version: u8,
    stream_id: u32,
    state: Arc<SmuxStreamState>,
    current: Bytes,
    out_tx: mpsc::Sender<SmuxFrame>,
    poll_sender: PollSender<SmuxFrame>,
    upd_poll_sender: PollSender<SmuxFrame>,
    pending_closes: Arc<PendingSmuxCloses>,
    consumed_bytes: u32,
    unacked_consumed: u32,
    sent_bytes: u32,
    eof: bool,
    fin_sent: bool,
}

impl SmuxSubStream {
    fn new(
        version: u8,
        stream_id: u32,
        state: Arc<SmuxStreamState>,
        out_tx: mpsc::Sender<SmuxFrame>,
        pending_closes: Arc<PendingSmuxCloses>,
    ) -> Self {
        let poll_sender = PollSender::new(out_tx.clone());
        let upd_poll_sender = PollSender::new(out_tx.clone());
        Self {
            version,
            stream_id,
            state,
            current: Bytes::new(),
            out_tx,
            poll_sender,
            upd_poll_sender,
            pending_closes,
            consumed_bytes: 0,
            unacked_consumed: 0,
            sent_bytes: 0,
            eof: false,
            fin_sent: false,
        }
    }

    #[inline]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }
}

impl Drop for SmuxSubStream {
    fn drop(&mut self) {
        self.state.on_local_drop();
        self.upd_poll_sender.abort_send();
        if !self.fin_sent {
            self.fin_sent = true;
            self.poll_sender.abort_send();
            let fin = SmuxFrame {
                version: self.version,
                cmd: SMUX_CMD_FIN,
                stream_id: self.stream_id,
                payload: Bytes::new(),
            };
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

impl AsyncRead for SmuxSubStream {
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

                if this.version == 2 {
                    this.consumed_bytes = this.consumed_bytes.wrapping_add(take as u32);
                    this.unacked_consumed = this.unacked_consumed.saturating_add(take as u32);
                    if this.unacked_consumed >= SMUX_DEFAULT_WINDOW / 2
                        && this
                            .out_tx
                            .try_send(SmuxFrame::upd_v2(
                                this.stream_id,
                                this.consumed_bytes,
                                SMUX_DEFAULT_WINDOW,
                            ))
                            .is_ok()
                    {
                        this.unacked_consumed = 0;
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
                    let clen = chunk.len();
                    guard.rx_buffered_bytes = guard.rx_buffered_bytes.saturating_sub(clen);
                    drop(guard);
                    if clen > 0 {
                        this.state
                            .session_buffered
                            .fetch_sub(clen, Ordering::AcqRel);
                        this.state.rx_space_notify.notify_waiters();
                        this.state.session_space_notify.notify_waiters();
                    }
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

            // Reliably flush any deferred Smux v2 `cmdUPD` that previously hit a full `out_tx`,
            // registering `cx.waker()` on `upd_poll_sender` if `out_tx` is still saturated so
            // `poll_read` wakes immediately as soon as outbound capacity opens.
            if this.version == 2 && this.unacked_consumed >= SMUX_DEFAULT_WINDOW / 2 {
                if this
                    .out_tx
                    .try_send(SmuxFrame::upd_v2(
                        this.stream_id,
                        this.consumed_bytes,
                        SMUX_DEFAULT_WINDOW,
                    ))
                    .is_ok()
                {
                    this.unacked_consumed = 0;
                    this.upd_poll_sender.abort_send();
                } else if let Poll::Ready(Ok(())) = this.upd_poll_sender.poll_reserve(cx) {
                    let upd = SmuxFrame::upd_v2(
                        this.stream_id,
                        this.consumed_bytes,
                        SMUX_DEFAULT_WINDOW,
                    );
                    if this.upd_poll_sender.send_item(upd).is_ok() {
                        this.unacked_consumed = 0;
                    }
                }
            }

            return Poll::Pending;
        }
    }
}

impl AsyncWrite for SmuxSubStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if this.fin_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Smux stream already shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if this.version == 2 {
            let mut guard = this.state.inner.lock();
            if guard.tunnel_closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Smux parent tunnel closed",
                )));
            }
            let inflight = this.sent_bytes.wrapping_sub(guard.peer_consumed);
            let avail = guard.peer_window.saturating_sub(inflight);
            if avail == 0 {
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
                "Smux parent tunnel closed",
            )));
        }

        let take = if this.version == 2 {
            let mut guard = this.state.inner.lock();
            if guard.tunnel_closed {
                this.poll_sender.abort_send();
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Smux parent tunnel closed",
                )));
            }
            let inflight = this.sent_bytes.wrapping_sub(guard.peer_consumed);
            let avail = guard.peer_window.saturating_sub(inflight) as usize;
            if avail == 0 {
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
            buf.len().min(SMUX_MAX_FRAME_DATA).min(avail)
        } else {
            buf.len().min(SMUX_MAX_FRAME_DATA)
        };

        let frame = SmuxFrame {
            version: this.version,
            cmd: SMUX_CMD_PSH,
            stream_id: this.stream_id,
            payload: Bytes::copy_from_slice(&buf[..take]),
        };

        this.poll_sender.send_item(frame).map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "Smux parent tunnel closed")
        })?;
        if this.version == 2 {
            this.sent_bytes = this.sent_bytes.wrapping_add(take as u32);
        }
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
                let _ = this.poll_sender.send_item(SmuxFrame {
                    version: this.version,
                    cmd: SMUX_CMD_FIN,
                    stream_id: this.stream_id,
                    payload: Bytes::new(),
                });
                this.poll_sender.close();
            } else {
                this.fin_sent = true;
                this.poll_sender.close();
            }
        }
        Poll::Ready(Ok(()))
    }
}

async fn run_smux_writer_loop<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut out_rx: mpsc::Receiver<SmuxFrame>,
    pending_closes: Arc<PendingSmuxCloses>,
    session_version: Arc<AtomicU8>,
    keepalive_interval: Duration,
) {
    let mut buf = BytesMut::with_capacity(16 * 1024);
    let mut keepalive = tokio::time::interval(keepalive_interval);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume immediate initial tick so the first NOP fires after `keepalive_interval` (10s).
    keepalive.tick().await;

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
                _ = keepalive.tick() => {
                    let ver = if session_version.load(Ordering::Acquire) == 2 {
                        2
                    } else {
                        1
                    };
                    Some(SmuxFrame::nop(ver))
                }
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
        if out_rx.is_empty()
            && pending_closes.queue.lock().is_empty()
            && writer.flush().await.is_err()
        {
            break;
        }
    }
    let _ = writer.shutdown().await;
}

/// Spawns an inbound Smux v1/v2 session demultiplexer over `stream`,
/// returning a receiver of accepted [`BoxStream`] sub-streams.
pub fn accept_smux(stream: BoxStream, expected_version: u8) -> mpsc::Receiver<BoxStream> {
    accept_smux_with_keepalive(stream, expected_version, SMUX_KEEPALIVE_INTERVAL)
}

fn accept_smux_with_keepalive(
    stream: BoxStream,
    expected_version: u8,
    keepalive_interval: Duration,
) -> mpsc::Receiver<BoxStream> {
    let ver = if expected_version == 2 { 2 } else { 1 };
    let (accept_tx, accept_rx) = mpsc::channel::<BoxStream>(128);
    let (out_tx, out_rx) = mpsc::channel::<SmuxFrame>(256);
    let pending_closes = Arc::new(PendingSmuxCloses::default());
    let session_version = Arc::new(AtomicU8::new(ver));
    let session_buffered = Arc::new(AtomicUsize::new(0));
    let session_space_notify = Arc::new(Notify::new());

    let (mut reader, writer) = tokio::io::split(stream);
    let closes_w = Arc::clone(&pending_closes);
    let ver_w = Arc::clone(&session_version);

    tokio::spawn(async move {
        run_smux_writer_loop(writer, out_rx, closes_w, ver_w, keepalive_interval).await;
    });

    tokio::spawn(async move {
        let mut streams: HashMap<u32, Arc<SmuxStreamState>> = HashMap::new();

        while let Ok(Some(frame)) = SmuxFrame::read_from(&mut reader).await {
            let active_ver = if frame.version == 2 { 2 } else { ver };
            session_version.store(active_ver, Ordering::Release);
            match frame.cmd {
                SMUX_CMD_SYN => {
                    streams.retain(|_, st| !st.is_fully_closed());
                    let state = SmuxStreamState::new(
                        Arc::clone(&session_buffered),
                        Arc::clone(&session_space_notify),
                    );
                    streams.insert(frame.stream_id, Arc::clone(&state));
                    if active_ver == 2 {
                        let _ = out_tx
                            .send(SmuxFrame::upd_v2(frame.stream_id, 0, SMUX_DEFAULT_WINDOW))
                            .await;
                    }
                    let sub = SmuxSubStream::new(
                        active_ver,
                        frame.stream_id,
                        state,
                        out_tx.clone(),
                        Arc::clone(&pending_closes),
                    );
                    if accept_tx.send(Box::new(sub)).await.is_err() {
                        break;
                    }
                }
                SMUX_CMD_PSH => {
                    let Some(state) = streams.get(&frame.stream_id).cloned() else {
                        continue;
                    };
                    if active_ver == 2 {
                        match state.push_rx_v2(frame.payload) {
                            Ok(true) => {}
                            Ok(false) => {
                                streams.remove(&frame.stream_id);
                            }
                            Err(()) => {
                                streams.remove(&frame.stream_id);
                                let fin = SmuxFrame {
                                    version: active_ver,
                                    cmd: SMUX_CMD_FIN,
                                    stream_id: frame.stream_id,
                                    payload: Bytes::new(),
                                };
                                if let Err(mpsc::error::TrySendError::Full(f)) =
                                    out_tx.try_send(fin)
                                {
                                    pending_closes.push(f);
                                }
                            }
                        }
                    } else if !state.push_rx_v1(frame.payload).await {
                        streams.remove(&frame.stream_id);
                    }
                }
                SMUX_CMD_FIN => {
                    let should_remove = streams
                        .get(&frame.stream_id)
                        .is_some_and(|st| st.on_peer_fin());
                    if should_remove {
                        streams.remove(&frame.stream_id);
                    }
                }
                SMUX_CMD_UPD => {
                    if let Ok((consumed, window)) = frame.parse_upd_payload()
                        && let Some(state) = streams.get(&frame.stream_id)
                    {
                        state.on_peer_upd(consumed, window);
                    }
                }
                SMUX_CMD_NOP => {}
                _ => {}
            }
        }

        for (_, st) in streams.drain() {
            st.on_tunnel_closed();
        }
    });

    accept_rx
}

/// Outbound Smux v1/v2 client session opening odd-numbered client sub-streams (`1, 3, 5...`).
pub struct SmuxClient {
    version: u8,
    next_stream_id: AtomicU32,
    out_tx: mpsc::Sender<SmuxFrame>,
    pending_closes: Arc<PendingSmuxCloses>,
    streams: Arc<Mutex<HashMap<u32, Arc<SmuxStreamState>>>>,
    session_buffered: Arc<AtomicUsize>,
    session_space_notify: Arc<Notify>,
    alive: Arc<AtomicBool>,
}

impl SmuxClient {
    pub fn new(stream: BoxStream, version: u8) -> Self {
        let ver = if version == 2 { 2 } else { 1 };
        let (out_tx, out_rx) = mpsc::channel::<SmuxFrame>(256);
        let pending_closes = Arc::new(PendingSmuxCloses::default());
        let streams: Arc<Mutex<HashMap<u32, Arc<SmuxStreamState>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let session_buffered = Arc::new(AtomicUsize::new(0));
        let session_space_notify = Arc::new(Notify::new());
        let session_version = Arc::new(AtomicU8::new(ver));
        let alive = Arc::new(AtomicBool::new(true));

        let (mut reader, writer) = tokio::io::split(stream);
        let alive_w = Arc::clone(&alive);
        let closes_w = Arc::clone(&pending_closes);
        let ver_w = Arc::clone(&session_version);

        tokio::spawn(async move {
            run_smux_writer_loop(
                writer,
                out_rx,
                closes_w,
                ver_w,
                SMUX_KEEPALIVE_INTERVAL,
            )
            .await;
            alive_w.store(false, Ordering::Release);
        });

        let streams_r = Arc::clone(&streams);
        let alive_r = Arc::clone(&alive);
        let out_tx_r = out_tx.clone();
        let closes_r = Arc::clone(&pending_closes);
        tokio::spawn(async move {
            while let Ok(Some(frame)) = SmuxFrame::read_from(&mut reader).await {
                match frame.cmd {
                    SMUX_CMD_PSH => {
                        let state = streams_r.lock().get(&frame.stream_id).cloned();
                        let Some(state) = state else {
                            continue;
                        };
                        if ver == 2 {
                            match state.push_rx_v2(frame.payload) {
                                Ok(true) => {}
                                Ok(false) => {
                                    streams_r.lock().remove(&frame.stream_id);
                                }
                                Err(()) => {
                                    streams_r.lock().remove(&frame.stream_id);
                                    let fin = SmuxFrame {
                                        version: ver,
                                        cmd: SMUX_CMD_FIN,
                                        stream_id: frame.stream_id,
                                        payload: Bytes::new(),
                                    };
                                    if let Err(mpsc::error::TrySendError::Full(f)) =
                                        out_tx_r.try_send(fin)
                                    {
                                        closes_r.push(f);
                                    }
                                }
                            }
                        } else if !state.push_rx_v1(frame.payload).await {
                            streams_r.lock().remove(&frame.stream_id);
                        }
                    }
                    SMUX_CMD_FIN => {
                        let mut guard = streams_r.lock();
                        let should_remove = guard
                            .get(&frame.stream_id)
                            .is_some_and(|st| st.on_peer_fin());
                        if should_remove {
                            guard.remove(&frame.stream_id);
                        }
                    }
                    SMUX_CMD_UPD => {
                        if let Ok((consumed, window)) = frame.parse_upd_payload()
                            && let Some(state) = streams_r.lock().get(&frame.stream_id).cloned()
                        {
                            state.on_peer_upd(consumed, window);
                        }
                    }
                    _ => {}
                }
            }
            alive_r.store(false, Ordering::Release);
            let remaining: Vec<Arc<SmuxStreamState>> =
                streams_r.lock().drain().map(|(_, st)| st).collect();
            for st in remaining {
                st.on_tunnel_closed();
            }
        });

        Self {
            version: ver,
            next_stream_id: AtomicU32::new(1),
            out_tx,
            pending_closes,
            streams,
            session_buffered,
            session_space_notify,
            alive,
        }
    }

    pub async fn open_stream(&self) -> Result<SmuxSubStream> {
        if !self.alive.load(Ordering::Acquire) {
            bail!("Smux client tunnel is closed");
        }
        let sid = self.next_stream_id.fetch_add(2, Ordering::Relaxed);
        let state = SmuxStreamState::new(
            Arc::clone(&self.session_buffered),
            Arc::clone(&self.session_space_notify),
        );
        {
            let mut guard = self.streams.lock();
            guard.retain(|_, st| !st.is_fully_closed());
            guard.insert(sid, Arc::clone(&state));
        }

        let syn = SmuxFrame {
            version: self.version,
            cmd: SMUX_CMD_SYN,
            stream_id: sid,
            payload: Bytes::new(),
        };
        if self.out_tx.send(syn).await.is_err() {
            self.streams.lock().remove(&sid);
            bail!("failed to send Smux SYN frame");
        }
        Ok(SmuxSubStream::new(
            self.version,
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
    async fn test_smux_fin_delivered_when_out_tx_saturated_on_shutdown_and_drop() {
        let (out_tx, mut out_rx) = mpsc::channel::<SmuxFrame>(2);
        let pending_closes = Arc::new(PendingSmuxCloses::default());

        // Fill all 2 slots of out_tx!
        out_tx
            .try_send(SmuxFrame {
                version: 2,
                cmd: SMUX_CMD_NOP,
                stream_id: 0,
                payload: Bytes::new(),
            })
            .unwrap();
        out_tx
            .try_send(SmuxFrame {
                version: 2,
                cmd: SMUX_CMD_NOP,
                stream_id: 0,
                payload: Bytes::new(),
            })
            .unwrap();

        let session_buf = Arc::new(AtomicUsize::new(0));
        let session_notify = Arc::new(Notify::new());
        let st1 = SmuxStreamState::new(Arc::clone(&session_buf), Arc::clone(&session_notify));
        let sub_drop = SmuxSubStream::new(
            2,
            11,
            st1,
            out_tx.clone(),
            Arc::clone(&pending_closes),
        );
        // Drop while out_tx is completely full!
        drop(sub_drop);

        let st2 = SmuxStreamState::new(session_buf, session_notify);
        let mut sub_shutdown = SmuxSubStream::new(
            2,
            13,
            st2,
            out_tx,
            Arc::clone(&pending_closes),
        );
        let shutdown_task = tokio::spawn(async move {
            sub_shutdown.shutdown().await.unwrap();
        });

        // Drain the 2 NOPs + both guaranteed FIN frames!
        let mut seen_fins = Vec::new();
        while seen_fins.len() < 2 {
            let f = tokio::select! {
                Some(f) = out_rx.recv() => f,
                _ = pending_closes.notify.notified() => pending_closes.pop().unwrap(),
            };
            if f.cmd == SMUX_CMD_FIN {
                seen_fins.push(f.stream_id);
            }
        }
        shutdown_task.await.unwrap();
        seen_fins.sort_unstable();
        assert_eq!(seen_fins, vec![11, 13]);
    }

    #[tokio::test]
    async fn test_smux_v2_unacked_consumed_reliably_flushes_upd_when_out_tx_unblocks() {
        let (out_tx, mut out_rx) = mpsc::channel::<SmuxFrame>(1);
        let pending_closes = Arc::new(PendingSmuxCloses::default());
        let session_buf = Arc::new(AtomicUsize::new(0));
        let session_notify = Arc::new(Notify::new());
        let state = SmuxStreamState::new(session_buf, session_notify);
        let mut sub = SmuxSubStream::new(2, 21, Arc::clone(&state), out_tx.clone(), pending_closes);

        // Saturate the 1-slot `out_tx` channel so `try_send` inside `poll_read` fails!
        out_tx.try_send(SmuxFrame::nop(2)).unwrap();

        let full_win = SMUX_DEFAULT_WINDOW as usize;
        assert_eq!(
            state.push_rx_v2(Bytes::from(vec![0x42u8; full_win])),
            Ok(true)
        );

        let mut got = vec![0u8; full_win];
        sub.read_exact(&mut got).await.unwrap();
        assert_eq!(sub.unacked_consumed, SMUX_DEFAULT_WINDOW);

        // Peer is now paused at window=0 and sends NO more data; start a pending `sub.read(...)`
        // and then free `out_tx` capacity -> `upd_poll_sender` MUST wake `poll_read` and emit `cmdUPD`!
        let read_waiter = tokio::spawn(async move {
            let mut next = [0u8; 8];
            let n = sub.read(&mut next).await.unwrap();
            assert_eq!(n, 4);
            assert_eq!(&next[..4], b"done");
            assert_eq!(sub.unacked_consumed, 4);
        });
        tokio::task::yield_now().await;

        let first = out_rx.recv().await.unwrap();
        assert_eq!(first.cmd, SMUX_CMD_NOP);

        let upd = tokio::time::timeout(Duration::from_secs(2), out_rx.recv())
            .await
            .expect("SmuxSubStream must flush deferred cmdUPD once out_tx drains")
            .unwrap();
        assert_eq!(upd.cmd, SMUX_CMD_UPD);
        assert_eq!(upd.stream_id, 21);
        assert_eq!(
            upd.parse_upd_payload().unwrap(),
            (SMUX_DEFAULT_WINDOW, SMUX_DEFAULT_WINDOW)
        );

        assert_eq!(state.push_rx_v2(Bytes::from_static(b"done")), Ok(true));
        read_waiter.await.unwrap();
    }

    #[tokio::test]
    async fn test_smux_v2_poll_write_suspends_at_peer_window_and_resumes_on_peer_upd() {
        let (cli_io, srv_io) = tokio::io::duplex(512 * 1024);
        let mut srv_rx = accept_smux(Box::new(srv_io), 2);
        let client = SmuxClient::new(Box::new(cli_io), 2);

        let mut cli_sub = client.open_stream().await.unwrap();
        let mut srv_sub = srv_rx.recv().await.unwrap();

        // Fill the entire 256 KiB peer window WITHOUT reading on `srv_sub` yet!
        let chunk = vec![0x7Au8; SMUX_DEFAULT_WINDOW as usize];
        cli_sub.write_all(&chunk).await.unwrap();

        // Next write MUST suspend (`Poll::Pending`) because peer window is exhausted!
        let extra = [0x9Bu8; 1024];
        let blocked = tokio::time::timeout(Duration::from_millis(60), cli_sub.write(&extra)).await;
        assert!(
            blocked.is_err(),
            "Smux v2 poll_write must suspend when inflight bytes reach peer window"
        );

        // Drain 256 KiB on `srv_sub` -> emits `cmdUPD` -> unblocks `cli_sub.write_all`!
        let srv_drain = tokio::spawn(async move {
            let mut buf = vec![0u8; SMUX_DEFAULT_WINDOW as usize + extra.len()];
            srv_sub.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf[..SMUX_DEFAULT_WINDOW as usize], chunk.as_slice());
            assert_eq!(&buf[SMUX_DEFAULT_WINDOW as usize..], &extra[..]);
        });

        tokio::time::timeout(Duration::from_secs(2), cli_sub.write_all(&extra))
            .await
            .expect("peer cmdUPD must wake suspended Smux v2 writer")
            .unwrap();
        srv_drain.await.unwrap();
    }

    #[tokio::test]
    async fn test_smux_v2_bounded_4mib_rx_buffer_rejects_runaway_peer_and_keepalive_emits_nop() {
        // 1. Keepalive test (`#81`): writer loop emits `SMUX_CMD_NOP` periodically on idle tunnel.
        {
            let (mut raw_cli, raw_srv) = tokio::io::duplex(4096);
            let _accept_rx =
                accept_smux_with_keepalive(Box::new(raw_srv), 2, Duration::from_millis(35));

            let nop = tokio::time::timeout(Duration::from_secs(2), SmuxFrame::read_from(&mut raw_cli))
                .await
                .expect("Smux writer loop must emit periodic NOP keepalive")
                .unwrap()
                .unwrap();
            assert_eq!(nop.cmd, SMUX_CMD_NOP);
            assert_eq!(nop.version, 2);
            assert_eq!(nop.stream_id, 0);
        }

        // 2. Bounded 4 MiB RX buffer test (`#34`): misbehaving Smux v2 peer exceeding 4 MiB is closed with FIN!
        {
            let (mut raw_cli, raw_srv) = tokio::io::duplex(256 * 1024);
            let mut accept_rx = accept_smux(Box::new(raw_srv), 2);

            let mut wire = BytesMut::new();
            SmuxFrame {
                version: 2,
                cmd: SMUX_CMD_SYN,
                stream_id: 3,
                payload: Bytes::new(),
            }
            .encode(&mut wire);
            raw_cli.write_all(&wire).await.unwrap();

            let mut srv_sub = accept_rx.recv().await.unwrap();
            // Drain initial server `cmdUPD`
            let init_upd = SmuxFrame::read_from(&mut raw_cli).await.unwrap().unwrap();
            assert_eq!(init_upd.cmd, SMUX_CMD_UPD);

            // Flood > 4 MiB (`129 * 32 KiB = 4 MiB + 32 KiB`) without `srv_sub` reading!
            let payload_32k = Bytes::from(vec![0x33u8; 32 * 1024]);
            for _ in 0..129 {
                wire.clear();
                SmuxFrame {
                    version: 2,
                    cmd: SMUX_CMD_PSH,
                    stream_id: 3,
                    payload: payload_32k.clone(),
                }
                .encode(&mut wire);
                if raw_cli.write_all(&wire).await.is_err() {
                    break;
                }
            }

            // Server must emit `SMUX_CMD_FIN` for the overflowing stream and reject `read` with `Err(InvalidData)`!
            let fin = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let f = SmuxFrame::read_from(&mut raw_cli).await.unwrap().unwrap();
                    if f.cmd == SMUX_CMD_FIN && f.stream_id == 3 {
                        return f;
                    }
                }
            })
            .await
            .expect("server must emit FIN for overflowed Smux v2 stream");
            assert_eq!(fin.stream_id, 3);

            let mut tmp = vec![0u8; 4096];
            let err = tokio::time::timeout(Duration::from_secs(3), srv_sub.read(&mut tmp))
                .await
                .expect("overflowed Smux v2 stream must fail promptly")
                .expect_err("overflowed Smux v2 stream must return error");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[tokio::test]
    async fn test_smux_v1_cross_stream_16mib_session_buffer_wakes_blocked_stream() {
        let (mut raw_cli, raw_srv) = tokio::io::duplex(256 * 1024);
        let mut accept_rx = accept_smux(Box::new(raw_srv), 1);

        // Open 5 Smux v1 streams: 1, 3, 5, 7, 9.
        let mut srv_streams = Vec::new();
        let mut wire = BytesMut::new();
        for sid in [1u32, 3, 5, 7, 9] {
            wire.clear();
            SmuxFrame {
                version: 1,
                cmd: SMUX_CMD_SYN,
                stream_id: sid,
                payload: Bytes::new(),
            }
            .encode(&mut wire);
            raw_cli.write_all(&wire).await.unwrap();
            srv_streams.push(accept_rx.recv().await.unwrap());
        }

        // Fill streams 1, 3, 5, 7 with 4 MiB each (`4 * 4 MiB = 16 MiB == SMUX_MAX_SESSION_BUFFER`).
        let chunk_32k = Bytes::from(vec![0xABu8; 32 * 1024]);
        let frames_per_4mib = SMUX_MAX_STREAM_BUFFER / (32 * 1024);
        for sid in [1u32, 3, 5, 7] {
            for _ in 0..frames_per_4mib {
                wire.clear();
                SmuxFrame {
                    version: 1,
                    cmd: SMUX_CMD_PSH,
                    stream_id: sid,
                    payload: chunk_32k.clone(),
                }
                .encode(&mut wire);
                raw_cli.write_all(&wire).await.unwrap();
            }
        }

        // Send a PSH frame on stream 9: session demuxer blocks in `push_rx_v1` because
        // `session_buffered == 16 MiB`, even though stream 9 itself has 0 bytes buffered!
        wire.clear();
        SmuxFrame {
            version: 1,
            cmd: SMUX_CMD_PSH,
            stream_id: 9,
            payload: Bytes::from_static(b"cross-stream-unblocked"),
        }
        .encode(&mut wire);
        raw_cli.write_all(&wire).await.unwrap();
        raw_cli.flush().await.unwrap();

        let mut s9 = srv_streams.pop().unwrap();
        let _s7 = srv_streams.pop().unwrap();
        let _s5 = srv_streams.pop().unwrap();
        let s3 = srv_streams.pop().unwrap();
        let mut s1 = srv_streams.pop().unwrap();

        // Stream 9 must still be waiting before any other stream frees session buffer space.
        let mut probe9 = [0u8; 22];
        assert!(
            tokio::time::timeout(Duration::from_millis(50), s9.read_exact(&mut probe9))
                .await
                .is_err(),
            "stream 9 must block while session buffer is at 16 MiB cap"
        );

        // Reading 32 KiB from stream 1 MUST notify `session_space_notify` and unblock stream 9!
        let mut drain1 = vec![0u8; 32 * 1024];
        s1.read_exact(&mut drain1).await.unwrap();

        tokio::time::timeout(Duration::from_secs(2), s9.read_exact(&mut probe9))
            .await
            .expect("reading stream 1 must wake session demuxer blocked on stream 9")
            .unwrap();
        assert_eq!(&probe9, b"cross-stream-unblocked");

        // Re-fill the 32 KiB on stream 1 back to 16 MiB, park another PSH on stream 9,
        // and verify dropping stream 3 (`on_local_drop`) ALSO wakes stream 9!
        wire.clear();
        SmuxFrame {
            version: 1,
            cmd: SMUX_CMD_PSH,
            stream_id: 1,
            payload: chunk_32k,
        }
        .encode(&mut wire);
        SmuxFrame {
            version: 1,
            cmd: SMUX_CMD_PSH,
            stream_id: 9,
            payload: Bytes::from_static(b"after-drop-ok"),
        }
        .encode(&mut wire);
        raw_cli.write_all(&wire).await.unwrap();
        raw_cli.flush().await.unwrap();

        let mut probe9_b = [0u8; 13];
        assert!(
            tokio::time::timeout(Duration::from_millis(50), s9.read_exact(&mut probe9_b))
                .await
                .is_err()
        );
        drop(s3);

        tokio::time::timeout(Duration::from_secs(2), s9.read_exact(&mut probe9_b))
            .await
            .expect("dropping stream 3 must wake session demuxer blocked on stream 9")
            .unwrap();
        assert_eq!(&probe9_b, b"after-drop-ok");
    }
}
