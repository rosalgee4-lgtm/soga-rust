use std::any::Any;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};

/// Maximum queued unread bytes per logical Mieru session stream (`4 MiB`, matching `stream.go`).
pub const STREAM_RECV_BUDGET: usize = 4 << 20;

/// Maximum queued unread packet chunks in [`MieruLogicalStream`]'s `mpsc::channel` (`1024`).
pub const STREAM_RECV_PACKET_CAP: usize = 1024;

/// Minimum recovered packet-slot window required before firing a window-reopen notification (`64`).
pub const STREAM_WINDOW_REOPEN_PACKETS: usize = 64;

/// Minimum recovered byte-budget window required before firing a window-reopen notification (`64 KiB`).
pub const STREAM_WINDOW_REOPEN_BYTES: usize = 64 * 1024;

/// Maximum single `poll_write` chunk size (`16 KiB`, matching upstream stream write chunking).
pub const MIERU_MAX_STREAM_WRITE_CHUNK: usize = 16 * 1024;

pub const MIERU_WRITE_CHANNEL_CAP: usize = 256;

/// Synchronous hook invoked with `session_id` when a previously zeroed receive window reopens
/// to at least [`STREAM_WINDOW_REOPEN_PACKETS`] segments and [`STREAM_WINDOW_REOPEN_BYTES`] bytes.
pub type WindowReopenCallback = Arc<dyn Fn(u32) + Send + Sync>;

type ReservePermitFuture = Pin<
    Box<
        dyn Future<
                Output = Result<
                    mpsc::OwnedPermit<StreamWriteEvent>,
                    mpsc::error::SendError<()>,
                >,
            > + Send,
    >,
>;

/// Outbound command emitted by a [`MieruLogicalStream`] to its owning TCP or UDP underlay.
pub enum StreamWriteEvent {
    Data {
        session_id: u32,
        payload: Bytes,
    },
    /// Local write half-close (`poll_shutdown`): sends local write-EOF without discarding incoming peer data.
    HalfClose {
        session_id: u32,
    },
    /// Full local stream drop (`MieruLogicalStream::drop`).
    Close {
        session_id: u32,
    },
}

/// Shared flow-control state between the underlay read loop and a [`MieruLogicalStream`].
pub struct LogicalStreamShared {
    pub session_id: u32,
    pub queued_bytes: AtomicUsize,
    pub queued_packets: AtomicUsize,
    pub window_zeroed: AtomicBool,
    window_reopen_hook: OnceLock<WindowReopenCallback>,
    pub drained_notify: Notify,
    /// Local write half has been closed (`poll_shutdown` or `drop`).
    pub write_closed: AtomicBool,
    /// Peer write half has been closed (`CloseSessionRequest` / `CloseSessionResponse`).
    pub remote_closed: AtomicBool,
    /// Full stream closure (`MieruLogicalStream::drop` or underlay teardown).
    pub closed: AtomicBool,
    /// Stream terminated abnormally with missing data before `CloseSessionRequest` or after RTO exhaustion (`R1`).
    pub read_aborted: AtomicBool,
    pub max_fragment: usize,
}

impl LogicalStreamShared {
    pub fn new(session_id: u32, max_fragment: usize) -> Arc<Self> {
        Arc::new(Self {
            session_id,
            queued_bytes: AtomicUsize::new(0),
            queued_packets: AtomicUsize::new(0),
            window_zeroed: AtomicBool::new(false),
            window_reopen_hook: OnceLock::new(),
            drained_notify: Notify::new(),
            write_closed: AtomicBool::new(false),
            remote_closed: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            read_aborted: AtomicBool::new(false),
            max_fragment: max_fragment.max(512).min(MIERU_MAX_STREAM_WRITE_CHUNK),
        })
    }

    /// Registers a one-time callback invoked whenever `poll_read` drains a previously zeroed
    /// receive window back to at least `64` packets and `64 KiB`.
    #[inline]
    pub fn set_window_reopen_hook(&self, hook: WindowReopenCallback) {
        let _ = self.window_reopen_hook.set(hook);
    }

    /// Computes the available receive window in segments, bounded simultaneously by the remaining
    /// `4 MiB` byte budget `(STREAM_RECV_BUDGET - queued_bytes) / frag` and the remaining
    /// `1024`-slot channel capacity `1024usize.saturating_sub(queued_packets)`.
    #[inline]
    pub fn advertised_window_segments(&self, max_win: usize) -> u16 {
        let queued_bytes = self.queued_bytes.load(Ordering::Acquire);
        let queued_pkts = self.queued_packets.load(Ordering::Acquire);
        let frag = self.max_fragment.max(512);
        let byte_win = STREAM_RECV_BUDGET.saturating_sub(queued_bytes) / frag;
        let pkt_win = STREAM_RECV_PACKET_CAP.saturating_sub(queued_pkts);
        byte_win.min(pkt_win).min(max_win).min(u16::MAX as usize) as u16
    }

    /// Fires the registered window-reopen hook if the receive window had dropped to `0`
    /// and `poll_read` has now freed at least `64` packets and `64 KiB`.
    #[inline]
    pub fn maybe_notify_window_reopen(&self) {
        if !self.window_zeroed.load(Ordering::Acquire) || self.closed.load(Ordering::Acquire) {
            return;
        }
        let rem_bytes = STREAM_RECV_BUDGET.saturating_sub(self.queued_bytes.load(Ordering::Acquire));
        let rem_pkts =
            STREAM_RECV_PACKET_CAP.saturating_sub(self.queued_packets.load(Ordering::Acquire));
        let frag = self.max_fragment.max(512);
        let avail_win = (rem_bytes / frag).min(rem_pkts);
        if avail_win >= STREAM_WINDOW_REOPEN_PACKETS
            && rem_bytes >= STREAM_WINDOW_REOPEN_BYTES
            && self
                .window_zeroed
                .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            && let Some(cb) = self.window_reopen_hook.get()
        {
            cb(self.session_id);
        }
    }
}

/// Underlay-side handle used to push incoming decrypted `Data` payloads into a [`MieruLogicalStream`].
#[derive(Clone)]
pub struct LogicalStreamHandle {
    pub tx: Arc<Mutex<Option<mpsc::Sender<Bytes>>>>,
    pub shared: Arc<LogicalStreamShared>,
}

impl LogicalStreamHandle {
    pub async fn deliver(&self, payload: Bytes) -> bool {
        if payload.is_empty() {
            return true;
        }
        let len = payload.len();
        loop {
            let notified = self.shared.drained_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if self.shared.closed.load(Ordering::Acquire)
                || self.shared.remote_closed.load(Ordering::Acquire)
            {
                return false;
            }
            let cur = self.shared.queued_bytes.load(Ordering::Acquire);
            if cur == 0 || cur + len <= STREAM_RECV_BUDGET {
                break;
            }
            notified.await;
        }
        let Some(tx) = self.tx.lock().clone() else {
            return false;
        };
        self.shared.queued_bytes.fetch_add(len, Ordering::AcqRel);
        self.shared.queued_packets.fetch_add(1, Ordering::AcqRel);
        if tx.send(payload).await.is_err() {
            self.shared.queued_bytes.fetch_sub(len, Ordering::AcqRel);
            self.shared.queued_packets.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        if self.shared.advertised_window_segments(usize::MAX) == 0 {
            self.shared.window_zeroed.store(true, Ordering::Release);
        }
        true
    }

    pub fn try_deliver(&self, payload: Bytes) -> bool {
        if payload.is_empty() {
            return true;
        }
        if self.shared.closed.load(Ordering::Acquire)
            || self.shared.remote_closed.load(Ordering::Acquire)
        {
            return false;
        }
        let len = payload.len();
        let cur_bytes = self.shared.queued_bytes.load(Ordering::Acquire);
        if cur_bytes > 0 && cur_bytes.saturating_add(len) > STREAM_RECV_BUDGET {
            self.shared.window_zeroed.store(true, Ordering::Release);
            return false;
        }
        let Some(tx) = self.tx.lock().clone() else {
            return false;
        };
        self.shared.queued_bytes.fetch_add(len, Ordering::AcqRel);
        self.shared.queued_packets.fetch_add(1, Ordering::AcqRel);
        if tx.try_send(payload).is_err() {
            self.shared.queued_bytes.fetch_sub(len, Ordering::AcqRel);
            self.shared.queued_packets.fetch_sub(1, Ordering::AcqRel);
            self.shared.window_zeroed.store(true, Ordering::Release);
            return false;
        }
        if self.shared.advertised_window_segments(usize::MAX) == 0 {
            self.shared.window_zeroed.store(true, Ordering::Release);
        }
        true
    }

    /// Marks the peer's write half closed (delivering read-EOF once queued chunks are read)
    /// and causing subsequent local writes to fail immediately with `BrokenPipe`.
    pub fn mark_remote_closed(&self) {
        self.shared.remote_closed.store(true, Ordering::Release);
        let _ = self.tx.lock().take();
        self.shared.drained_notify.notify_waiters();
    }

    /// Marks both read and write halves closed upon full underlay teardown.
    pub fn mark_closed(&self) {
        self.shared.write_closed.store(true, Ordering::Release);
        self.shared.remote_closed.store(true, Ordering::Release);
        self.shared.closed.store(true, Ordering::Release);
        let _ = self.tx.lock().take();
        self.shared.drained_notify.notify_waiters();
    }

    /// Marks the stream abnormally truncated (`R1`), causing `poll_read` to surface `UnexpectedEof`
    /// after any already-buffered contiguous prefix is consumed.
    pub fn mark_aborted(&self) {
        self.shared.read_aborted.store(true, Ordering::Release);
        self.mark_closed();
    }
}

/// Multiplexed Mieru session stream implementing [`AsyncRead`] and [`AsyncWrite`]
/// with real non-blocking bounded `mpsc::Sender` backpressure.
pub struct MieruLogicalStream {
    rx: mpsc::Receiver<Bytes>,
    read_buf: Bytes,
    write_tx: mpsc::Sender<StreamWriteEvent>,
    reserve_fut: Mutex<Option<ReservePermitFuture>>,
    shared: Arc<LogicalStreamShared>,
    close_sent: bool,
    _underlay_guard: Option<Arc<dyn Any + Send + Sync>>,
}

impl MieruLogicalStream {
    pub fn pair(
        session_id: u32,
        max_fragment: usize,
        write_tx: mpsc::Sender<StreamWriteEvent>,
    ) -> (Self, LogicalStreamHandle) {
        let (tx, rx) = mpsc::channel::<Bytes>(STREAM_RECV_PACKET_CAP);
        let shared = LogicalStreamShared::new(session_id, max_fragment);
        let handle = LogicalStreamHandle {
            tx: Arc::new(Mutex::new(Some(tx))),
            shared: Arc::clone(&shared),
        };
        let stream = Self {
            rx,
            read_buf: Bytes::new(),
            write_tx,
            reserve_fut: Mutex::new(None),
            shared,
            close_sent: false,
            _underlay_guard: None,
        };
        (stream, handle)
    }

    #[inline]
    pub fn set_window_reopen_hook(&self, hook: WindowReopenCallback) {
        self.shared.set_window_reopen_hook(hook);
    }

    /// Attaches a strong reference keepalive guard to the owning client underlay so 2-minute
    /// time-slot pool rotation never drops an underlay while logical streams are still active.
    #[inline]
    pub fn set_underlay_guard(&mut self, guard: Arc<dyn Any + Send + Sync>) {
        self._underlay_guard = Some(guard);
    }

    #[inline]
    pub fn with_underlay_guard(mut self, guard: Arc<dyn Any + Send + Sync>) -> Self {
        self._underlay_guard = Some(guard);
        self
    }

    #[inline]
    pub fn session_id(&self) -> u32 {
        self.shared.session_id
    }

    fn emit_close_on_drop(&mut self) {
        *self.reserve_fut.get_mut() = None;
        self.shared.write_closed.store(true, Ordering::Release);
        let already_closed = self.shared.closed.swap(true, Ordering::AcqRel);
        self.rx.close();
        while let Ok(chunk) = self.rx.try_recv() {
            self.shared
                .queued_bytes
                .fetch_sub(chunk.len(), Ordering::AcqRel);
            self.shared.queued_packets.fetch_sub(1, Ordering::AcqRel);
        }
        self.shared.drained_notify.notify_waiters();
        if !already_closed
            && (!self.close_sent || !self.shared.remote_closed.load(Ordering::Acquire))
        {
            self.close_sent = true;
            let ev = StreamWriteEvent::Close {
                session_id: self.shared.session_id,
            };
            if let Err(mpsc::error::TrySendError::Full(ev)) = self.write_tx.try_send(ev)
                && let Ok(rt) = tokio::runtime::Handle::try_current()
            {
                let tx = self.write_tx.clone();
                rt.spawn(async move {
                    let _ = tx.send(ev).await;
                });
            }
        }
    }
}

impl Drop for MieruLogicalStream {
    fn drop(&mut self) {
        self.emit_close_on_drop();
    }
}

impl AsyncRead for MieruLogicalStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let n = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf[..n]);
                self.read_buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    let len = chunk.len();
                    self.shared.queued_bytes.fetch_sub(len, Ordering::AcqRel);
                    self.shared.queued_packets.fetch_sub(1, Ordering::AcqRel);
                    self.shared.drained_notify.notify_waiters();
                    self.shared.maybe_notify_window_reopen();
                    if len == 0 {
                        continue;
                    }
                    self.read_buf = chunk;
                }
                Poll::Ready(None) => {
                    if self.shared.read_aborted.load(Ordering::Acquire) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "mieru udp stream truncated before close sequence",
                        )));
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for MieruLogicalStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.close_sent
            || this.shared.write_closed.load(Ordering::Acquire)
            || this.shared.remote_closed.load(Ordering::Acquire)
            || this.shared.closed.load(Ordering::Acquire)
        {
            *this.reserve_fut.get_mut() = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mieru session closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf
            .len()
            .min(this.shared.max_fragment)
            .min(MIERU_MAX_STREAM_WRITE_CHUNK);

        if this.reserve_fut.get_mut().is_none() {
            match this.write_tx.try_reserve() {
                Ok(permit) => {
                    permit.send(StreamWriteEvent::Data {
                        session_id: this.shared.session_id,
                        payload: Bytes::copy_from_slice(&buf[..chunk_len]),
                    });
                    return Poll::Ready(Ok(chunk_len));
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "mieru underlay closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(())) => {
                    let tx = this.write_tx.clone();
                    *this.reserve_fut.get_mut() = Some(Box::pin(tx.reserve_owned()));
                }
            }
        }

        let fut = this
            .reserve_fut
            .get_mut()
            .as_mut()
            .expect("reserve_fut must be initialized");
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                *this.reserve_fut.get_mut() = None;
                permit.send(StreamWriteEvent::Data {
                    session_id: this.shared.session_id,
                    payload: Bytes::copy_from_slice(&buf[..chunk_len]),
                });
                Poll::Ready(Ok(chunk_len))
            }
            Poll::Ready(Err(_)) => {
                *this.reserve_fut.get_mut() = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mieru underlay closed",
                )))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shared.closed.load(Ordering::Acquire)
            || this.shared.remote_closed.load(Ordering::Acquire)
        {
            *this.reserve_fut.get_mut() = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mieru session closed",
            )));
        }

        // When a reservation is already in flight or the bounded channel is completely full,
        // exert real async backpressure until at least one permit slot becomes available.
        if this.reserve_fut.get_mut().is_some() || this.write_tx.capacity() == 0 {
            if this.reserve_fut.get_mut().is_none() {
                match this.write_tx.try_reserve() {
                    Ok(permit) => {
                        drop(permit);
                        return Poll::Ready(Ok(()));
                    }
                    Err(mpsc::error::TrySendError::Closed(())) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "mieru underlay closed",
                        )));
                    }
                    Err(mpsc::error::TrySendError::Full(())) => {
                        let tx = this.write_tx.clone();
                        *this.reserve_fut.get_mut() = Some(Box::pin(tx.reserve_owned()));
                    }
                }
            }

            let fut = this
                .reserve_fut
                .get_mut()
                .as_mut()
                .expect("reserve_fut must be initialized");
            return match fut.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(permit)) => {
                    *this.reserve_fut.get_mut() = None;
                    drop(permit);
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(_)) => {
                    *this.reserve_fut.get_mut() = None;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "mieru underlay closed",
                    )))
                }
            };
        }

        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.close_sent || this.shared.write_closed.load(Ordering::Acquire) {
            this.close_sent = true;
            *this.reserve_fut.get_mut() = None;
            return Poll::Ready(Ok(()));
        }
        if this.shared.closed.load(Ordering::Acquire) {
            this.close_sent = true;
            this.shared.write_closed.store(true, Ordering::Release);
            *this.reserve_fut.get_mut() = None;
            return Poll::Ready(Ok(()));
        }

        if this.reserve_fut.get_mut().is_none() {
            match this.write_tx.try_reserve() {
                Ok(permit) => {
                    this.close_sent = true;
                    let already_write_closed =
                        this.shared.write_closed.swap(true, Ordering::AcqRel);
                    if !already_write_closed && !this.shared.closed.load(Ordering::Acquire) {
                        permit.send(StreamWriteEvent::HalfClose {
                            session_id: this.shared.session_id,
                        });
                    }
                    return Poll::Ready(Ok(()));
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    this.close_sent = true;
                    this.shared.write_closed.store(true, Ordering::Release);
                    return Poll::Ready(Ok(()));
                }
                Err(mpsc::error::TrySendError::Full(())) => {
                    let tx = this.write_tx.clone();
                    *this.reserve_fut.get_mut() = Some(Box::pin(tx.reserve_owned()));
                }
            }
        }

        let fut = this
            .reserve_fut
            .get_mut()
            .as_mut()
            .expect("reserve_fut must be initialized");
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                *this.reserve_fut.get_mut() = None;
                this.close_sent = true;
                let already_write_closed = this.shared.write_closed.swap(true, Ordering::AcqRel);
                if !already_write_closed && !this.shared.closed.load(Ordering::Acquire) {
                    permit.send(StreamWriteEvent::HalfClose {
                        session_id: this.shared.session_id,
                    });
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                *this.reserve_fut.get_mut() = None;
                this.close_sent = true;
                this.shared.write_closed.store(true, Ordering::Release);
                Poll::Ready(Ok(()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use tokio::io::AsyncWriteExt;

    use super::*;

    #[tokio::test]
    async fn test_mieru_logical_stream_16k_cap_and_bounded_backpressure() {
        let (tx, mut rx) = mpsc::channel::<StreamWriteEvent>(2);
        let (mut stream, _handle) = MieruLogicalStream::pair(9, 64 * 1024, tx);

        // 1. A single poll_write of 40 KiB must clamp to `0x4000` (16 KiB)
        let big_buf = vec![0x5Au8; 40 * 1024];
        let n1 = poll_fn(|cx| Pin::new(&mut stream).poll_write(cx, &big_buf))
            .await
            .unwrap();
        assert_eq!(n1, MIERU_MAX_STREAM_WRITE_CHUNK);

        // 2. Second write fills the 2-slot bounded channel
        let n2 = poll_fn(|cx| Pin::new(&mut stream).poll_write(cx, &big_buf[n1..]))
            .await
            .unwrap();
        assert_eq!(n2, MIERU_MAX_STREAM_WRITE_CHUNK);
        assert_eq!(stream.write_tx.capacity(), 0);

        // 3. Third poll_write AND poll_flush MUST return Poll::Pending while the bounded channel is full!
        let third_pending = poll_fn(|cx| {
            let res = Pin::new(&mut stream).poll_write(cx, b"backpressured");
            assert!(res.is_pending(), "poll_write must exert Poll::Pending backpressure when channel is full");
            let flush_res = Pin::new(&mut stream).poll_flush(cx);
            assert!(flush_res.is_pending(), "poll_flush must exert Poll::Pending backpressure when channel is full");
            Poll::Ready(())
        });
        third_pending.await;

        // 4. Spawn an async write that blocks on backpressure until `rx.recv()` frees a slot
        let writer_task = tokio::spawn(async move {
            stream.write_all(b"unblocked-after-drain").await.unwrap();
            stream.shutdown().await.unwrap();
        });

        tokio::task::yield_now().await;
        assert!(!writer_task.is_finished(), "write_all must remain suspended while channel is full");

        match rx.recv().await.unwrap() {
            StreamWriteEvent::Data { session_id, payload } => {
                assert_eq!(session_id, 9);
                assert_eq!(payload.len(), MIERU_MAX_STREAM_WRITE_CHUNK);
            }
            _ => panic!("expected first 16KiB Data event"),
        }
        match rx.recv().await.unwrap() {
            StreamWriteEvent::Data { session_id, payload } => {
                assert_eq!(session_id, 9);
                assert_eq!(payload.len(), MIERU_MAX_STREAM_WRITE_CHUNK);
            }
            _ => panic!("expected second 16KiB Data event"),
        }
        match rx.recv().await.unwrap() {
            StreamWriteEvent::Data { session_id, payload } => {
                assert_eq!(session_id, 9);
                assert_eq!(&payload[..], b"unblocked-after-drain");
            }
            _ => panic!("expected unblocked Data event"),
        }
        match rx.recv().await.unwrap() {
            StreamWriteEvent::HalfClose { session_id } | StreamWriteEvent::Close { session_id } => {
                assert_eq!(session_id, 9)
            }
            _ => panic!("expected HalfClose/Close event"),
        }

        writer_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_mieru_logical_stream_half_close_and_4mib_backpressure_no_lost_wakeup() {
        use tokio::io::AsyncReadExt;

        let (tx, mut rx) = mpsc::channel::<StreamWriteEvent>(16);
        let (mut stream, handle) = MieruLogicalStream::pair(42, 16 * 1024, tx);

        // 1. Half-close (`shutdown()`) sets `write_closed` without setting `closed`,
        //    so incoming peer segments continue arriving via `handle.deliver` until `mark_remote_closed`!
        stream.shutdown().await.unwrap();
        assert!(handle.shared.write_closed.load(Ordering::Acquire));
        assert!(!handle.shared.closed.load(Ordering::Acquire));
        match rx.recv().await.unwrap() {
            StreamWriteEvent::HalfClose { session_id } => assert_eq!(session_id, 42),
            _ => panic!("expected HalfClose event from poll_shutdown"),
        }

        // Subsequent local writes fail with BrokenPipe, while incoming `deliver` succeeds!
        assert!(stream.write(b"after-shutdown").await.is_err());
        assert!(handle.deliver(Bytes::from_static(b"downlink-after-half-close")).await);

        let mut got = [0u8; 25];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"downlink-after-half-close");

        // 2. Push 6 MiB (> 4 MiB STREAM_RECV_BUDGET) in 64 KiB chunks concurrently with reader drains
        //    to verify zero lost-wakeup deadlocks on `drained_notify`.
        let total_chunks = 96usize;
        let chunk_size = 64 * 1024;
        let handle_prod = handle.clone();
        let prod = tokio::spawn(async move {
            let payload = Bytes::from(vec![0x7Eu8; chunk_size]);
            for _ in 0..total_chunks {
                assert!(handle_prod.deliver(payload.clone()).await);
            }
            handle_prod.mark_remote_closed();
        });

        let mut total_read = 0usize;
        let mut rbuf = vec![0u8; 32 * 1024];
        loop {
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                stream.read(&mut rbuf),
            )
            .await
            .expect("4 MiB backpressure Notify must never suffer lost-wakeup deadlock")
            .unwrap();
            if n == 0 {
                break;
            }
            total_read += n;
        }
        prod.await.unwrap();
        assert_eq!(total_read, total_chunks * chunk_size);

        // 3. (#36) Once `mark_remote_closed()` fires on an open stream, `poll_write` must immediately return BrokenPipe!
        let (tx2, _rx2) = mpsc::channel::<StreamWriteEvent>(16);
        let (mut s2, h2) = MieruLogicalStream::pair(43, 16 * 1024, tx2);
        h2.mark_remote_closed();
        let err = s2.write(b"cancelled-download-chunk").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn test_mieru_logical_stream_packet_window_zero_and_reopen_hook() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::AsyncReadExt;

        let (tx, _rx) = mpsc::channel::<StreamWriteEvent>(16);
        let (mut stream, handle) = MieruLogicalStream::pair(88, 1200, tx);

        let reopen_fires = Arc::new(AtomicUsize::new(0));
        let reopen_sid = Arc::new(AtomicUsize::new(0));
        let rf = Arc::clone(&reopen_fires);
        let rs = Arc::clone(&reopen_sid);
        stream.set_window_reopen_hook(Arc::new(move |sid| {
            rf.fetch_add(1, Ordering::AcqRel);
            rs.store(sid as usize, Ordering::Release);
        }));

        // Initial advertised window is min(4MiB / 1200, 1024) == 1024
        assert_eq!(handle.shared.advertised_window_segments(4096), 1024);

        // Enqueue 1024 tiny 16-byte packets (only 16 KiB << 4 MiB byte budget):
        // Packet-slot constraint MUST drive advertised_window_segments down to exact 0!
        for _ in 0..STREAM_RECV_PACKET_CAP {
            assert!(handle.try_deliver(Bytes::from_static(b"0123456789abcdef")));
        }
        assert_eq!(
            handle.shared.queued_packets.load(Ordering::Acquire),
            STREAM_RECV_PACKET_CAP
        );
        assert_eq!(handle.shared.advertised_window_segments(4096), 0);
        assert!(handle.shared.window_zeroed.load(Ordering::Acquire));
        assert!(!handle.try_deliver(Bytes::from_static(b"overflow")));

        // Drain 63 packets (< 64 packet reopen threshold): hook MUST NOT fire yet!
        let mut buf = [0u8; 16];
        for _ in 0..63 {
            stream.read_exact(&mut buf).await.unwrap();
        }
        assert_eq!(reopen_fires.load(Ordering::Acquire), 0);

        // Draining the 64th packet reaches >= 64 free packets (and ~4 MiB >= 64 KiB free bytes) -> hook fires once!
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(reopen_fires.load(Ordering::Acquire), 1);
        assert_eq!(reopen_sid.load(Ordering::Acquire), 88);
        assert!(!handle.shared.window_zeroed.load(Ordering::Acquire));
        assert_eq!(handle.shared.advertised_window_segments(4096), 64);

        // Dropping stream with remaining unread packets cleans queued_packets and queued_bytes to 0
        drop(stream);
        assert_eq!(handle.shared.queued_packets.load(Ordering::Acquire), 0);
        assert_eq!(handle.shared.queued_bytes.load(Ordering::Acquire), 0);
    }
}
