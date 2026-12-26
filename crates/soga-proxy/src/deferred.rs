use std::future::Future;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

use crate::{AsyncStream, BoxStream};

/// Default first-packet response header coalescing window (`100_000_000 ns` = `100ms`).
pub const DEFAULT_COALESCE_DELAY: Duration = Duration::from_millis(100);

/// Maximum downstream payload chunk coalesced into the deferred response header buffer.
const MAX_COALESCE_PAYLOAD: usize = 16 * 1024;

/// 100ms server handshake response header coalescing stream (, dispatch table).
///
/// Holds the initial server protocol confirmation header (e.g. VLESS `[0x00, 0x00]` or VMess AEAD
/// response header) in memory for up to `100ms`:
/// - If downstream target payload arrives within 100ms, the protocol response header and initial
///   application payload are merged into one contiguous buffer and written in a single syscall,
///   eliminating fixed-size tiny response packet fingerprints.
/// - If 100ms elapses with no downstream write (for server-speaks-first or idle protocols),
///   the internal timer fires during polling and flushes the header automatically to prevent deadlock.
pub struct DeferredWriteStream<S = BoxStream> {
    inner: S,
    /// Unsent protocol header waiting to coalesce with the first downstream payload write.
    pending_header: BytesMut,
    /// Active outbox buffer currently being drained to `inner` (either coalesced or timer-triggered).
    flushing_buf: BytesMut,
    /// True once `flushing_buf` was triggered by timer expiry and still requires `inner.poll_flush`.
    needs_timer_flush: bool,
    /// 100ms deadline timer; dropped (`None`) once coalesced or flushed.
    timer: Option<Pin<Box<Sleep>>>,
    /// Saved waker of an active suspended `poll_write` / `poll_flush` / `poll_shutdown` task.
    write_waker: Option<Waker>,
}

impl<S: std::fmt::Debug> std::fmt::Debug for DeferredWriteStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeferredWriteStream")
            .field("inner", &self.inner)
            .field("pending_header_len", &self.pending_header.len())
            .field("flushing_buf_len", &self.flushing_buf.len())
            .field("timer_active", &self.timer.is_some())
            .finish()
    }
}

impl<S> DeferredWriteStream<S> {
    /// Creates a `DeferredWriteStream` with the standard `100ms` coalescing window.
    pub fn new(inner: S, response_header: impl Into<Bytes>) -> Self {
        Self::with_delay(inner, response_header, DEFAULT_COALESCE_DELAY)
    }

    /// Creates a `DeferredWriteStream` with a custom coalescing delay.
    pub fn with_delay(inner: S, response_header: impl Into<Bytes>, delay: Duration) -> Self {
        let header_bytes: Bytes = response_header.into();
        if header_bytes.is_empty() {
            return Self {
                inner,
                pending_header: BytesMut::new(),
                flushing_buf: BytesMut::new(),
                needs_timer_flush: false,
                timer: None,
                write_waker: None,
            };
        }

        let mut pending = BytesMut::with_capacity(header_bytes.len() + 2048);
        pending.extend_from_slice(&header_bytes);

        if delay.is_zero() {
            Self {
                inner,
                pending_header: BytesMut::new(),
                flushing_buf: pending,
                needs_timer_flush: true,
                timer: None,
                write_waker: None,
            }
        } else {
            Self {
                inner,
                pending_header: pending,
                flushing_buf: BytesMut::new(),
                needs_timer_flush: false,
                timer: Some(Box::pin(tokio::time::sleep(delay))),
                write_waker: None,
            }
        }
    }

    /// Boxes `inner`, skipping the wrapper when `response_header` is empty.
    pub fn boxed(inner: S, response_header: impl Into<Bytes>) -> BoxStream
    where
        S: AsyncStream + 'static,
    {
        let header: Bytes = response_header.into();
        if header.is_empty() {
            Box::new(inner)
        } else {
            Box::new(Self::new(inner, header))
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

    #[inline]
    pub fn has_pending_header(&self) -> bool {
        !self.pending_header.is_empty() || !self.flushing_buf.is_empty()
    }

    #[inline]
    fn set_write_waker(&mut self, waker: &Waker) {
        if !self.write_waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            self.write_waker = Some(waker.clone());
        }
    }
}

impl<S: AsyncWrite + Unpin> DeferredWriteStream<S> {
    /// Drives `flushing_buf` to empty against `inner`.
    fn poll_drain_flushing_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.flushing_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.flushing_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write deferred protocol response header",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.flushing_buf.advance(n);
                }
            }
        }
        if self.flushing_buf.capacity() > 0 {
            self.flushing_buf = BytesMut::new();
        }
        Poll::Ready(Ok(()))
    }

    /// Checks the 100ms timer and, once fired, promotes `pending_header` into `flushing_buf`.
    /// Only flushes from `poll_read` when no active write task is parked (`write_waker.is_none()`),
    /// preventing `poll_read` from overwriting the underlying transport's write waker.
    fn poll_timer_progress(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let mut timer_fired = false;
        if let Some(timer) = &mut self.timer
            && timer.as_mut().poll(cx).is_ready()
        {
            self.timer = None;
            if !self.pending_header.is_empty() {
                self.flushing_buf = std::mem::take(&mut self.pending_header);
                self.needs_timer_flush = true;
                timer_fired = true;
            }
        }

        if let Some(ref w) = self.write_waker {
            if timer_fired {
                w.wake_by_ref();
            }
            return Ok(());
        }

        if self.needs_timer_flush {
            if !self.flushing_buf.is_empty() {
                match self.poll_drain_flushing_buf(cx) {
                    Poll::Pending => return Ok(()),
                    Poll::Ready(Err(e)) => return Err(e),
                    Poll::Ready(Ok(())) => {}
                }
            }

            if self.flushing_buf.is_empty()
                && let Poll::Ready(res) = Pin::new(&mut self.inner).poll_flush(cx)
            {
                res?;
                self.needs_timer_flush = false;
            }
        }

        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for DeferredWriteStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Driving the 100ms timer inside `poll_read` ensures `copy_bidirectional` auto-flushes
        // the deferred response header even when downstream sends no payload within 100ms.
        if let Err(e) = this.poll_timer_progress(cx) {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for DeferredWriteStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        // First drain any previously queued coalesced/timer bytes.
        if !this.flushing_buf.is_empty() {
            match this.poll_drain_flushing_buf(cx) {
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

        // Coalesce `pending_header` + first downstream payload slice into one single write!
        if !this.pending_header.is_empty() {
            this.timer = None;
            this.needs_timer_flush = false;
            if buf.is_empty() {
                this.write_waker = None;
                return Poll::Ready(Ok(0));
            }
            let take_len = buf.len().min(MAX_COALESCE_PAYLOAD);
            let mut merged = std::mem::take(&mut this.pending_header);
            merged.extend_from_slice(&buf[..take_len]);
            this.flushing_buf = merged;

            // Attempt immediate single-syscall write; any remainder stays queued in `flushing_buf`.
            if let Poll::Ready(Err(e)) = this.poll_drain_flushing_buf(cx) {
                this.write_waker = None;
                return Poll::Ready(Err(e));
            }
            this.write_waker = None;
            return Poll::Ready(Ok(take_len));
        }

        match Pin::new(&mut this.inner).poll_write(cx, buf) {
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

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Note: explicit `poll_flush` drains `flushing_buf` if coalescing or timer has already triggered,
        // while keeping `pending_header` deferred until either payload arrives or the 100ms timer fires!
        if let Some(timer) = &mut this.timer
            && timer.as_mut().poll(cx).is_ready()
        {
            this.timer = None;
            if !this.pending_header.is_empty() {
                this.flushing_buf = std::mem::take(&mut this.pending_header);
            }
        }

        if !this.flushing_buf.is_empty() {
            match this.poll_drain_flushing_buf(cx) {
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
        this.needs_timer_flush = false;

        if this.pending_header.is_empty() {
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
        } else {
            this.write_waker = None;
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.timer = None;
        if !this.pending_header.is_empty() {
            let hdr = std::mem::take(&mut this.pending_header);
            if this.flushing_buf.is_empty() {
                this.flushing_buf = hdr;
            } else {
                this.flushing_buf.extend_from_slice(&hdr);
            }
        }
        if !this.flushing_buf.is_empty() {
            match this.poll_drain_flushing_buf(cx) {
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

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.pending_header.is_empty() && self.flushing_buf.is_empty() {
            let this = self.get_mut();
            return match Pin::new(&mut this.inner).poll_write_vectored(cx, bufs) {
                Poll::Pending => {
                    this.set_write_waker(cx.waker());
                    Poll::Pending
                }
                Poll::Ready(res) => {
                    this.write_waker = None;
                    Poll::Ready(res)
                }
            };
        }
        let first_non_empty = bufs
            .iter()
            .find(|s| !s.is_empty())
            .map(|s| &**s)
            .unwrap_or(&[]);
        self.poll_write(cx, first_non_empty)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    struct WriteCountingStream<S> {
        inner: S,
        write_calls: Arc<AtomicUsize>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for WriteCountingStream<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for WriteCountingStream<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.write_calls.fetch_add(1, Ordering::SeqCst);
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn test_deferred_write_coalesces_header_and_first_payload_into_single_syscall() {
        let (mut client, server_raw) = tokio::io::duplex(1024);
        let write_calls = Arc::new(AtomicUsize::new(0));
        let counted = WriteCountingStream {
            inner: server_raw,
            write_calls: Arc::clone(&write_calls),
        };

        let mut deferred = DeferredWriteStream::new(counted, Bytes::from_static(&[0x00, 0x00]));
        assert_eq!(write_calls.load(Ordering::SeqCst), 0);

        // Downstream payload arrives within 100ms
        deferred.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        deferred.flush().await.unwrap();

        // Exactly ONE underlying poll_write call containing both 2B VLESS header + 19B HTTP response!
        assert_eq!(write_calls.load(Ordering::SeqCst), 1);

        let mut wire = [0u8; 21];
        client.read_exact(&mut wire).await.unwrap();
        assert_eq!(&wire[..2], &[0x00, 0x00]);
        assert_eq!(&wire[2..], b"HTTP/1.1 200 OK\r\n\r\n");
    }

    #[tokio::test]
    async fn test_deferred_write_auto_flushes_after_100ms_timer() {
        let (mut client, server_raw) = tokio::io::duplex(1024);
        let mut deferred = DeferredWriteStream::with_delay(
            server_raw,
            Bytes::from_static(b"\x00\x00"),
            Duration::from_millis(40),
        );

        // Simulate bidirectional loop polling `read` on server stream while client awaits response header
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            let n = deferred.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"after-hdr");
        });

        let mut hdr = [0u8; 2];
        tokio::time::timeout(Duration::from_millis(500), client.read_exact(&mut hdr))
            .await
            .expect("timer must auto-flush deferred header without deadlock")
            .unwrap();
        assert_eq!(&hdr, b"\x00\x00");

        client.write_all(b"after-hdr").await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_deferred_write_split_duplex64_concurrent_read_never_clobbers_write_waker() {
        let (mut peer, raw) = tokio::io::duplex(64);
        let deferred = DeferredWriteStream::new(raw, Bytes::from_static(b"\x00\x00"));
        let (mut rd, mut wr) = tokio::io::split(deferred);

        let payload = vec![0x7Au8; 4096];
        let expected_payload = payload.clone();

        let (parked_tx, parked_rx) = tokio::sync::oneshot::channel();
        let write_task = tokio::spawn(async move {
            let _ = parked_tx.send(());
            wr.write_all(&payload).await.unwrap();
            wr.flush().await.unwrap();
            wr.shutdown().await.unwrap();
        });

        parked_rx.await.unwrap();
        tokio::task::yield_now().await;

        // Concurrent read task polls `poll_read` while `wr` is parked on the full 64B pipe.
        let read_task = tokio::spawn(async move {
            let mut got = [0u8; 12];
            rd.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"uplink-probe");
        });

        tokio::task::yield_now().await;
        peer.write_all(b"uplink-probe").await.unwrap();
        read_task.await.unwrap();

        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), peer.read_to_end(&mut received))
            .await
            .expect("write task deadlocked because poll_read clobbered write_waker")
            .unwrap();
        write_task.await.unwrap();

        assert_eq!(&received[..2], b"\x00\x00");
        assert_eq!(&received[2..], expected_payload.as_slice());
    }
}
