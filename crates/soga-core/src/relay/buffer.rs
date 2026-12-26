use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

/// Initial heap buffer capacity per relay direction (`4,096 B` = `4 KiB`).
pub const INITIAL_COPY_BUF_CAP: usize = 4096;

/// Intermediate expansion step (`8,192 B` = `8 KiB`).
pub const MID_COPY_BUF_CAP: usize = 8192;

/// matched to a single TLS 1.2/1.3 plaintext record (`16,384 B` minus framing overhead)
/// to avoid partial-record read amplification and cross-page fragmentation.
pub const MAX_COPY_BUF_CAP: usize = 16000;

/// Idle duration (`30s`) after which an expanded `CopyBuffer` shrinks back to `4,096 B`.
pub const IDLE_SHRINK_DURATION: Duration = Duration::from_secs(30);

/// Adaptive grow-on-saturation / shrink-on-idle stream relay buffer.
#[derive(Debug)]
pub struct CopyBuffer {
    pub last_read: Option<Instant>,
    pub buf: Box<[u8]>,
    pub pos: usize,
    pub cap: usize,
    pub amt: u64,
    pub max_cap: usize,
    pub read_done: bool,
    pub need_flush: bool,
    last_read_filled: bool,
    shutdown_done: bool,
}

impl Default for CopyBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl CopyBuffer {
    /// Initializes a `4,096 B` buffer with `max_cap = 16,000 B`.
    pub fn new() -> Self {
        Self::with_max_cap(MAX_COPY_BUF_CAP)
    }

    pub fn with_max_cap(max_cap: usize) -> Self {
        let clamped_max = max_cap.max(INITIAL_COPY_BUF_CAP);
        Self {
            last_read: None,
            buf: vec![0u8; INITIAL_COPY_BUF_CAP].into_boxed_slice(),
            pos: 0,
            cap: 0,
            amt: 0,
            max_cap: clamped_max,
            read_done: false,
            need_flush: false,
            last_read_filled: false,
            shutdown_done: false,
        }
    }

    #[inline]
    pub fn buffer_capacity(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub fn bytes_copied(&self) -> u64 {
        self.amt
    }

    #[inline]
    pub fn is_expanded(&self) -> bool {
        self.buf.len() > INITIAL_COPY_BUF_CAP
    }

    /// Returns the `Instant` at which this buffer becomes eligible for idle shrink back to `4,096 B`,
    /// or `None` if it is already at `4,096 B` or currently holds unwritten data.
    pub fn next_shrink_deadline(&self) -> Option<Instant> {
        if self.pos == self.cap && self.buf.len() > INITIAL_COPY_BUF_CAP {
            self.last_read.map(|t| t + IDLE_SHRINK_DURATION)
        } else {
            None
        }
    }

    /// Doubles buffer capacity (`4096 -> 8192 -> 16000`) when the previous `poll_read` saturated
    /// the entire slice and all buffered bytes have been drained (`pos == cap`).
    #[inline]
    fn maybe_expand(&mut self) {
        if self.last_read_filled && self.pos == self.cap {
            self.last_read_filled = false;
            let cur_len = self.buf.len();
            if cur_len < self.max_cap {
                let next_len = cur_len.saturating_mul(2).min(self.max_cap);
                self.buf = vec![0u8; next_len].into_boxed_slice();
                self.pos = 0;
                self.cap = 0;
            }
        }
    }

    /// Shrinks an idle expanded buffer (`> 4,096 B`) back down to `4,096 B` once at least
    /// [`IDLE_SHRINK_DURATION`] (`30s`) has elapsed since `last_read`.
    pub fn maybe_shrink_at(&mut self, now: Instant) -> bool {
        if self.pos == self.cap
            && self.buf.len() > INITIAL_COPY_BUF_CAP
            && let Some(last) = self.last_read
            && now.saturating_duration_since(last) >= IDLE_SHRINK_DURATION
        {
            self.buf = vec![0u8; INITIAL_COPY_BUF_CAP].into_boxed_slice();
            self.pos = 0;
            self.cap = 0;
            self.last_read_filled = false;
            return true;
        }
        false
    }

    /// Drives a zero-copy read -> write -> flush -> half-close state machine,
    /// invoking `on_bytes(delta)` immediately on every successful write and setting `*made_progress = true`
    /// whenever forward I/O progress occurs.
    pub fn poll_copy<R, W, F>(
        &mut self,
        cx: &mut Context<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
        made_progress: &mut bool,
        on_bytes: &mut F,
    ) -> Poll<io::Result<u64>>
    where
        R: AsyncRead + ?Sized,
        W: AsyncWrite + ?Sized,
        F: FnMut(u64),
    {
        loop {
            // 1. If buffer is empty and reader has not hit EOF, attempt to read.
            if self.pos == self.cap && !self.read_done {
                self.pos = 0;
                self.cap = 0;

                let mut rbuf = ReadBuf::new(&mut self.buf);
                match reader.as_mut().poll_read(cx, &mut rbuf) {
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            self.read_done = true;
                            *made_progress = true;
                        } else {
                            self.cap = n;
                            self.last_read = Some(Instant::now());
                            self.last_read_filled = n == self.buf.len();
                            *made_progress = true;
                        }
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
                        // Flush pending writes before suspending on reader readiness.
                        if self.need_flush {
                            match writer.as_mut().poll_flush(cx) {
                                Poll::Ready(Ok(())) => {
                                    self.need_flush = false;
                                }
                                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        self.maybe_shrink_at(Instant::now());
                        return Poll::Pending;
                    }
                }
            }

            // 2. Drain any unread buffered bytes into `writer`.
            while self.pos < self.cap {
                match writer.as_mut().poll_write(cx, &self.buf[self.pos..self.cap]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero byte into stream relay writer",
                        )));
                    }
                    Poll::Ready(Ok(written)) => {
                        self.pos += written;
                        let delta = written as u64;
                        self.amt = self.amt.saturating_add(delta);
                        self.need_flush = true;
                        *made_progress = true;
                        on_bytes(delta);
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            // Buffer completely drained (`self.pos == self.cap`); expand if previous read saturated capacity.
            self.maybe_expand();

            // 3. Once reader reached EOF and all bytes are written, flush and propagate half-close (`poll_shutdown`).
            if self.read_done && self.pos == self.cap {
                if self.need_flush {
                    match writer.as_mut().poll_flush(cx) {
                        Poll::Ready(Ok(())) => {
                            self.need_flush = false;
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                if !self.shutdown_done {
                    match writer.as_mut().poll_shutdown(cx) {
                        Poll::Ready(Ok(())) => {
                            self.shutdown_done = true;
                        }
                        // Ignore `NotConnected` on sockets where peer already tore down the half-connection.
                        Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::NotConnected => {
                            self.shutdown_done = true;
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                return Poll::Ready(Ok(self.amt));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn test_copy_buffer_expands_4096_8192_16000_and_shrinks_after_30s_idle() {
        let mut cb = CopyBuffer::new();
        assert_eq!(cb.buffer_capacity(), 4096);

        let (mut src_tx, mut src_rx) = tokio::io::duplex(64 * 1024);
        let (mut dst_tx, mut dst_rx) = tokio::io::duplex(64 * 1024);

        // Drain dst_rx in background so writes never stall
        let sink = tokio::spawn(async move {
            let mut total = Vec::new();
            let mut tmp = [0u8; 8192];
            while let Ok(n) = dst_rx.read(&mut tmp).await {
                if n == 0 {
                    break;
                }
                total.extend_from_slice(&tmp[..n]);
            }
            total
        });

        let mut accounted = 0u64;

        // Step 1: Write 4096 bytes -> single full read expands 4096 -> 8192!
        src_tx.write_all(&vec![0x11; 4096]).await.unwrap();
        std::future::poll_fn(|cx| {
            let mut prog = false;
            let _ = cb.poll_copy(
                cx,
                Pin::new(&mut src_rx),
                Pin::new(&mut dst_tx),
                &mut prog,
                &mut |n| accounted += n,
            );
            Poll::Ready(())
        })
        .await;
        assert_eq!(cb.buffer_capacity(), 8192);
        assert_eq!(accounted, 4096);

        // Step 2: Write 8192 bytes -> single full read expands 8192 -> 16000!
        src_tx.write_all(&vec![0x22; 8192]).await.unwrap();
        std::future::poll_fn(|cx| {
            let mut prog = false;
            let _ = cb.poll_copy(
                cx,
                Pin::new(&mut src_rx),
                Pin::new(&mut dst_tx),
                &mut prog,
                &mut |n| accounted += n,
            );
            Poll::Ready(())
        })
        .await;
        assert_eq!(cb.buffer_capacity(), 16000);
        assert_eq!(accounted, 4096 + 8192);

        // Step 3: Write 20000 bytes -> capped at 16000 (never exceeds 16000!)
        src_tx.write_all(&vec![0x33; 20000]).await.unwrap();
        std::future::poll_fn(|cx| {
            let mut prog = false;
            let _ = cb.poll_copy(
                cx,
                Pin::new(&mut src_rx),
                Pin::new(&mut dst_tx),
                &mut prog,
                &mut |n| accounted += n,
            );
            Poll::Ready(())
        })
        .await;
        assert_eq!(cb.buffer_capacity(), 16000);
        assert_eq!(accounted, 4096 + 8192 + 20000);

        // Step 4: At +29 seconds idle -> still 16000 B
        let last_ts = cb.last_read.expect("last_read set");
        assert!(!cb.maybe_shrink_at(last_ts + Duration::from_secs(29)));
        assert_eq!(cb.buffer_capacity(), 16000);

        // Step 5: At +30 seconds idle -> shrinks back to 4096 B!
        assert!(cb.maybe_shrink_at(last_ts + Duration::from_secs(30)));
        assert_eq!(cb.buffer_capacity(), 4096);

        // Close source and finish copy
        drop(src_tx);
        let final_total = std::future::poll_fn(|cx| {
            let mut prog = false;
            cb.poll_copy(
                cx,
                Pin::new(&mut src_rx),
                Pin::new(&mut dst_tx),
                &mut prog,
                &mut |n| accounted += n,
            )
        })
        .await
        .unwrap();
        assert_eq!(final_total, 4096 + 8192 + 20000);

        let received = sink.await.unwrap();
        assert_eq!(received.len(), (4096 + 8192 + 20000) as usize);
    }
}
