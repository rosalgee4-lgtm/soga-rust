use std::cell::RefCell;
use std::io;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Default pooled relay buffer capacity (16 KiB).
pub const DEFAULT_BUFFER_SIZE: usize = 16 * 1024;

/// Maximum buffer capacity retained in the thread-local pool (64 KiB) to avoid retaining oversized allocations.
pub const MAX_POOLED_CAPACITY: usize = 64 * 1024;

/// Maximum number of reusable byte buffers retained per worker thread.
const MAX_THREAD_LOCAL_BUFFERS: usize = 32;

thread_local! {
    static LOCAL_BUF_POOL: RefCell<Vec<BytesMut>> = const { RefCell::new(Vec::new()) };
}

/// Thread-local reusable [`BytesMut`] buffer guard that returns its backing allocation
/// to the per-worker pool on drop when capacity is within [`MAX_POOLED_CAPACITY`].
#[derive(Debug)]
pub struct PooledBuf {
    inner: BytesMut,
}

impl PooledBuf {
    /// Acquires a cleared [`PooledBuf`] with at least `min_capacity` bytes reserved.
    pub fn acquire(min_capacity: usize) -> Self {
        let cap = min_capacity.max(DEFAULT_BUFFER_SIZE);
        let mut buf = LOCAL_BUF_POOL
            .try_with(|pool| {
                let mut guard = pool.borrow_mut();
                let idx = guard
                    .iter()
                    .rposition(|b| b.capacity() == cap)
                    .or_else(|| guard.iter().rposition(|b| b.capacity() >= cap));
                idx.map(|i| guard.swap_remove(i))
            })
            .ok()
            .flatten()
            .unwrap_or_else(|| BytesMut::with_capacity(cap));
        buf.clear();
        Self { inner: buf }
    }

    /// Acquires a zero-initialized buffer of exact length `len`.
    pub fn acquire_zeroed(len: usize) -> Self {
        let mut pooled = Self::acquire(len);
        pooled.inner.resize(len, 0);
        pooled
    }

    #[inline]
    pub fn into_bytes_mut(mut self) -> BytesMut {
        std::mem::take(&mut self.inner)
    }

    #[inline]
    pub fn freeze_prefix(&mut self, len: usize) -> Bytes {
        self.inner.split_to(len).freeze()
    }
}

impl Default for PooledBuf {
    fn default() -> Self {
        Self::acquire(DEFAULT_BUFFER_SIZE)
    }
}

impl Deref for PooledBuf {
    type Target = BytesMut;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for PooledBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl AsRef<[u8]> for PooledBuf {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.inner
    }
}

impl AsMut<[u8]> for PooledBuf {
    #[inline]
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.inner
    }
}

impl Drop for PooledBuf {
    fn drop(&mut self) {
        let mut buf = std::mem::take(&mut self.inner);
        let cap = buf.capacity();
        if (DEFAULT_BUFFER_SIZE..=MAX_POOLED_CAPACITY).contains(&cap) {
            buf.clear();
            let _ = LOCAL_BUF_POOL.try_with(|pool| {
                let mut guard = pool.borrow_mut();
                if guard.len() < MAX_THREAD_LOCAL_BUFFERS {
                    guard.push(buf);
                }
            });
        }
    }
}

/// Sliding contiguous read cursor used by framing decoders and handshake parsers
/// to accumulate exact header bytes while preserving trailing pre-read payload bytes for [`crate::prefixed::PrefixedStream`].
#[derive(Debug)]
pub struct SlidingReadBuf {
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
}

impl SlidingReadBuf {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: vec![0u8; capacity.max(64)],
            pos: 0,
            filled: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.filled.saturating_sub(self.pos)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Active unread bytes `[pos..filled]`.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[self.pos..self.filled]
    }

    /// Mutable active unread bytes `[pos..filled]`.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf[self.pos..self.filled]
    }

    /// All bytes read since last compaction `[0..filled]`, useful when replaying an entire failed handshake to fallback.
    #[inline]
    pub fn raw_filled_slice(&self) -> &[u8] {
        &self.buf[..self.filled]
    }

    /// Advances the read cursor by `n` bytes.
    #[inline]
    pub fn consume(&mut self, n: usize) {
        assert!(
            n <= self.len(),
            "SlidingReadBuf::consume({n}) exceeds unread length {}",
            self.len()
        );
        self.pos += n;
        if self.pos == self.filled {
            self.pos = 0;
            self.filled = 0;
        }
    }

    /// Appends external bytes into the buffer (used in tests and early-data injection).
    pub fn extend_from_slice(&mut self, src: &[u8]) {
        if src.is_empty() {
            return;
        }
        self.ensure_writable(src.len());
        self.buf[self.filled..self.filled + src.len()].copy_from_slice(src);
        self.filled += src.len();
    }

    /// Extracts all remaining unread bytes as [`Bytes`] and resets the cursor.
    pub fn take_remaining(&mut self) -> Bytes {
        if self.is_empty() {
            self.pos = 0;
            self.filled = 0;
            return Bytes::new();
        }
        let out = Bytes::copy_from_slice(self.as_slice());
        self.pos = 0;
        self.filled = 0;
        out
    }

    /// Compacts unread data to offset 0 and ensures at least `additional` spare writable bytes exist.
    pub fn ensure_writable(&mut self, additional: usize) {
        let unread = self.len();
        if self.filled + additional <= self.buf.len() {
            return;
        }
        if self.pos > 0 {
            if unread > 0 {
                self.buf.copy_within(self.pos..self.filled, 0);
            }
            self.pos = 0;
            self.filled = unread;
        }
        if self.filled + additional > self.buf.len() {
            let target = (self.filled + additional).next_power_of_two().max(64);
            self.buf.resize(target, 0);
        }
    }

    /// Polls `reader` until at least `needed` unread bytes are buffered.
    pub fn poll_fill_exact<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        needed: usize,
    ) -> Poll<io::Result<()>> {
        if self.len() >= needed {
            return Poll::Ready(Ok(()));
        }
        let missing = needed - self.len();
        self.ensure_writable(missing.max(512));

        while self.len() < needed {
            if self.filled == self.buf.len() {
                self.ensure_writable(needed - self.len());
            }
            let mut rb = ReadBuf::new(&mut self.buf[self.filled..]);
            match Pin::new(&mut *reader).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "early eof while filling protocol frame buffer",
                        )));
                    }
                    self.filled += n;
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Async wrapper around [`Self::poll_fill_exact`].
    pub async fn fill_exact<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        reader: &mut R,
        needed: usize,
    ) -> io::Result<&[u8]> {
        std::future::poll_fn(|cx| self.poll_fill_exact(cx, reader, needed)).await?;
        Ok(&self.buf[self.pos..self.pos + needed])
    }

    /// Performs a single read pass into spare capacity, returning `Ok(0)` on clean EOF.
    pub async fn read_more<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        reader: &mut R,
        min_spare: usize,
    ) -> io::Result<usize> {
        self.ensure_writable(min_spare.max(1024));
        let n = reader.read(&mut self.buf[self.filled..]).await?;
        self.filled += n;
        Ok(n)
    }

    /// Polls a single read directly into spare tail capacity without an intermediate stack buffer.
    /// Returns `Poll::Ready(Ok(0))` on clean EOF.
    pub fn poll_read_more<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        min_spare: usize,
    ) -> Poll<io::Result<usize>> {
        self.ensure_writable(min_spare.max(4096));
        let mut rb = ReadBuf::new(&mut self.buf[self.filled..]);
        match Pin::new(reader).poll_read(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                self.filled += n;
                Poll::Ready(Ok(n))
            }
        }
    }
}

impl Default for SlidingReadBuf {
    fn default() -> Self {
        Self::with_capacity(4096)
    }
}

struct PooledCopyBuf {
    buf: PooledBuf,
    pos: usize,
    cap: usize,
    amt: u64,
    read_done: bool,
    need_flush: bool,
}

impl PooledCopyBuf {
    fn new() -> Self {
        Self {
            buf: PooledBuf::acquire_zeroed(DEFAULT_BUFFER_SIZE),
            pos: 0,
            cap: 0,
            amt: 0,
            read_done: false,
            need_flush: false,
        }
    }

    fn poll_copy<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
    ) -> Poll<io::Result<u64>>
    where
        R: AsyncRead + Unpin + ?Sized,
        W: AsyncWrite + Unpin + ?Sized,
    {
        loop {
            if self.pos == self.cap && !self.read_done {
                let mut rb = ReadBuf::new(&mut self.buf[..]);
                match Pin::new(&mut *reader).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            self.read_done = true;
                        } else {
                            self.pos = 0;
                            self.cap = n;
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {
                        if self.need_flush {
                            match Pin::new(&mut *writer).poll_flush(cx) {
                                Poll::Ready(Ok(())) => self.need_flush = false,
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                        return Poll::Pending;
                    }
                }
            }

            while self.pos < self.cap {
                match Pin::new(&mut *writer).poll_write(cx, &self.buf[self.pos..self.cap]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero byte into relayed stream",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.pos += n;
                        self.amt += n as u64;
                        self.need_flush = true;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            if self.pos == self.cap && self.read_done {
                match Pin::new(&mut *writer).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        self.need_flush = false;
                        return Poll::Ready(Ok(self.amt));
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
    }
}

enum RelayTransferState {
    Running(PooledCopyBuf),
    ShuttingDown(u64),
    Done(u64),
}

fn poll_one_way<R, W>(
    state: &mut RelayTransferState,
    cx: &mut Context<'_>,
    reader: &mut R,
    writer: &mut W,
) -> Poll<io::Result<u64>>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    loop {
        match state {
            RelayTransferState::Running(copy_buf) => match copy_buf.poll_copy(cx, reader, writer) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                // Transitioning drops `PooledCopyBuf`, immediately returning its 16 KiB buffer to `LOCAL_BUF_POOL`.
                Poll::Ready(Ok(amt)) => *state = RelayTransferState::ShuttingDown(amt),
            },
            RelayTransferState::ShuttingDown(amt) => {
                match Pin::new(&mut *writer).poll_shutdown(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => *state = RelayTransferState::Done(*amt),
                }
            }
            RelayTransferState::Done(amt) => return Poll::Ready(Ok(*amt)),
        }
    }
}

/// Copies bytes bidirectionally between `a` and `b` using thread-local [`PooledBuf`] buffers,
/// propagating independent half-close (`shutdown`).
pub async fn relay_bidirectional<A, B>(a: &mut A, b: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut a_to_b = RelayTransferState::Running(PooledCopyBuf::new());
    let mut b_to_a = RelayTransferState::Running(PooledCopyBuf::new());

    std::future::poll_fn(|cx| {
        let ab = poll_one_way(&mut a_to_b, cx, a, b)?;
        let ba = poll_one_way(&mut b_to_a, cx, b, a)?;
        match (ab, ba) {
            (Poll::Ready(ab_n), Poll::Ready(ba_n)) => Poll::Ready(Ok((ab_n, ba_n))),
            _ => Poll::Pending,
        }
    })
    .await
}

/// Writes `buf` completely and flushes `writer`.
pub async fn write_all_flush<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    buf: &[u8],
) -> io::Result<()> {
    writer.write_all(buf).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_pooled_buf_reuse_and_sliding_read_buf() {
        let initial_cap = {
            let mut b = PooledBuf::acquire(8192);
            b.extend_from_slice(b"soga-buffer-pool");
            assert_eq!(&b[..], b"soga-buffer-pool");
            b.capacity()
        };
        let reused = PooledBuf::acquire(4096);
        assert!(reused.is_empty());
        assert_eq!(reused.capacity(), initial_cap);

        let (mut client, mut server) = tokio::io::duplex(256);
        client.write_all(b"0123456789abcdef").await.unwrap();

        let mut sbuf = SlidingReadBuf::with_capacity(8);
        let head = sbuf.fill_exact(&mut server, 6).await.unwrap();
        assert_eq!(head, b"012345");
        sbuf.consume(6);

        let next = sbuf.fill_exact(&mut server, 10).await.unwrap();
        assert_eq!(next, b"6789abcdef");
        sbuf.consume(4);
        assert_eq!(sbuf.take_remaining().as_ref(), b"abcdef");
        assert!(sbuf.is_empty());

        // Verify 64 KiB UDP buffer reuse even when 16 KiB buffers sit in the thread-local pool
        let ptr_64k = {
            let b64 = PooledBuf::acquire_zeroed(MAX_POOLED_CAPACITY);
            assert_eq!(b64.len(), MAX_POOLED_CAPACITY);
            assert_eq!(b64.capacity(), MAX_POOLED_CAPACITY);
            b64.as_ptr()
        };
        let reused_64k = PooledBuf::acquire_zeroed(MAX_POOLED_CAPACITY);
        assert_eq!(reused_64k.as_ptr(), ptr_64k);
    }

    #[tokio::test]
    async fn test_relay_bidirectional_uses_pooled_buffers_and_half_close() {
        let (mut client, mut proxy_left) = tokio::io::duplex(4096);
        let (mut proxy_right, mut upstream) = tokio::io::duplex(4096);

        let payload_up: Vec<u8> = (0..40_000usize).map(|i| (i % 251) as u8).collect();
        let payload_down: Vec<u8> = (0..25_000usize).map(|i| ((i * 7) % 253) as u8).collect();
        let up_expected = payload_up.clone();
        let down_expected = payload_down.clone();

        let client_task = async move {
            client.write_all(&payload_up).await.unwrap();
            // Client half-closes write while still reading response from upstream!
            client.shutdown().await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            assert_eq!(resp, down_expected);
        };

        let upstream_task = async move {
            let mut req = Vec::new();
            upstream.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, up_expected);
            upstream.write_all(&payload_down).await.unwrap();
            upstream.shutdown().await.unwrap();
        };

        let relay_task = async move {
            let (ab, ba) = relay_bidirectional(&mut proxy_left, &mut proxy_right)
                .await
                .unwrap();
            assert_eq!(ab, 40_000);
            assert_eq!(ba, 25_000);
            let pool_len = LOCAL_BUF_POOL.with(|p| p.borrow().len());
            assert!(pool_len >= 2, "relay buffers must return to LOCAL_BUF_POOL");
        };

        tokio::join!(client_task, upstream_task, relay_task);
    }
}
