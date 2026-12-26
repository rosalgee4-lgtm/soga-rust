use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::{Result, bail};
use bytes::{Buf, Bytes};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

struct ReorderState {
    next_seq: u64,
    packets: BTreeMap<u64, Bytes>,
    eof_seq: Option<u64>,
    eof: bool,
    aborted: bool,
}

/// Bounded `BTreeMap<u64, Bytes>` packet-up upload reassembly queue (, dispatch table).
///
/// Reorders out-of-order concurrent CDN HTTP `POST` uploads (`seq = 0, 1, 2...`) into a contiguous
/// in-order byte stream while applying async backpressure when buffered out-of-order packets reach
/// `max_buffered_posts` (default `30`).
pub struct PacketReorderQueue {
    max_buffered_posts: usize,
    state: Mutex<ReorderState>,
    read_notify: Notify,
    space_notify: Notify,
}

impl PacketReorderQueue {
    pub fn new(max_buffered_posts: usize) -> Arc<Self> {
        Arc::new(Self {
            max_buffered_posts: max_buffered_posts.max(2),
            state: Mutex::new(ReorderState {
                next_seq: 0,
                packets: BTreeMap::new(),
                eof_seq: None,
                eof: false,
                aborted: false,
            }),
            read_notify: Notify::new(),
            space_notify: Notify::new(),
        })
    }

    /// Inserts packet `seq` into the reorder tree, waiting asynchronously if out-of-order buffer is full.
    /// An empty (`0`-byte) packet signals sequenced uplink EOF at `seq`.
    pub async fn push_packet(&self, seq: u64, payload: Bytes) -> Result<()> {
        if payload.is_empty() {
            return self.push_eof(seq);
        }

        loop {
            let notified = self.space_notify.notified();
            {
                let mut guard = self.state.lock();
                if guard.eof || guard.aborted {
                    bail!("XHTTP upload session already closed");
                }
                if let Some(eof_seq) = guard.eof_seq
                    && seq >= eof_seq
                {
                    bail!("XHTTP packet seq {seq} >= EOF seq {eof_seq}");
                }
                if seq < guard.next_seq {
                    bail!("duplicate or stale XHTTP packet seq {seq} < {}", guard.next_seq);
                }
                // Always allow `seq == next_seq` immediately so head-of-line gap can close without deadlock!
                if seq == guard.next_seq || guard.packets.len() < self.max_buffered_posts {
                    guard.packets.insert(seq, payload);
                    let wake_reader = guard.packets.contains_key(&guard.next_seq);
                    drop(guard);
                    if wake_reader {
                        self.read_notify.notify_one();
                    }
                    return Ok(());
                }
            }
            notified.await;
        }
    }

    /// Records sequenced uplink EOF at `seq` so any in-flight packets `0..seq` drain in order before EOF.
    pub fn push_eof(&self, seq: u64) -> Result<()> {
        let mut guard = self.state.lock();
        if guard.aborted {
            bail!("XHTTP upload session already closed");
        }
        if seq < guard.next_seq {
            bail!("stale XHTTP EOF seq {seq} < {}", guard.next_seq);
        }
        if let Some(prev) = guard.eof_seq
            && seq > prev
        {
            bail!("XHTTP EOF seq {seq} exceeds existing EOF {prev}");
        }
        guard.eof_seq = Some(seq);
        let _ = guard.packets.split_off(&seq);
        if guard.next_seq >= seq {
            guard.eof = true;
        }
        drop(guard);
        self.read_notify.notify_waiters();
        self.space_notify.notify_waiters();
        Ok(())
    }

    /// Appends streaming bytes in sequential order (used when `stream-up` pushes chunks into the same queue).
    pub async fn push_sequential(&self, payload: Bytes) -> Result<()> {
        if payload.is_empty() {
            return Ok(());
        }
        loop {
            let notified = self.space_notify.notified();
            {
                let mut guard = self.state.lock();
                if guard.eof || guard.aborted {
                    bail!("XHTTP upload session closed");
                }
                if guard.packets.len() < self.max_buffered_posts {
                    let seq = guard
                        .packets
                        .last_key_value()
                        .map(|(&k, _)| k + 1)
                        .unwrap_or(guard.next_seq);
                    guard.packets.insert(seq, payload);
                    drop(guard);
                    self.read_notify.notify_one();
                    return Ok(());
                }
            }
            notified.await;
        }
    }

    /// Marks the uplink stream as cleanly finished (`EOF`).
    pub fn finish(&self) {
        let mut guard = self.state.lock();
        guard.eof = true;
        drop(guard);
        self.read_notify.notify_waiters();
        self.space_notify.notify_waiters();
    }

    pub fn abort(&self) {
        let mut guard = self.state.lock();
        guard.aborted = true;
        guard.packets.clear();
        drop(guard);
        self.read_notify.notify_waiters();
        self.space_notify.notify_waiters();
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        let guard = self.state.lock();
        guard.eof || guard.aborted
    }

    #[inline]
    pub fn is_aborted(&self) -> bool {
        self.state.lock().aborted
    }

    fn try_pop_next(&self) -> io::Result<Option<Bytes>> {
        let mut guard = self.state.lock();
        if guard.aborted {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "XHTTP upload session aborted",
            ));
        }
        let target_seq = guard.next_seq;
        if guard.eof_seq.is_some_and(|eof_s| target_seq >= eof_s) {
            guard.eof = true;
            return Ok(Some(Bytes::new()));
        }
        if let Some(bytes) = guard.packets.remove(&target_seq) {
            guard.next_seq += 1;
            if guard.eof_seq.is_some_and(|eof_s| guard.next_seq >= eof_s) {
                guard.eof = true;
            }
            drop(guard);
            self.space_notify.notify_one();
            return Ok(Some(bytes));
        }
        if guard.eof && guard.packets.is_empty() {
            return Ok(Some(Bytes::new())); // Signals EOF
        }
        Ok(None)
    }
}

/// Full-duplex [`AsyncRead`] + [`AsyncWrite`] composite stream pairing an [`PacketReorderQueue`] uplink
/// with a downlink HTTP response body writer.
pub struct XhttpUploadStream<W> {
    queue: Arc<PacketReorderQueue>,
    current: Bytes,
    wait_fut: Option<Pin<Box<dyn Future<Output = ()> + Send + Sync>>>,
    writer: W,
    drop_guard: Option<Box<dyn Send + Sync>>,
    eof: bool,
}

impl<W> XhttpUploadStream<W> {
    pub fn new(queue: Arc<PacketReorderQueue>, writer: W) -> Self {
        Self {
            queue,
            current: Bytes::new(),
            wait_fut: None,
            writer,
            drop_guard: None,
            eof: false,
        }
    }

    pub fn with_drop_guard<G: Send + Sync + 'static>(
        queue: Arc<PacketReorderQueue>,
        writer: W,
        guard: G,
    ) -> Self {
        Self {
            queue,
            current: Bytes::new(),
            wait_fut: None,
            writer,
            drop_guard: Some(Box::new(guard)),
            eof: false,
        }
    }
}

impl<W> Drop for XhttpUploadStream<W> {
    fn drop(&mut self) {
        self.queue.abort();
        let _ = self.drop_guard.take();
    }
}

impl<W: Unpin> AsyncRead for XhttpUploadStream<W> {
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
                return Poll::Ready(Ok(()));
            }

            // Register notification BEFORE checking `try_pop_next` to prevent lost wakeups!
            if this.wait_fut.is_none() {
                let q = Arc::clone(&this.queue);
                this.wait_fut = Some(Box::pin(async move {
                    q.read_notify.notified().await;
                }));
            }

            match this.queue.try_pop_next()? {
                Some(chunk) => {
                    this.wait_fut = None;
                    if chunk.is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.current = chunk;
                }
                None => {
                    let fut = this.wait_fut.as_mut().unwrap();
                    match fut.as_mut().poll(cx) {
                        Poll::Pending => {
                            // Double-check after polling `Notified` so its waker is registered!
                            if let Some(chunk) = this.queue.try_pop_next()? {
                                this.wait_fut = None;
                                if chunk.is_empty() {
                                    this.eof = true;
                                    return Poll::Ready(Ok(()));
                                }
                                this.current = chunk;
                                continue;
                            }
                            return Poll::Pending;
                        }
                        Poll::Ready(()) => {
                            this.wait_fut = None;
                        }
                    }
                }
            }
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for XhttpUploadStream<W> {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;

    #[tokio::test]
    async fn test_xhttp_packet_up_out_of_order_reassembly() {
        let queue = PacketReorderQueue::new(8);
        let (_sink_r, sink_w) = tokio::io::duplex(64);
        let mut reader = XhttpUploadStream::new(Arc::clone(&queue), sink_w);

        // Push seq 2, then seq 1, then seq 0 out of order!
        queue.push_packet(2, Bytes::from_static(b"-three")).await.unwrap();
        queue.push_packet(1, Bytes::from_static(b"-two")).await.unwrap();
        queue.push_packet(0, Bytes::from_static(b"one")).await.unwrap();
        queue.finish();

        let mut all = Vec::new();
        reader.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, b"one-two-three");
    }
}
