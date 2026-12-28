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

/// Maximum pre-attach buffered uplink bytes per unattached XHTTP orphan session (`256 KiB`).
const MAX_UNATTACHED_QUEUE_BYTES: usize = 256 * 1024;

struct ReorderState {
    next_seq: u64,
    packets: BTreeMap<u64, Bytes>,
    buffered_bytes: usize,
    activity_epoch: u64,
    attached: bool,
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
                buffered_bytes: 0,
                activity_epoch: 0,
                attached: false,
                eof_seq: None,
                eof: false,
                aborted: false,
            }),
            read_notify: Notify::new(),
            space_notify: Notify::new(),
        })
    }

    #[inline]
    pub fn activity_epoch(&self) -> u64 {
        self.state.lock().activity_epoch
    }

    /// Marks this queue as attached to a live `GET` downlink consumer, lifting the pre-attach orphan byte cap.
    pub fn mark_attached(&self) {
        let mut guard = self.state.lock();
        if !guard.attached {
            guard.attached = true;
            drop(guard);
            self.space_notify.notify_waiters();
        }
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
                let within_orphan_cap = guard.attached
                    || guard.buffered_bytes == 0
                    || guard.buffered_bytes.saturating_add(payload.len())
                        <= MAX_UNATTACHED_QUEUE_BYTES;
                // Always allow `seq == next_seq` once attached (or within pre-attach byte cap) so head-of-line gap can close without deadlock!
                if within_orphan_cap
                    && (seq == guard.next_seq || guard.packets.len() < self.max_buffered_posts)
                {
                    let added_len = payload.len();
                    if let Some(prev) = guard.packets.insert(seq, payload) {
                        guard.buffered_bytes = guard.buffered_bytes.saturating_sub(prev.len());
                    }
                    guard.buffered_bytes = guard.buffered_bytes.saturating_add(added_len);
                    guard.activity_epoch = guard.activity_epoch.wrapping_add(1);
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
        guard.activity_epoch = guard.activity_epoch.wrapping_add(1);
        let dropped = guard.packets.split_off(&seq);
        for b in dropped.values() {
            guard.buffered_bytes = guard.buffered_bytes.saturating_sub(b.len());
        }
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
                let within_orphan_cap = guard.attached
                    || guard.buffered_bytes == 0
                    || guard.buffered_bytes.saturating_add(payload.len())
                        <= MAX_UNATTACHED_QUEUE_BYTES;
                if within_orphan_cap && guard.packets.len() < self.max_buffered_posts {
                    let seq = guard
                        .packets
                        .last_key_value()
                        .map(|(&k, _)| k + 1)
                        .unwrap_or(guard.next_seq);
                    let added_len = payload.len();
                    if let Some(prev) = guard.packets.insert(seq, payload) {
                        guard.buffered_bytes = guard.buffered_bytes.saturating_sub(prev.len());
                    }
                    guard.buffered_bytes = guard.buffered_bytes.saturating_add(added_len);
                    guard.activity_epoch = guard.activity_epoch.wrapping_add(1);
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

    /// Closes an idle uplink queue after downlink EOF grace expiry: delivers clean `EOF` if all
    /// remaining buffered packets form a contiguous sequence starting at `next_seq` (and reaching
    /// `eof_seq` if declared), or `abort`s only when an actual missing-packet gap exists (`R3`).
    pub fn finish_or_abort_on_gap(&self) {
        let mut guard = self.state.lock();
        let contiguous_from_next = match guard.packets.last_key_value() {
            None => true,
            Some((&last_k, _)) => {
                let first_k = *guard.packets.first_key_value().unwrap().0;
                first_k == guard.next_seq
                    && last_k.saturating_sub(guard.next_seq) + 1 == guard.packets.len() as u64
            }
        };
        let reaches_eof_seq = guard
            .eof_seq
            .is_none_or(|eof_s| guard.next_seq + (guard.packets.len() as u64) == eof_s);
        if contiguous_from_next && reaches_eof_seq {
            guard.eof = true;
        } else {
            guard.aborted = true;
            guard.packets.clear();
            guard.buffered_bytes = 0;
        }
        drop(guard);
        self.read_notify.notify_waiters();
        self.space_notify.notify_waiters();
    }

    pub fn abort(&self) {
        let mut guard = self.state.lock();
        guard.aborted = true;
        guard.packets.clear();
        guard.buffered_bytes = 0;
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
            guard.buffered_bytes = guard.buffered_bytes.saturating_sub(bytes.len());
            guard.next_seq += 1;
            if guard.eof_seq.is_some_and(|eof_s| guard.next_seq >= eof_s) {
                guard.eof = true;
            }
            drop(guard);
            self.space_notify.notify_waiters();
            return Ok(Some(bytes));
        }
        if guard.eof && guard.packets.is_empty() {
            return Ok(Some(Bytes::new())); // Signals EOF
        }
        Ok(None)
    }
}

/// Hook allowing downlink response writers (HTTP/2 `SendStream` or HTTP/1.1 `GET` socket)
/// to notify [`XhttpUploadStream::poll_read`] immediately when the client disconnects.
pub trait XhttpDownlinkMonitor: Unpin {
    fn poll_downlink_closed(&mut self, _cx: &mut Context<'_>) -> Poll<bool> {
        Poll::Pending
    }
}

impl XhttpDownlinkMonitor for tokio::io::DuplexStream {}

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

impl<W: XhttpDownlinkMonitor> AsyncRead for XhttpUploadStream<W> {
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
                            if let Poll::Ready(true) = this.writer.poll_downlink_closed(cx) {
                                this.wait_fut = None;
                                this.queue.abort();
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::ConnectionReset,
                                    "XHTTP downlink closed by peer",
                                )));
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

    #[tokio::test]
    async fn test_xhttp_reorder_queue_notify_waiters_prevents_next_seq_starvation() {
        use std::time::Duration;

        // `max_buffered_posts = 2`: buffer seq 2 & 3 first so out-of-order capacity is 100% full.
        let queue = PacketReorderQueue::new(2);
        queue.push_packet(2, Bytes::from_static(b"p2|")).await.unwrap();
        queue.push_packet(3, Bytes::from_static(b"p3|")).await.unwrap();

        // Park high-sequence tasks (seq 4, 5, 6) AHEAD of `seq = 1` in `space_notify`.
        let mut join_handles = Vec::new();
        for (seq, text) in [
            (4u64, &b"p4|"[..]),
            (5u64, &b"p5|"[..]),
            (6u64, &b"p6"[..]),
            (1u64, &b"p1|"[..]),
        ] {
            let q = Arc::clone(&queue);
            let data = Bytes::copy_from_slice(text);
            join_handles.push(tokio::spawn(async move {
                q.push_packet(seq, data).await.unwrap();
            }));
            tokio::task::yield_now().await;
        }

        let (_sink_r, sink_w) = tokio::io::duplex(64);
        let mut reader = XhttpUploadStream::new(Arc::clone(&queue), sink_w);

        // Push `seq = 0` (admitted via `seq == next_seq`, temporarily making `packets.len() == 3`).
        // When `reader` pops `seq = 0`, `packets.len()` is still `2 == max_buffered_posts`, so ONLY
        // `notify_waiters()` can wake `seq = 1` past the parked `seq = 4..=6` tasks!
        queue.push_packet(0, Bytes::from_static(b"p0|")).await.unwrap();

        let drain_fut = async {
            let mut got = vec![0u8; 20];
            reader.read_exact(&mut got).await.unwrap();
            for h in join_handles {
                h.await.unwrap();
            }
            queue.push_eof(7).unwrap();
            let mut rest = Vec::new();
            reader.read_to_end(&mut rest).await.unwrap();
            got.extend_from_slice(&rest);
            got
        };

        let all = tokio::time::timeout(Duration::from_secs(3), drain_fut)
            .await
            .expect("high-seq waiters starved next_seq uploader");
        assert_eq!(all, b"p0|p1|p2|p3|p4|p5|p6");
    }

    #[tokio::test]
    async fn test_xhttp_upload_stream_aborts_immediately_when_downlink_closes() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::Waker;
        use std::time::Duration;

        struct DisconnectableWriter {
            closed: Arc<AtomicBool>,
            waker: Arc<Mutex<Option<Waker>>>,
        }

        impl XhttpDownlinkMonitor for DisconnectableWriter {
            fn poll_downlink_closed(&mut self, cx: &mut Context<'_>) -> Poll<bool> {
                if self.closed.load(Ordering::Acquire) {
                    Poll::Ready(true)
                } else {
                    *self.waker.lock() = Some(cx.waker().clone());
                    if self.closed.load(Ordering::Acquire) {
                        Poll::Ready(true)
                    } else {
                        Poll::Pending
                    }
                }
            }
        }

        impl AsyncWrite for DisconnectableWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let closed = Arc::new(AtomicBool::new(false));
        let waker_slot: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let queue = PacketReorderQueue::new(4);
        let mut stream = XhttpUploadStream::new(
            Arc::clone(&queue),
            DisconnectableWriter {
                closed: Arc::clone(&closed),
                waker: Arc::clone(&waker_slot),
            },
        );

        let closed_bg = Arc::clone(&closed);
        let waker_bg = Arc::clone(&waker_slot);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            closed_bg.store(true, Ordering::Release);
            if let Some(w) = waker_bg.lock().take() {
                w.wake();
            }
        });

        let mut buf = [0u8; 32];
        let err = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("poll_read must wake immediately on downlink close")
            .expect_err("expected ConnectionReset when downlink disconnects");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert!(queue.is_aborted());
    }

    #[tokio::test]
    async fn test_r3_finish_or_abort_on_gap_preserves_contiguous_buffered_packets_and_aborts_real_gaps() {
        // 1. Contiguous unread packets `seq = 1, 2` remaining after slow reader consumed `seq = 0`:
        //    `finish_or_abort_on_gap()` MUST deliver clean EOF after `1, 2` are drained (`R3`)!
        let q_ok = PacketReorderQueue::new(8);
        q_ok.mark_attached();
        q_ok.push_packet(0, Bytes::from_static(b"chunk0|")).await.unwrap();
        q_ok.push_packet(1, Bytes::from_static(b"chunk1|")).await.unwrap();
        q_ok.push_packet(2, Bytes::from_static(b"chunk2")).await.unwrap();

        let (dup_a, _dup_b) = tokio::io::duplex(64);
        let mut s_ok = XhttpUploadStream::new(Arc::clone(&q_ok), dup_a);
        let mut first = [0u8; 7];
        s_ok.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"chunk0|");

        // Downlink finishes while `seq = 1, 2` are still sitting unread in `q_ok.packets`!
        q_ok.finish_or_abort_on_gap();
        assert!(
            !q_ok.is_aborted(),
            "contiguous unread packets must NOT be mistaken for a sequence gap (R3)"
        );

        let mut rest = Vec::new();
        s_ok.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"chunk1|chunk2");

        // 2. Real missing packet gap (`seq = 1` missing, `seq = 2` buffered): MUST abort!
        let q_gap = PacketReorderQueue::new(8);
        q_gap.mark_attached();
        q_gap.push_packet(0, Bytes::from_static(b"head")).await.unwrap();
        q_gap.push_packet(2, Bytes::from_static(b"after-gap")).await.unwrap();

        let (dup_c, _dup_d) = tokio::io::duplex(64);
        let mut s_gap = XhttpUploadStream::new(Arc::clone(&q_gap), dup_c);
        let mut head = [0u8; 4];
        s_gap.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"head");

        q_gap.finish_or_abort_on_gap();
        assert!(q_gap.is_aborted(), "missing next_seq=1 must abort queue");
        let mut tail = Vec::new();
        let err = s_gap.read_to_end(&mut tail).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    }
}
