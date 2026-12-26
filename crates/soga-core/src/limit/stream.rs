use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use soga_proxy::BoxStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

use super::layer::{BucketCascade, consume_stream_cascade};

pub type TrafficHook = Arc<dyn Fn(u64) + Send + Sync>;

/// Async full-duplex stream shaper applying up to 3 cascaded lock-free GCRA buckets
/// (`[node_bucket, user_bucket, dynamic_penalty_bucket]`) independently on `AsyncRead` and `AsyncWrite`
/// using `Pin<Box<tokio::time::Sleep>>` backpressure ().
pub struct StreamLimiter {
    inner: BoxStream,
    read_buckets: BucketCascade,
    write_buckets: BucketCascade,
    read_sleep: Option<Pin<Box<Sleep>>>,
    write_sleep: Option<Pin<Box<Sleep>>>,
    on_traffic: Option<TrafficHook>,
}

impl StreamLimiter {
    pub fn new(
        inner: BoxStream,
        read_buckets: BucketCascade,
        write_buckets: BucketCascade,
        on_traffic: Option<TrafficHook>,
    ) -> Self {
        Self {
            inner,
            read_buckets,
            write_buckets,
            read_sleep: None,
            write_sleep: None,
            on_traffic,
        }
    }

    pub fn into_boxed(self) -> BoxStream {
        Box::new(self)
    }

    #[inline]
    fn poll_sleep_slot(slot: &mut Option<Pin<Box<Sleep>>>, cx: &mut Context<'_>) -> Poll<()> {
        if let Some(sleep) = slot.as_mut() {
            match sleep.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    *slot = None;
                    Poll::Ready(())
                }
                Poll::Pending => Poll::Pending,
            }
        } else {
            Poll::Ready(())
        }
    }

    #[inline]
    fn arm_sleep_slot(slot: &mut Option<Pin<Box<Sleep>>>, wait: std::time::Duration) {
        if !wait.is_zero() {
            let deadline = tokio::time::Instant::now() + wait;
            match slot.as_mut() {
                Some(existing) => existing.as_mut().reset(deadline),
                None => *slot = Some(Box::pin(tokio::time::sleep_until(deadline))),
            }
        }
    }
}

impl AsyncRead for StreamLimiter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if Self::poll_sleep_slot(&mut this.read_sleep, cx).is_pending() {
            return Poll::Pending;
        }

        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let n = buf.filled().len().saturating_sub(before);
                if n > 0 {
                    if let Some(ref hook) = this.on_traffic {
                        hook(n as u64);
                    }
                    let wait = consume_stream_cascade(&this.read_buckets, n);
                    Self::arm_sleep_slot(&mut this.read_sleep, wait);
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for StreamLimiter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if Self::poll_sleep_slot(&mut this.write_sleep, cx).is_pending() {
            return Poll::Pending;
        }

        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    if let Some(ref hook) = this.on_traffic {
                        hook(n as u64);
                    }
                    let wait = consume_stream_cascade(&this.write_buckets, n);
                    Self::arm_sleep_slot(&mut this.write_sleep, wait);
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if Self::poll_sleep_slot(&mut this.write_sleep, cx).is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if Self::poll_sleep_slot(&mut this.write_sleep, cx).is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limit::layer::{GcraBucket, build_bucket_cascade};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_3_tier_stream_limiter_enforces_strictest_bucket_via_async_sleep() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);

        // Tier 1 (Node): 100_000 B/s
        // Tier 2 (User): 50_000 B/s
        // Tier 3 (Dynamic penalty): 20_000 B/s -> strictest!
        let node_b = GcraBucket::new_arc(100_000, false);
        let user_b = GcraBucket::new_arc(50_000, true);
        let dyn_b = GcraBucket::new_arc(20_000, true);

        let write_cascade = build_bucket_cascade(
            Some(Arc::clone(&node_b)),
            Some(Arc::clone(&user_b)),
            Some(Arc::clone(&dyn_b)),
        );
        let mut limited = StreamLimiter::new(
            Box::new(client),
            BucketCascade::new(),
            write_cascade,
            None,
        );

        let drain_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            let mut total = 0usize;
            while total < 24_000 {
                let n = server.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                total += n;
            }
            total
        });

        let start = tokio::time::Instant::now();
        // Write 24,000 bytes against strictest 20,000 B/s bucket (1s burst = 20,000 B -> excess 4,000 B = 200ms sleep!)
        let payload = vec![0xAB; 24_000];
        limited.write_all(&payload).await.unwrap();
        limited.flush().await.unwrap();

        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(170) && elapsed <= Duration::from_millis(1000),
            "expected ~200ms GCRA backpressure from 3rd-tier 20,000 B/s bucket, got {elapsed:?}"
        );
        assert_eq!(drain_task.await.unwrap(), 24_000);
        assert_eq!(user_b.swap_consumed_bytes(), 24_000);
        assert_eq!(dyn_b.swap_consumed_bytes(), 24_000);
    }
}
