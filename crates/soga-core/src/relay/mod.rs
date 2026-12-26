pub mod buffer;

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, Sleep};

pub use buffer::{
    CopyBuffer, IDLE_SHRINK_DURATION, INITIAL_COPY_BUF_CAP, MAX_COPY_BUF_CAP, MID_COPY_BUF_CAP,
};

/// Total transferred byte counts returned upon stream relay completion.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayStats {
    pub up_bytes: u64,
    pub down_bytes: u64,
}

enum TransferState {
    Running(CopyBuffer),
    Done(u64),
}

/// Full-duplex adaptive stream relay pairing two [`CopyBuffer`]s (`4 KiB -> 16,000 B`
/// grow-on-saturation, `30s` auto-shrink on idle), optional `tcp_timeout` idle enforcement,
/// real-time uplink/downlink byte callbacks, and clean TCP half-close propagation.
pub async fn copy_bidirectional_adaptive<A, B, FUp, FDown>(
    client: &mut A,
    remote: &mut B,
    idle_timeout: Option<Duration>,
    on_up: FUp,
    on_down: FDown,
) -> io::Result<RelayStats>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
    FUp: FnMut(u64) + Unpin,
    FDown: FnMut(u64) + Unpin,
{
    let effective_idle = idle_timeout.filter(|d| !d.is_zero());
    let idle_sleep = effective_idle.map(|d| Box::pin(tokio::time::sleep(d)));

    BidirectionalAdaptiveFuture {
        client,
        remote,
        a_to_b: TransferState::Running(CopyBuffer::new()),
        b_to_a: TransferState::Running(CopyBuffer::new()),
        idle_timeout: effective_idle,
        idle_sleep,
        shrink_sleep: None,
        on_up,
        on_down,
    }
    .await
}

struct BidirectionalAdaptiveFuture<'a, A: ?Sized, B: ?Sized, FUp, FDown> {
    client: &'a mut A,
    remote: &'a mut B,
    a_to_b: TransferState,
    b_to_a: TransferState,
    idle_timeout: Option<Duration>,
    idle_sleep: Option<Pin<Box<Sleep>>>,
    shrink_sleep: Option<Pin<Box<Sleep>>>,
    on_up: FUp,
    on_down: FDown,
}

impl<A, B, FUp, FDown> BidirectionalAdaptiveFuture<'_, A, B, FUp, FDown>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
    FUp: FnMut(u64) + Unpin,
    FDown: FnMut(u64) + Unpin,
{
    fn earliest_shrink_deadline(&self) -> Option<Instant> {
        let d1 = match &self.a_to_b {
            TransferState::Running(cb) => cb.next_shrink_deadline(),
            TransferState::Done(_) => None,
        };
        let d2 = match &self.b_to_a {
            TransferState::Running(cb) => cb.next_shrink_deadline(),
            TransferState::Done(_) => None,
        };
        match (d1, d2) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn shrink_if_due(&mut self, now: Instant) {
        if let TransferState::Running(cb) = &mut self.a_to_b {
            cb.maybe_shrink_at(now);
        }
        if let TransferState::Running(cb) = &mut self.b_to_a {
            cb.maybe_shrink_at(now);
        }
    }
}

impl<A, B, FUp, FDown> Future for BidirectionalAdaptiveFuture<'_, A, B, FUp, FDown>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
    FUp: FnMut(u64) + Unpin,
    FDown: FnMut(u64) + Unpin,
{
    type Output = io::Result<RelayStats>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut made_progress = false;

        // 1. Poll client -> remote (uplink)
        if let TransferState::Running(cb) = &mut this.a_to_b {
            match cb.poll_copy(
                cx,
                Pin::new(&mut *this.client),
                Pin::new(&mut *this.remote),
                &mut made_progress,
                &mut this.on_up,
            ) {
                Poll::Ready(Ok(count)) => {
                    this.a_to_b = TransferState::Done(count);
                    made_progress = true;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {}
            }
        }

        // 2. Poll remote -> client (downlink)
        if let TransferState::Running(cb) = &mut this.b_to_a {
            match cb.poll_copy(
                cx,
                Pin::new(&mut *this.remote),
                Pin::new(&mut *this.client),
                &mut made_progress,
                &mut this.on_down,
            ) {
                Poll::Ready(Ok(count)) => {
                    this.b_to_a = TransferState::Done(count);
                    made_progress = true;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {}
            }
        }

        // 3. Check completion of both directions
        if let (TransferState::Done(up_bytes), TransferState::Done(down_bytes)) =
            (&this.a_to_b, &this.b_to_a)
        {
            return Poll::Ready(Ok(RelayStats {
                up_bytes: *up_bytes,
                down_bytes: *down_bytes,
            }));
        }

        // 4. Manage `tcp_timeout` idle deadline timer
        if let (Some(timeout), Some(sleep)) = (this.idle_timeout, &mut this.idle_sleep) {
            if made_progress {
                sleep.as_mut().reset(Instant::now() + timeout);
            }
            if sleep.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("tcp stream idle timeout after {timeout:?}"),
                )));
            }
        }

        // 5. Manage 30-second idle buffer shrink timer so quiescent keep-alive connections release memory promptly
        if let Some(deadline) = this.earliest_shrink_deadline() {
            let now = Instant::now();
            if now >= deadline {
                this.shrink_if_due(now);
            }
            if let Some(next_deadline) = this.earliest_shrink_deadline() {
                let timer = this
                    .shrink_sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(next_deadline)));
                timer.as_mut().reset(next_deadline);
                if timer.as_mut().poll(cx).is_ready() {
                    this.shrink_if_due(Instant::now());
                    this.shrink_sleep = None;
                }
            } else {
                this.shrink_sleep = None;
            }
        } else {
            this.shrink_sleep = None;
        }

        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn test_copy_bidirectional_adaptive_half_close_and_traffic_accounting() {
        let (mut client_peer, mut proxy_client_side) = tokio::io::duplex(32 * 1024);
        let (mut proxy_remote_side, mut remote_peer) = tokio::io::duplex(32 * 1024);

        let up_acc = Arc::new(AtomicU64::new(0));
        let down_acc = Arc::new(AtomicU64::new(0));
        let up_c = Arc::clone(&up_acc);
        let down_c = Arc::clone(&down_acc);

        let relay_task = tokio::spawn(async move {
            copy_bidirectional_adaptive(
                &mut proxy_client_side,
                &mut proxy_remote_side,
                Some(Duration::from_secs(5)),
                move |n| {
                    up_c.fetch_add(n, Ordering::SeqCst);
                },
                move |n| {
                    down_c.fetch_add(n, Ordering::SeqCst);
                },
            )
            .await
            .unwrap()
        });

        let up_payload = vec![0xAB; 50_000];
        let down_payload = vec![0xCD; 75_000];
        let up_expected = up_payload.clone();
        let down_expected = down_payload.clone();

        let client_task = tokio::spawn(async move {
            client_peer.write_all(&up_payload).await.unwrap();
            // Half-close write side while continuing to read full downlink response!
            client_peer.shutdown().await.unwrap();

            let mut resp = Vec::new();
            client_peer.read_to_end(&mut resp).await.unwrap();
            resp
        });

        let remote_task = tokio::spawn(async move {
            let mut req = Vec::new();
            remote_peer.read_to_end(&mut req).await.unwrap();
            remote_peer.write_all(&down_payload).await.unwrap();
            remote_peer.shutdown().await.unwrap();
            req
        });

        let (got_down, got_up, stats) = tokio::join!(client_task, remote_task, relay_task);
        assert_eq!(got_up.unwrap(), up_expected);
        assert_eq!(got_down.unwrap(), down_expected);
        let stats = stats.unwrap();
        assert_eq!(stats.up_bytes, 50_000);
        assert_eq!(stats.down_bytes, 75_000);
        assert_eq!(up_acc.load(Ordering::SeqCst), 50_000);
        assert_eq!(down_acc.load(Ordering::SeqCst), 75_000);
    }

    #[tokio::test]
    async fn test_copy_bidirectional_adaptive_enforces_idle_timeout() {
        let (_client_peer, mut proxy_client_side) = tokio::io::duplex(1024);
        let (_remote_peer, mut proxy_remote_side) = tokio::io::duplex(1024);

        let res = copy_bidirectional_adaptive(
            &mut proxy_client_side,
            &mut proxy_remote_side,
            Some(Duration::from_millis(60)),
            |_| {},
            |_| {},
        )
        .await;

        assert!(res.is_err());
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
