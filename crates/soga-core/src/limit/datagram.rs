use std::io;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use soga_proxy::{AsyncDatagram, BoxDatagram, BoxFuture, TargetAddr};

use super::layer::{BucketCascade, try_consume_datagram_cascade};
use super::stream::TrafficHook;

/// Non-blocking 3-tier GCRA UDP datagram shaper ():
/// - Admits datagrams immediately when all cascade tiers fit within the 1-second burst tolerance.
/// - Tail-drops out-of-profile datagrams without sleeping or blocking the underlying UDP socket.
pub struct DatagramLimiter {
    inner: BoxDatagram,
    send_buckets: BucketCascade,
    recv_buckets: BucketCascade,
    dropped_send_packets: AtomicU64,
    dropped_recv_packets: AtomicU64,
    on_traffic: Option<TrafficHook>,
}

impl DatagramLimiter {
    pub fn new(
        inner: BoxDatagram,
        send_buckets: BucketCascade,
        recv_buckets: BucketCascade,
        on_traffic: Option<TrafficHook>,
    ) -> Self {
        Self {
            inner,
            send_buckets,
            recv_buckets,
            dropped_send_packets: AtomicU64::new(0),
            dropped_recv_packets: AtomicU64::new(0),
            on_traffic,
        }
    }

    pub fn into_boxed(self) -> BoxDatagram {
        Box::new(self)
    }

    pub fn dropped_send_packets(&self) -> u64 {
        self.dropped_send_packets.load(Ordering::Relaxed)
    }

    pub fn dropped_recv_packets(&self) -> u64 {
        self.dropped_recv_packets.load(Ordering::Relaxed)
    }
}

impl AsyncDatagram for DatagramLimiter {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if !try_consume_datagram_cascade(&self.send_buckets, payload.len()) {
                self.dropped_send_packets.fetch_add(1, Ordering::Relaxed);
                // Tail-drop silently without failing the UDP session.
                return Ok(payload.len());
            }
            if let Some(ref hook) = self.on_traffic {
                hook(payload.len() as u64);
            }
            self.inner.send_to(payload, target).await
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            loop {
                let (pkt, addr) = self.inner.recv_from().await?;
                if try_consume_datagram_cascade(&self.recv_buckets, pkt.len()) {
                    if let Some(ref hook) = self.on_traffic {
                        hook(pkt.len() as u64);
                    }
                    return Ok((pkt, addr));
                }
                self.dropped_recv_packets.fetch_add(1, Ordering::Relaxed);
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limit::layer::{GcraBucket, build_bucket_cascade};
    use parking_lot::Mutex;
    use std::collections::VecDeque;
    use std::sync::Arc;

    struct MockDatagram {
        sent: Mutex<Vec<Vec<u8>>>,
        inbound: Mutex<VecDeque<(Bytes, TargetAddr)>>,
    }

    impl AsyncDatagram for MockDatagram {
        fn send_to<'a>(
            &'a self,
            payload: &'a [u8],
            _target: &'a TargetAddr,
        ) -> BoxFuture<'a, io::Result<usize>> {
            self.sent.lock().push(payload.to_vec());
            let len = payload.len();
            Box::pin(async move { Ok(len) })
        }

        fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
            let next = self.inbound.lock().pop_front();
            Box::pin(async move {
                next.ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "done"))
            })
        }
    }

    #[tokio::test]
    async fn test_datagram_limiter_tail_drops_without_blocking() {
        let target = TargetAddr::new("1.1.1.1", 53);
        let mock = Arc::new(MockDatagram {
            sent: Mutex::new(Vec::new()),
            inbound: Mutex::new(VecDeque::from([
                (Bytes::from(vec![1u8; 800]), target.clone()),
                (Bytes::from(vec![2u8; 500]), target.clone()), // exceeds 1000 B/s burst -> dropped!
                (Bytes::from(vec![3u8; 150]), target.clone()), // fits remaining 200 B burst -> passes!
            ])),
        });

        struct SharedMock(Arc<MockDatagram>);
        impl AsyncDatagram for SharedMock {
            fn send_to<'a>(
                &'a self,
                payload: &'a [u8],
                target: &'a TargetAddr,
            ) -> BoxFuture<'a, io::Result<usize>> {
                self.0.send_to(payload, target)
            }
            fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
                self.0.recv_from()
            }
        }

        let send_b = GcraBucket::new_arc(1_000, true);
        let recv_b = GcraBucket::new_arc(1_000, true);
        let limiter = DatagramLimiter::new(
            Box::new(SharedMock(Arc::clone(&mock))),
            build_bucket_cascade(None, Some(send_b), None),
            build_bucket_cascade(None, Some(recv_b), None),
            None,
        );

        // Send 700B (pass), 600B (tail-drop), 250B (pass)
        assert_eq!(limiter.send_to(&vec![0xAA; 700], &target).await.unwrap(), 700);
        assert_eq!(limiter.send_to(&vec![0xBB; 600], &target).await.unwrap(), 600);
        assert_eq!(limiter.send_to(&vec![0xCC; 250], &target).await.unwrap(), 250);
        assert_eq!(limiter.dropped_send_packets(), 1);
        assert_eq!(mock.sent.lock().len(), 2);

        // Recv: 800B passes, 500B is tail-dropped internally, 150B is returned next!
        let (p1, _) = limiter.recv_from().await.unwrap();
        assert_eq!(p1.len(), 800);
        let (p2, _) = limiter.recv_from().await.unwrap();
        assert_eq!(p2.len(), 150);
        assert_eq!(limiter.dropped_recv_packets(), 1);
    }
}
