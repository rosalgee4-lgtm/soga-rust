use std::future::Future;
use std::hash::Hash;
use std::sync::Arc;

use anyhow::{Result, anyhow};
use dashmap::DashMap;
use tokio::sync::watch;

#[derive(Clone)]
enum SlotState<V> {
    Pending,
    Ready(V),
    Failed(Arc<String>),
    Cancelled,
}

struct InFlightSlot<V> {
    tx: watch::Sender<SlotState<V>>,
    rx: watch::Receiver<SlotState<V>>,
}

struct LeaderGuard<'a, K: Eq + Hash + Clone, V: Clone> {
    map: &'a DashMap<K, Arc<InFlightSlot<V>>>,
    key: K,
    slot: Arc<InFlightSlot<V>>,
    completed: bool,
}

impl<K: Eq + Hash + Clone, V: Clone> Drop for LeaderGuard<'_, K, V> {
    fn drop(&mut self) {
        self.map
            .remove_if(&self.key, |_, existing| Arc::ptr_eq(existing, &self.slot));
        if !self.completed {
            let _ = self.slot.tx.send(SlotState::Cancelled);
        }
    }
}

/// Asynchronous `SingleFlight` request coalescer.
///
/// Deduplicates concurrent asynchronous computations for identical keys `K` so only a single
/// upstream operation runs at a time, broadcasting the result `V` to all waiting tasks.
/// If the leader task is cancelled or panics, waiting followers automatically elect a new leader
/// instead of hanging indefinitely.
pub struct SingleFlight<K, V> {
    in_flight: DashMap<K, Arc<InFlightSlot<V>>>,
}

impl<K, V> std::fmt::Debug for SingleFlight<K, V>
where
    K: Eq + Hash,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleFlight")
            .field("in_flight_count", &self.in_flight.len())
            .finish()
    }
}

impl<K, V> Default for SingleFlight<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> SingleFlight<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    pub fn new() -> Self {
        Self {
            in_flight: DashMap::new(),
        }
    }

    #[inline]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    /// Coalesces concurrent fallible operations keyed by `key`.
    pub async fn work<F, Fut>(&self, key: K, mut make_fut: F) -> Result<V>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<V>>,
    {
        loop {
            let follower_rx = {
                use dashmap::mapref::entry::Entry;
                match self.in_flight.entry(key.clone()) {
                    Entry::Occupied(occ) => Some(occ.get().rx.clone()),
                    Entry::Vacant(vac) => {
                        let (tx, rx) = watch::channel(SlotState::Pending);
                        let slot = Arc::new(InFlightSlot { tx, rx });
                        vac.insert(Arc::clone(&slot));
                        drop(slot);
                        None
                    }
                }
            };

            if let Some(mut rx) = follower_rx {
                loop {
                    let current = rx.borrow_and_update().clone();
                    match current {
                        SlotState::Pending => {
                            if rx.changed().await.is_err() {
                                // Leader dropped without sending final state; retry election.
                                break;
                            }
                        }
                        SlotState::Ready(val) => return Ok(val),
                        SlotState::Failed(msg) => return Err(anyhow!("{}", msg)),
                        SlotState::Cancelled => break,
                    }
                }
                continue;
            }

            // We won leader election; look up our slot and guard it with RAII cleanup.
            let Some(slot_ref) = self.in_flight.get(&key) else {
                continue;
            };
            let slot = Arc::clone(slot_ref.value());
            drop(slot_ref);

            let mut guard = LeaderGuard {
                map: &self.in_flight,
                key: key.clone(),
                slot: Arc::clone(&slot),
                completed: false,
            };

            let res = make_fut().await;
            guard.completed = true;
            // Remove from map before notifying followers so subsequent post-completion callers start fresh if uncached.
            self.in_flight
                .remove_if(&key, |_, existing| Arc::ptr_eq(existing, &slot));

            match res {
                Ok(val) => {
                    let _ = slot.tx.send(SlotState::Ready(val.clone()));
                    return Ok(val);
                }
                Err(err) => {
                    let msg = Arc::new(err.to_string());
                    let _ = slot.tx.send(SlotState::Failed(msg));
                    return Err(err);
                }
            }
        }
    }

    /// Coalesces concurrent infallible operations keyed by `key`.
    pub async fn work_infallible<F, Fut>(&self, key: K, mut make_fut: F) -> V
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = V>,
    {
        self.work(key, || {
            let fut = make_fut();
            async move { Ok(fut.await) }
        })
        .await
        .expect("infallible SingleFlight computation cannot fail")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use anyhow::bail;

    use super::*;

    #[tokio::test]
    async fn test_single_flight_coalesces_concurrent_requests() {
        let sf = Arc::new(SingleFlight::<String, Vec<u8>>::new());
        let executions = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::with_capacity(48);
        for _ in 0..48 {
            let sf_c = Arc::clone(&sf);
            let exec_c = Arc::clone(&executions);
            handles.push(tokio::spawn(async move {
                sf_c.work("api.example.com".to_string(), || {
                    let exec_inner = Arc::clone(&exec_c);
                    async move {
                        exec_inner.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(40)).await;
                        Ok(vec![93, 184, 216, 34])
                    }
                })
                .await
                .unwrap()
            }));
        }

        for h in handles {
            let out = h.await.unwrap();
            assert_eq!(out, vec![93, 184, 216, 34]);
        }
        assert_eq!(executions.load(Ordering::SeqCst), 1);
        assert_eq!(sf.in_flight_count(), 0);
    }

    #[tokio::test]
    async fn test_single_flight_error_propagation_and_leader_cancel_recovery() {
        let sf = Arc::new(SingleFlight::<u32, u64>::new());
        let err_calls = Arc::new(AtomicUsize::new(0));

        let (r1, r2) = tokio::join!(
            sf.work(7, || {
                let c = Arc::clone(&err_calls);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    bail!("upstream dns timeout")
                }
            }),
            sf.work(7, || {
                let c = Arc::clone(&err_calls);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(999)
                }
            }),
        );
        assert!(r1.is_err());
        assert!(r2.is_err());
        assert!(r2.unwrap_err().to_string().contains("upstream dns timeout"));
        assert_eq!(err_calls.load(Ordering::SeqCst), 1);

        // Leader cancellation recovery: abort leader mid-flight, follower must cleanly take over!
        let sf2 = Arc::new(SingleFlight::<u32, u64>::new());
        let sf_leader = Arc::clone(&sf2);
        let leader = tokio::spawn(async move {
            let _ = sf_leader
                .work(99, || async {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Ok(1)
                })
                .await;
        });

        tokio::time::sleep(Duration::from_millis(15)).await;
        assert_eq!(sf2.in_flight_count(), 1);

        let sf_follower = Arc::clone(&sf2);
        let follower = tokio::spawn(async move {
            sf_follower
                .work(99, || async { Ok(4242) })
                .await
                .unwrap()
        });

        tokio::time::sleep(Duration::from_millis(10)).await;
        leader.abort();

        let val = tokio::time::timeout(Duration::from_secs(2), follower)
            .await
            .expect("follower must recover when leader aborts")
            .unwrap();
        assert_eq!(val, 4242);
        assert_eq!(sf2.in_flight_count(), 0);
    }
}
