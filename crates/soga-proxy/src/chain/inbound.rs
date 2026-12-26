use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use parking_lot::Mutex;

use crate::drain::DrainStream;
use crate::{
    BoxStream, ConnectionMeta, InboundOutcome, InboundProtocolHandler, InboundTransportLayer,
    InboundUpgrade, ProxyUser,
};

/// Hard global inbound handshake deadline (`60s` monotonic clock)
/// protecting transport upgrades + multi-user trial decryption + anti-probing drain against Slowloris exhaustion.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// Error carrier allowing an [`InboundProtocolHandler`] to signal authentication failure
/// while returning ownership of the live `BoxStream` so [`InboundChain`] automatically drives
/// [`crate::drain::drain_until_eof`] within the remaining 60-second handshake deadline.
pub struct AuthFailedWithStream {
    stream: Mutex<Option<BoxStream>>,
    reason: String,
}

impl AuthFailedWithStream {
    pub fn new(stream: BoxStream, reason: impl Into<String>) -> Self {
        Self {
            stream: Mutex::new(Some(stream)),
            reason: reason.into(),
        }
    }

    pub fn into_anyhow(stream: BoxStream, reason: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self::new(stream, reason))
    }

    pub fn take_stream(&self) -> Option<BoxStream> {
        self.stream.lock().take()
    }

    #[inline]
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl fmt::Debug for AuthFailedWithStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthFailedWithStream")
            .field("reason", &self.reason)
            .finish()
    }
}

impl fmt::Display for AuthFailedWithStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "authentication failed: {}", self.reason)
    }
}

impl std::error::Error for AuthFailedWithStream {}

/// Composable inbound onion pipeline (, dispatch table).
///
/// Sequentially upgrades an incoming `BoxStream` through all configured [`InboundTransportLayer`]s
/// (e.g., `ProxyProtocol -> TLS+ECH / REALITY -> WS / H2 / HTTP / gRPC / XHTTP / Obfs / Tunnel`),
/// dispatches to the terminal [`InboundProtocolHandler`], enforces a hard `60s` total handshake
/// deadline, and automatically runs [`crate::drain::drain_until_eof`] on authentication failure.
pub struct InboundChain {
    transports: Vec<Arc<dyn InboundTransportLayer>>,
    protocol: Arc<dyn InboundProtocolHandler>,
    handshake_timeout: Duration,
}

impl fmt::Debug for InboundChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let layer_names: Vec<&'static str> = self.transports.iter().map(|t| t.name()).collect();
        f.debug_struct("InboundChain")
            .field("transports", &layer_names)
            .field("protocol", &self.protocol.protocol_name())
            .field("handshake_timeout", &self.handshake_timeout)
            .finish()
    }
}

impl InboundChain {
    pub fn new(
        transports: Vec<Arc<dyn InboundTransportLayer>>,
        protocol: Arc<dyn InboundProtocolHandler>,
    ) -> Self {
        Self {
            transports,
            protocol,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }

    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    #[inline]
    pub fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    #[inline]
    pub fn transports(&self) -> &[Arc<dyn InboundTransportLayer>] {
        &self.transports
    }

    #[inline]
    pub fn protocol(&self) -> &Arc<dyn InboundProtocolHandler> {
        &self.protocol
    }

    /// Propagates user-table updates to the terminal protocol handler.
    pub fn update_users(&self, users: &[ProxyUser]) {
        self.protocol.update_users(users);
    }

    /// Drives the entire transport-upgrade + protocol-authentication pipeline under a single
    /// monotonic `60s` deadline.
    pub async fn accept(&self, stream: BoxStream, meta: ConnectionMeta) -> Result<InboundOutcome> {
        tokio::time::timeout(self.handshake_timeout, self.accept_inner(stream, meta))
            .await
            .map_err(|_| {
                anyhow!(
                    "inbound handshake timed out after {:?} ({})",
                    self.handshake_timeout,
                    self.protocol.protocol_name()
                )
            })?
    }

    pub fn accept_boxed(
        self: Arc<Self>,
        stream: BoxStream,
        meta: ConnectionMeta,
    ) -> crate::BoxFuture<'static, Result<InboundOutcome>> {
        Box::pin(async move { self.accept(stream, meta).await })
    }

    async fn accept_inner(
        &self,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
    ) -> Result<InboundOutcome> {
        for (idx, layer) in self.transports.iter().enumerate() {
            let upgraded = match layer.upgrade_outcome(stream, meta).await {
                Ok(u) => u,
                Err(err) => {
                    if err
                        .downcast_ref::<crate::transport::reality::inbound::RealityMirroredError>()
                        .is_some()
                    {
                        return Ok(InboundOutcome::Drained);
                    }
                    return Err(err);
                }
            };
            match upgraded {
                InboundUpgrade::Single(next_stream, next_meta) => {
                    stream = next_stream;
                    meta = next_meta;
                }
                InboundUpgrade::Multiplexed(mut rx) => {
                    let rem_layers: Vec<Arc<dyn InboundTransportLayer>> =
                        self.transports[idx + 1..].to_vec();
                    let sub_chain = Arc::new(
                        InboundChain::new(rem_layers, Arc::clone(&self.protocol))
                            .with_handshake_timeout(self.handshake_timeout),
                    );
                    let (out_tx, out_rx) = tokio::sync::mpsc::channel::<InboundOutcome>(128);
                    tokio::spawn(async move {
                        while let Some((sub_s, sub_m)) = rx.recv().await {
                            let sc = Arc::clone(&sub_chain);
                            let tx = out_tx.clone();
                            tokio::spawn(async move {
                                if let Ok(outcome) = sc.accept_boxed(sub_s, sub_m).await {
                                    let _ = tx.send(outcome).await;
                                }
                            });
                        }
                    });
                    return Ok(InboundOutcome::MultiplexedSessions { sessions: out_rx });
                }
            }
        }

        let peer = meta.real_peer_addr;
        match self.protocol.handle_stream(stream, meta).await {
            Ok(outcome) => Ok(outcome),
            Err(err) => {
                if let Some(auth_err) = err.downcast_ref::<AuthFailedWithStream>()
                    && let Some(failed_stream) = auth_err.take_stream()
                {
                    tracing::error!(
                        protocol = self.protocol.protocol_name(),
                        peer = %peer,
                        reason = auth_err.reason(),
                        "authentication failed, draining stream until client EOF"
                    );
                    let mut drain_stream = DrainStream::new(failed_stream);
                    let _ = drain_stream.run_to_eof().await;
                    return Ok(InboundOutcome::Drained);
                }
                Err(err)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;
    use crate::BoxFuture;

    struct RejectingProtocol;

    impl InboundProtocolHandler for RejectingProtocol {
        fn protocol_name(&self) -> &'static str {
            "mock-reject"
        }

        fn handle_stream<'a>(
            &'a self,
            stream: BoxStream,
            _meta: ConnectionMeta,
        ) -> BoxFuture<'a, Result<InboundOutcome>> {
            Box::pin(async move {
                Err(AuthFailedWithStream::into_anyhow(stream, "bad password"))
            })
        }

        fn update_users(&self, _users: &[ProxyUser]) {}
    }

    #[tokio::test]
    async fn test_inbound_chain_drains_on_auth_failure_and_enforces_timeout() {
        let chain = InboundChain::new(Vec::new(), Arc::new(RejectingProtocol))
            .with_handshake_timeout(Duration::from_millis(150));

        // Case 1: Client sends garbage then FIN -> returns InboundOutcome::Drained cleanly
        let (mut cli1, srv1) = tokio::io::duplex(256);
        let meta = ConnectionMeta::new("198.51.100.1:54321".parse().unwrap(), "tcp");
        let t1 = tokio::spawn({
            let chain = Arc::new(chain);
            let c1 = Arc::clone(&chain);
            let meta2 = meta.clone();
            async move {
                let res = c1.accept(Box::new(srv1), meta).await.unwrap();
                assert!(matches!(res, InboundOutcome::Drained));

                // Case 2: Slowloris attacker never sends FIN -> bounded by handshake_timeout!
                let (_cli2_hold, srv2) = tokio::io::duplex(256);
                let timeout_res = c1.accept(Box::new(srv2), meta2).await;
                assert!(timeout_res.is_err());
            }
        });

        cli1.write_all(b"random-probing-bytes").await.unwrap();
        cli1.shutdown().await.unwrap();
        t1.await.unwrap();
    }
}
