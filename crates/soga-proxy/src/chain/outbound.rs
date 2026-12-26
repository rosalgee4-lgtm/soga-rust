use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};

use crate::transport::tls::VisionDirectControl;
use crate::{BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, OutboundConnector, TargetAddr};

/// Default outbound transport + protocol upgrade handshake timeout (`15s` monotonic clock),
/// preventing silent upstream blackholes after TCP `SYN/ACK` from holding connection slots indefinitely.
pub const DEFAULT_OUTBOUND_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Pluggable outbound stream transport / obfuscation layer.
///
/// Stacked above a base [`OutboundConnector`] (such as `Dialer` or `DirectOutbound`)
/// in wire order: e.g., `[ProxyProtocol, TLS / REALITY, WS / H2 / HTTP / gRPC / XHTTP / Obfs]`,
/// followed optionally by an outbound proxy protocol handshaker.
pub trait OutboundTransportLayer: Send + Sync {
    fn name(&self) -> &'static str;

    fn wrap_stream<'a>(
        &'a self,
        stream: BoxStream,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>>;

    fn wrap_stream_with_vision<'a>(
        &'a self,
        stream: BoxStream,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<(BoxStream, Option<Arc<VisionDirectControl>>)>> {
        Box::pin(async move {
            let s = self.wrap_stream(stream, target, meta).await?;
            Ok((s, None))
        })
    }
}

/// Composable outbound onion pipeline ( TCP / UDP).
///
/// Evaluates the base dialer (or fails with `"outbound has no lower layer"` if constructed empty),
/// upgrades the connected stream through all configured [`OutboundTransportLayer`]s, and optionally
/// delegates final proxy protocol framing to an upper protocol layer.
pub struct OutboundChain {
    name: &'static str,
    base: Option<Arc<dyn OutboundConnector>>,
    transports: Vec<Arc<dyn OutboundTransportLayer>>,
    server_target: Option<TargetAddr>,
    handshake_timeout: Duration,
}

impl fmt::Debug for OutboundChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let layer_names: Vec<&'static str> = self.transports.iter().map(|t| t.name()).collect();
        f.debug_struct("OutboundChain")
            .field("name", &self.name)
            .field("has_base", &self.base.is_some())
            .field("transports", &layer_names)
            .field("server_target", &self.server_target)
            .field("handshake_timeout", &self.handshake_timeout)
            .finish()
    }
}

impl OutboundChain {
    /// Creates an outbound chain dialing `base` and wrapping connections with `transports`.
    pub fn new(
        base: Arc<dyn OutboundConnector>,
        transports: Vec<Arc<dyn OutboundTransportLayer>>,
    ) -> Self {
        Self {
            name: base.protocol_name(),
            base: Some(base),
            transports,
            server_target: None,
            handshake_timeout: DEFAULT_OUTBOUND_HANDSHAKE_TIMEOUT,
        }
    }

    /// Creates an empty chain (yielding `"outbound has no lower layer"` on dial if no base is attached).
    pub fn empty() -> Self {
        Self {
            name: "empty",
            base: None,
            transports: Vec::new(),
            server_target: None,
            handshake_timeout: DEFAULT_OUTBOUND_HANDSHAKE_TIMEOUT,
        }
    }

    /// Configures the post-TCP transport + protocol upgrade handshake deadline.
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    #[inline]
    pub fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    /// Pins the underlying transport connection destination to an upstream proxy `server_target`
    /// while passing the end-user's `target` to upper protocol/transport layers.
    pub fn with_server_target(mut self, server_target: TargetAddr) -> Self {
        self.server_target = Some(server_target);
        self
    }

    pub fn with_name(mut self, name: &'static str) -> Self {
        self.name = name;
        self
    }

    pub fn push_transport(&mut self, layer: Arc<dyn OutboundTransportLayer>) {
        self.transports.push(layer);
    }

    #[inline]
    pub fn transports(&self) -> &[Arc<dyn OutboundTransportLayer>] {
        &self.transports
    }
}

impl OutboundConnector for OutboundChain {
    fn protocol_name(&self) -> &'static str {
        self.name
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let (s, _) = self.connect_stream_with_vision(target, meta).await?;
            Ok(s)
        })
    }

    fn connect_stream_with_vision<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<(BoxStream, Option<Arc<VisionDirectControl>>)>> {
        Box::pin(async move {
            let Some(base) = &self.base else {
                bail!("outbound has no lower layer");
            };
            let dial_target = self.server_target.as_ref().unwrap_or(target);
            let (mut stream, mut vision_ctrl) =
                base.connect_stream_with_vision(dial_target, meta).await?;
            if self.transports.is_empty() {
                return Ok((stream, vision_ctrl));
            }
            tokio::time::timeout(self.handshake_timeout, async {
                for layer in &self.transports {
                    let (next_s, next_ctrl) =
                        layer.wrap_stream_with_vision(stream, target, meta).await?;
                    stream = next_s;
                    vision_ctrl = next_ctrl;
                }
                Ok::<_, anyhow::Error>((stream, vision_ctrl))
            })
            .await
            .map_err(|_| {
                anyhow!(
                    "outbound handshake timed out after {:?} ({})",
                    self.handshake_timeout,
                    self.name
                )
            })?
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            let Some(base) = &self.base else {
                bail!("outbound has no lower layer");
            };
            base.connect_datagram(meta).await
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;

    struct ImmediateBaseConnector;

    impl OutboundConnector for ImmediateBaseConnector {
        fn protocol_name(&self) -> &'static str {
            "mock-tcp"
        }

        fn connect_stream<'a>(
            &'a self,
            _target: &'a TargetAddr,
            _meta: &'a ConnectionMeta,
        ) -> BoxFuture<'a, Result<BoxStream>> {
            Box::pin(async move {
                let (cli, _srv_blackhole) = tokio::io::duplex(256);
                // Keep `_srv_blackhole` alive in a stalled background task that never answers
                tokio::spawn(async move {
                    let _hold = _srv_blackhole;
                    tokio::time::sleep(Duration::from_secs(60)).await;
                });
                Ok(Box::new(cli) as BoxStream)
            })
        }

        fn connect_datagram<'a>(
            &'a self,
            _meta: &'a ConnectionMeta,
        ) -> BoxFuture<'a, Result<BoxDatagram>> {
            Box::pin(async move { bail!("datagram unused in test") })
        }
    }

    struct StalledHandshakeLayer;

    impl OutboundTransportLayer for StalledHandshakeLayer {
        fn name(&self) -> &'static str {
            "stalled-upgrade"
        }

        fn wrap_stream<'a>(
            &'a self,
            mut stream: BoxStream,
            _target: &'a TargetAddr,
            _meta: &'a ConnectionMeta,
        ) -> BoxFuture<'a, Result<BoxStream>> {
            Box::pin(async move {
                let mut buf = [0u8; 16];
                let _ = stream.read_exact(&mut buf).await?;
                Ok(stream)
            })
        }
    }

    #[tokio::test]
    async fn test_outbound_chain_enforces_post_connect_handshake_timeout() {
        let chain = OutboundChain::new(
            Arc::new(ImmediateBaseConnector),
            vec![Arc::new(StalledHandshakeLayer)],
        )
        .with_name("vless-blackhole")
        .with_handshake_timeout(Duration::from_millis(80));

        assert_eq!(chain.handshake_timeout(), Duration::from_millis(80));

        let target = TargetAddr::new("blackhole.example.com", 443);
        let meta = ConnectionMeta::new("127.0.0.1:50000".parse().unwrap(), "tcp");

        let err = tokio::time::timeout(
            Duration::from_secs(2),
            chain.connect_stream(&target, &meta),
        )
        .await
        .expect("OutboundChain must abort within its configured handshake timeout")
        .err()
        .expect("expected handshake timeout error");
        assert!(
            err.to_string().contains("outbound handshake timed out"),
            "unexpected error: {err}"
        );
    }
}
