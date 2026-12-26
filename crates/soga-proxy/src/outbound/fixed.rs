use std::io;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use bytes::Bytes;

use crate::{
    AsyncDatagram, BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, OutboundConnector, TargetAddr,
};

/// Fixed-destination outbound adapter (, dispatch table).
///
/// Unconditionally rewrites every outbound stream or datagram destination to `fixed_target`
/// (used for transparent HTTP/Web fallback targets and static port-forwarding relays).
#[derive(Clone)]
pub struct FixedOutbound {
    fixed_target: TargetAddr,
    inner: Arc<dyn OutboundConnector>,
}

impl std::fmt::Debug for FixedOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FixedOutbound")
            .field("fixed_target", &self.fixed_target)
            .field("inner", &self.inner.protocol_name())
            .finish()
    }
}

impl FixedOutbound {
    pub fn new(fixed_target: TargetAddr, inner: Arc<dyn OutboundConnector>) -> Self {
        Self {
            fixed_target,
            inner,
        }
    }

    #[inline]
    pub fn fixed_target(&self) -> &TargetAddr {
        &self.fixed_target
    }
}

impl OutboundConnector for FixedOutbound {
    fn protocol_name(&self) -> &'static str {
        "fixed"
    }

    fn connect_stream<'a>(
        &'a self,
        _target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        self.inner.connect_stream(&self.fixed_target, meta)
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            let dgram = self.inner.connect_datagram(meta).await?;
            Ok(Box::new(FixedDatagram {
                fixed_target: self.fixed_target.clone(),
                inner: dgram,
                last_orig_target: Mutex::new(None),
            }) as BoxDatagram)
        })
    }
}

struct FixedDatagram {
    fixed_target: TargetAddr,
    inner: BoxDatagram,
    last_orig_target: Mutex<Option<TargetAddr>>,
}

impl AsyncDatagram for FixedDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        *self
            .last_orig_target
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(target.clone());
        self.inner.send_to(payload, &self.fixed_target)
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let (bytes, recv_src) = self.inner.recv_from().await?;
            let restored = self
                .last_orig_target
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .unwrap_or(recv_src);
            Ok((bytes, restored))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::udp::{DirectUdpDatagram, UdpSocketOptions};
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn test_fixed_datagram_restores_original_target_on_recv_from() {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (n, peer) = srv.recv_from(&mut buf).await.unwrap();
            srv.send_to(&buf[..n], peer).await.unwrap();
        });

        struct MockConnector;
        impl OutboundConnector for MockConnector {
            fn protocol_name(&self) -> &'static str {
                "mock"
            }
            fn connect_stream<'a>(
                &'a self,
                _target: &'a TargetAddr,
                _meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, Result<BoxStream>> {
                Box::pin(async { anyhow::bail!("unused") })
            }
            fn connect_datagram<'a>(
                &'a self,
                _meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, Result<BoxDatagram>> {
                Box::pin(async {
                    Ok(
                        Box::new(DirectUdpDatagram::bind(&UdpSocketOptions::client_default())?)
                            as BoxDatagram,
                    )
                })
            }
        }

        let fixed = FixedOutbound::new(TargetAddr::from(srv_addr), Arc::new(MockConnector));
        let meta = ConnectionMeta::new("127.0.0.1:51000".parse().unwrap(), "udp");
        let dgram = fixed.connect_datagram(&meta).await.unwrap();

        let orig = TargetAddr::new("8.8.8.8", 53);
        dgram.send_to(b"dns-query", &orig).await.unwrap();
        let (reply, src) = dgram.recv_from().await.unwrap();
        assert_eq!(reply.as_ref(), b"dns-query");
        assert_eq!(src, orig);
        srv_task.await.unwrap();
    }
}
