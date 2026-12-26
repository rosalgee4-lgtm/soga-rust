use std::io;
use std::sync::Arc;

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
            }) as BoxDatagram)
        })
    }
}

struct FixedDatagram {
    fixed_target: TargetAddr,
    inner: BoxDatagram,
}

impl AsyncDatagram for FixedDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        self.inner.send_to(payload, &self.fixed_target)
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        self.inner.recv_from()
    }
}
