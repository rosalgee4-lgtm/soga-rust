use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::Result;
use bytes::BytesMut;
use tokio::io::AsyncWriteExt;

use super::{ProxyProtocolVersion, encode_proxy_protocol_v1, encode_proxy_protocol_v2};
use crate::chain::OutboundTransportLayer;
use crate::{BoxFuture, BoxStream, ConnectionMeta, TargetAddr};

/// Outbound HAProxy Proxy Protocol v1/v2 injector (, dispatch table).
///
/// Prepends the inbound client's `real_peer_addr` at the start of newly dialed upstream relay
/// connections so multi-hop `soga` cascades preserve end-user source IPs end-to-end.
#[derive(Clone, Copy, Debug)]
pub struct ProxyProtocolOutbound {
    pub version: ProxyProtocolVersion,
}

impl ProxyProtocolOutbound {
    pub const fn new(version: ProxyProtocolVersion) -> Self {
        Self { version }
    }
}

impl OutboundTransportLayer for ProxyProtocolOutbound {
    fn name(&self) -> &'static str {
        "proxy_protocol"
    }

    fn wrap_stream<'a>(
        &'a self,
        mut stream: BoxStream,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let src = meta.real_peer_addr;
            let dst = meta.local_addr.unwrap_or_else(|| {
                let fallback_ip = match target.host.as_ip() {
                    Some(ip) => ip,
                    None if src.is_ipv6() => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    None => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                };
                SocketAddr::new(fallback_ip, target.port)
            });

            let mut hdr = BytesMut::with_capacity(64);
            match self.version {
                ProxyProtocolVersion::V1 => encode_proxy_protocol_v1(src, dst, &mut hdr),
                ProxyProtocolVersion::V2 => {
                    encode_proxy_protocol_v2(src, dst, false, &[], &mut hdr)?;
                }
            }

            stream.write_all(&hdr).await?;
            Ok(stream)
        })
    }
}
