use anyhow::{Result, bail};
use bytes::Bytes;

use super::{ParseStatus, try_parse_proxy_header};
use crate::buffer::SlidingReadBuf;
use crate::prefixed::PrefixedStream;
use crate::{BoxFuture, BoxStream, ConnectionMeta, InboundTransportLayer};

/// Inbound HAProxy Proxy Protocol v1/v2 stream interceptor (, dispatch table).
///
/// Supports both strict mode (`force_proxy_protocol = true`, rejecting streams lacking a valid
/// PPv1/v2 header) and compatible auto-detect passthrough mode (`force_proxy_protocol = false`,
/// replaying non-PP traffic seamlessly via [`PrefixedStream`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct ProxyProtocolInbound {
    pub force_proxy_protocol: bool,
}

impl ProxyProtocolInbound {
    pub const fn new(force_proxy_protocol: bool) -> Self {
        Self {
            force_proxy_protocol,
        }
    }
}

impl InboundTransportLayer for ProxyProtocolInbound {
    fn name(&self) -> &'static str {
        "proxy_protocol"
    }

    fn upgrade<'a>(
        &'a self,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<(BoxStream, ConnectionMeta)>> {
        Box::pin(async move {
            let mut rbuf = SlidingReadBuf::with_capacity(256);

            loop {
                match try_parse_proxy_header(rbuf.as_slice())? {
                    ParseStatus::Complete { header, consumed } => {
                        if let Some(real_src) = header.source {
                            meta.real_peer_addr = real_src;
                        }
                        if let Some(orig_dst) = header.destination
                            && meta.local_addr.is_none()
                        {
                            meta.local_addr = Some(orig_dst);
                        }
                        rbuf.consume(consumed);
                        let leftover = rbuf.take_remaining();
                        let next_stream = PrefixedStream::boxed(leftover, stream);
                        return Ok((next_stream, meta));
                    }
                    ParseStatus::NotProxyProtocol => {
                        if self.force_proxy_protocol {
                            bail!("missing required proxy protocol header");
                        }
                        let replay = Bytes::copy_from_slice(rbuf.as_slice());
                        let next_stream = PrefixedStream::boxed(replay, stream);
                        return Ok((next_stream, meta));
                    }
                    ParseStatus::NeedMore(hint) => {
                        let n = rbuf.read_more(&mut stream, hint.max(64)).await?;
                        if n == 0 {
                            if self.force_proxy_protocol || !rbuf.is_empty() {
                                bail!("unexpected EOF while reading proxy protocol header");
                            }
                            return Ok((stream, meta));
                        }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::transport::proxy_protocol::encode_proxy_protocol_v1;

    #[tokio::test]
    async fn test_proxy_protocol_inbound_force_and_passthrough() {
        // 1. Valid PPv1 header updates `real_peer_addr` and preserves trailing payload
        let (mut cli, srv) = tokio::io::duplex(512);
        let mut wire = bytes::BytesMut::new();
        let real_client: std::net::SocketAddr = "198.51.100.88:40123".parse().unwrap();
        let lb_dest: std::net::SocketAddr = "203.0.113.5:443".parse().unwrap();
        encode_proxy_protocol_v1(real_client, lb_dest, &mut wire);
        wire.extend_from_slice(b"inner-vless-handshake");
        cli.write_all(&wire).await.unwrap();

        let layer = ProxyProtocolInbound::new(true);
        let init_meta = ConnectionMeta::new("10.0.0.1:33333".parse().unwrap(), "tcp");
        let (mut upgraded, out_meta) = layer.upgrade(Box::new(srv), init_meta).await.unwrap();
        assert_eq!(out_meta.real_peer_addr, real_client);

        let mut body = [0u8; 21];
        upgraded.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"inner-vless-handshake");

        // 2. Non-PP traffic passes through untouched when `force_proxy_protocol = false`
        let (mut cli2, srv2) = tokio::io::duplex(512);
        cli2.write_all(b"\x16\x03\x01\x00\x05hello").await.unwrap();
        let compat_layer = ProxyProtocolInbound::new(false);
        let meta2 = ConnectionMeta::new("10.0.0.2:44444".parse().unwrap(), "tcp");
        let (mut up2, out_meta2) = compat_layer.upgrade(Box::new(srv2), meta2).await.unwrap();
        assert_eq!(
            out_meta2.real_peer_addr,
            "10.0.0.2:44444".parse::<std::net::SocketAddr>().unwrap()
        );
        let mut raw_tls = [0u8; 10];
        up2.read_exact(&mut raw_tls).await.unwrap();
        assert_eq!(&raw_tls, b"\x16\x03\x01\x00\x05hello");
    }
}
