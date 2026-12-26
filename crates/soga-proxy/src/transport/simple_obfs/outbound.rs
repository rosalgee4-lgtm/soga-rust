use anyhow::Result;

use super::SimpleObfsMode;
use super::http::ObfsHttpClientStream;
use super::tls::ObfsTlsStream;
use crate::chain::OutboundTransportLayer;
use crate::{BoxFuture, BoxStream, ConnectionMeta, TargetAddr};

/// Configuration for [`SimpleObfsOutbound`].
#[derive(Clone, Debug)]
pub struct SimpleObfsOutboundConfig {
    pub mode: SimpleObfsMode,
    pub host: String,
    pub path: String,
}

impl SimpleObfsOutboundConfig {
    pub fn new(mode: SimpleObfsMode, host: impl Into<String>) -> Self {
        Self {
            mode,
            host: host.into(),
            path: "/".to_string(),
        }
    }
}

/// Outbound Shadowsocks SIP003 `simple-obfs` (`obfs=http` & `obfs=tls`) transport layer.
#[derive(Clone, Debug)]
pub struct SimpleObfsOutbound {
    config: SimpleObfsOutboundConfig,
}

impl SimpleObfsOutbound {
    pub fn new(config: SimpleObfsOutboundConfig) -> Self {
        Self { config }
    }
}

impl OutboundTransportLayer for SimpleObfsOutbound {
    fn name(&self) -> &'static str {
        "simple_obfs"
    }

    fn wrap_stream<'a>(
        &'a self,
        stream: BoxStream,
        target: &'a TargetAddr,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let host = if !self.config.host.is_empty() {
                self.config.host.clone()
            } else {
                target.host.host_str()
            };

            match self.config.mode {
                SimpleObfsMode::Http => Ok(Box::new(ObfsHttpClientStream::new(
                    stream,
                    host,
                    self.config.path.clone(),
                )) as BoxStream),
                SimpleObfsMode::Tls => {
                    Ok(Box::new(ObfsTlsStream::new_client(stream, host)) as BoxStream)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::transport::simple_obfs::{SimpleObfsInbound, SimpleObfsInboundConfig};
    use crate::InboundTransportLayer;

    #[tokio::test]
    async fn test_simple_obfs_http_and_tls_roundtrip() {
        for mode in [SimpleObfsMode::Http, SimpleObfsMode::Tls] {
            let (c_raw, s_raw) = tokio::io::duplex(32 * 1024);
            let inbound = SimpleObfsInbound::new(SimpleObfsInboundConfig {
                mode,
                host: Some("cloudfront.net".to_string()),
                path: None,
                compatible: false,
            });
            let outbound =
                SimpleObfsOutbound::new(SimpleObfsOutboundConfig::new(mode, "cloudfront.net"));

            let target = TargetAddr::new("cloudfront.net", 443);
            let meta = ConnectionMeta::new("127.0.0.1:12345".parse().unwrap(), "tcp");

            let mut cli = outbound
                .wrap_stream(Box::new(c_raw), &target, &meta)
                .await
                .unwrap();

            let srv_task = tokio::spawn(async move {
                let (mut srv, srv_meta) = inbound.upgrade(Box::new(s_raw), meta).await.unwrap();
                if mode == SimpleObfsMode::Tls {
                    assert_eq!(srv_meta.sni.as_deref(), Some("cloudfront.net"));
                }
                let mut head = [0u8; 18];
                srv.read_exact(&mut head).await.unwrap();
                assert_eq!(&head, b"ss-salt-and-header");
                let mut next = [0u8; 12];
                srv.read_exact(&mut next).await.unwrap();
                assert_eq!(&next, b"-stream-body");
                srv.write_all(b"ss-encrypted-response").await.unwrap();
                srv.flush().await.unwrap();
            });

            cli.write_all(b"ss-salt-and-header").await.unwrap();
            cli.flush().await.unwrap();
            cli.write_all(b"-stream-body").await.unwrap();
            cli.flush().await.unwrap();

            let mut resp = [0u8; 21];
            cli.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"ss-encrypted-response");
            srv_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_simple_obfs_first_packet_deferred_coalescing_no_premature_header() {
        use std::io;
        use std::pin::Pin;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        struct CountingIo<S> {
            inner: S,
            writes: Arc<AtomicUsize>,
        }

        impl<S: AsyncRead + Unpin> AsyncRead for CountingIo<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for CountingIo<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.writes.fetch_add(1, Ordering::SeqCst);
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        for mode in [SimpleObfsMode::Http, SimpleObfsMode::Tls] {
            let (c_raw, s_raw) = tokio::io::duplex(32 * 1024);
            let cli_writes = Arc::new(AtomicUsize::new(0));
            let srv_writes = Arc::new(AtomicUsize::new(0));

            let inbound = SimpleObfsInbound::new(SimpleObfsInboundConfig::new(mode));
            let outbound =
                SimpleObfsOutbound::new(SimpleObfsOutboundConfig::new(mode, "example.org"));

            let target = TargetAddr::new("example.org", 443);
            let mut meta = ConnectionMeta::new("127.0.0.1:23456".parse().unwrap(), "tcp");
            meta.set_vision_direct(crate::transport::tls::VisionDirectControl::new());

            let mut cli = outbound
                .wrap_stream(
                    Box::new(CountingIo {
                        inner: c_raw,
                        writes: Arc::clone(&cli_writes),
                    }),
                    &target,
                    &meta,
                )
                .await
                .unwrap();

            // Zero premature header writes upon wrap_stream, empty write, or flush!
            assert_eq!(cli_writes.load(Ordering::SeqCst), 0);
            assert_eq!(cli.write(&[]).await.unwrap(), 0);
            cli.flush().await.unwrap();
            assert_eq!(cli_writes.load(Ordering::SeqCst), 0);

            let srv_writes_c = Arc::clone(&srv_writes);
            let srv_task = tokio::spawn(async move {
                let (mut srv, srv_meta) = inbound
                    .upgrade(
                        Box::new(CountingIo {
                            inner: s_raw,
                            writes: srv_writes_c,
                        }),
                        meta,
                    )
                    .await
                    .unwrap();
                assert!(!srv_meta.supports_vision_direct);
                assert!(srv_meta.vision_direct_control.is_none());

                let mut got = [0u8; 13];
                srv.read_exact(&mut got).await.unwrap();
                assert_eq!(&got, b"first-payload");

                srv.write_all(b"server-answer").await.unwrap();
                srv.flush().await.unwrap();
            });

            // Client's first real write emits obfs header + payload in ONE single underlying write!
            cli.write_all(b"first-payload").await.unwrap();
            cli.flush().await.unwrap();
            assert_eq!(cli_writes.load(Ordering::SeqCst), 1);

            let mut reply = [0u8; 13];
            cli.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"server-answer");
            srv_task.await.unwrap();

            // Server's DeferredWriteStream coalesced server obfs header + first reply into ONE write!
            assert_eq!(srv_writes.load(Ordering::SeqCst), 1);
        }
    }
}
