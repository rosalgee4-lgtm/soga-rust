pub mod outbound;
pub mod stream;

use std::net::SocketAddr;

use anyhow::{Result, anyhow, bail};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Response, StatusCode};
use tokio::sync::mpsc;

pub use outbound::{GrpcOutbound, GrpcOutboundConfig};
pub use stream::{GrpcStream, decode_grpc_hunk, encode_grpc_hunk, encode_varint, decode_varint};

use crate::transport::h2::H2Stream;
use crate::transport::ws::extract_forwarded_ip;
use crate::{BoxFuture, BoxStream, ConnectionMeta, InboundTransportLayer, InboundUpgrade};

pub const DEFAULT_GRPC_SERVICE_NAME: &str = "GunService";

/// Configuration for [`GrpcInbound`].
#[derive(Clone, Debug)]
pub struct GrpcInboundConfig {
    pub service_name: String,
    pub accept_proxy_headers: bool,
}

impl Default for GrpcInboundConfig {
    fn default() -> Self {
        Self {
            service_name: DEFAULT_GRPC_SERVICE_NAME.to_string(),
            accept_proxy_headers: false,
        }
    }
}

impl GrpcInboundConfig {
    fn normalized_service_base(&self) -> &str {
        let svc = self.service_name.trim().trim_matches('/');
        let svc = svc
            .strip_suffix("/Tun")
            .or_else(|| svc.strip_suffix("/TunMulti"))
            .unwrap_or(svc);
        if svc.is_empty() {
            DEFAULT_GRPC_SERVICE_NAME
        } else {
            svc
        }
    }

    /// Formats the canonical gRPC `Tun` RPC path: `/{service_name}/Tun`.
    pub fn expected_tun_path(&self) -> String {
        format!("/{}/Tun", self.normalized_service_base())
    }

    /// Formats the canonical gRPC `TunMulti` RPC path: `/{service_name}/TunMulti`.
    pub fn expected_tun_multi_path(&self) -> String {
        format!("/{}/TunMulti", self.normalized_service_base())
    }
}

/// Inbound gRPC (`application/grpc` over HTTP/2) transport layer.
#[derive(Clone, Debug, Default)]
pub struct GrpcInbound {
    config: GrpcInboundConfig,
}

impl GrpcInbound {
    pub fn new(config: GrpcInboundConfig) -> Self {
        Self { config }
    }
}

/// Accepts an HTTP/2 connection carrying multiplexed gRPC `GunService/Tun` streams,
/// responding with `content-type: application/grpc` and appending `grpc-status: 0` trailers on EOF.
pub async fn accept_grpc_multiplexed(
    stream: BoxStream,
    mut base_meta: ConnectionMeta,
    config: GrpcInboundConfig,
) -> Result<mpsc::Receiver<(BoxStream, ConnectionMeta)>> {
    base_meta.clear_vision_direct();
    let mut conn = h2::server::Builder::new()
        .initial_window_size(1_048_576)
        .initial_connection_window_size(2_097_152)
        .handshake::<BoxStream, Bytes>(stream)
        .await
        .map_err(|e| anyhow!("gRPC HTTP/2 server handshake failed: {e}"))?;

    let expected_path = config.expected_tun_path();
    let expected_multi_path = config.expected_tun_multi_path();
    let (tx, rx) = mpsc::channel::<(BoxStream, ConnectionMeta)>(128);

    tokio::spawn(async move {
        while let Some(Ok((req, mut respond))) = conn.accept().await {
            let path = req.uri().path();
            if path != expected_path && path != expected_multi_path {
                let reject = Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(())
                    .unwrap();
                let _ = respond.send_response(reject, true);
                continue;
            }

            let mut stream_meta = base_meta.clone();
            stream_meta.network = "grpc";
            stream_meta.clear_vision_direct();

            if config.accept_proxy_headers
                && let Some(real_ip) = extract_forwarded_ip(
                    req.headers()
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.as_bytes())),
                )
            {
                stream_meta.real_peer_addr =
                    SocketAddr::new(real_ip, stream_meta.real_peer_addr.port());
            }

            let resp = Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/grpc")
                .body(())
                .unwrap();

            if let Ok(send_stream) = respond.send_response(resp, false) {
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", HeaderValue::from_static("0"));

                let h2_stream =
                    H2Stream::new(req.into_body(), send_stream).with_close_trailers(trailers);
                let grpc_stream = GrpcStream::new(h2_stream);

                if tx.send((Box::new(grpc_stream), stream_meta)).await.is_err() {
                    break;
                }
            }
        }
    });

    Ok(rx)
}

impl InboundTransportLayer for GrpcInbound {
    fn name(&self) -> &'static str {
        "grpc"
    }

    fn upgrade<'a>(
        &'a self,
        stream: BoxStream,
        meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<(BoxStream, ConnectionMeta)>> {
        Box::pin(async move {
            let mut rx = accept_grpc_multiplexed(stream, meta, self.config.clone()).await?;
            match rx.recv().await {
                Some(pair) => {
                    tokio::spawn(async move { while rx.recv().await.is_some() {} });
                    Ok(pair)
                }
                None => bail!("gRPC HTTP/2 connection closed before opening Tun stream"),
            }
        })
    }

    fn upgrade_outcome<'a>(
        &'a self,
        stream: BoxStream,
        meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundUpgrade>> {
        Box::pin(async move {
            let rx = accept_grpc_multiplexed(stream, meta, self.config.clone()).await?;
            Ok(InboundUpgrade::Multiplexed(rx))
        })
    }
}

#[cfg(test)]
mod tests {
    use http::{Method, Request};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::TargetAddr;

    #[tokio::test]
    async fn test_grpc_strict_service_name_404_default_no_proxy_headers_and_multiplex() {
        let default_cfg = GrpcInboundConfig::default();
        assert!(!default_cfg.accept_proxy_headers);

        let inbound = GrpcInbound::new(GrpcInboundConfig {
            service_name: "CustomSecretRpc".to_string(),
            accept_proxy_headers: false,
        });

        let (cli_io, srv_io) = tokio::io::duplex(128 * 1024);
        let orig_peer: SocketAddr = "203.0.113.44:50001".parse().unwrap();
        let srv_meta = ConnectionMeta::new(orig_peer, "tcp");

        let srv_task = tokio::spawn(async move {
            let InboundUpgrade::Multiplexed(mut rx) = inbound
                .upgrade_outcome(Box::new(srv_io), srv_meta)
                .await
                .unwrap()
            else {
                panic!("expected InboundUpgrade::Multiplexed");
            };

            for _ in 0..2 {
                let (mut s, m) = rx.recv().await.expect("expected 2 valid gRPC streams");
                assert_eq!(m.real_peer_addr, orig_peer);
                let mut buf = [0u8; 7];
                s.read_exact(&mut buf).await.unwrap();
                s.write_all(&buf).await.unwrap();
                s.flush().await.unwrap();
            }
        });

        let (sender, conn) = h2::client::handshake(cli_io).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        // 1. Wrong service name (`/GunService/Tun` and `/Wrong/TunMulti`) must return 404 Not Found!
        for bad_path in ["/GunService/Tun", "/Wrong/TunMulti"] {
            let mut ready = sender.clone().ready().await.unwrap();
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("https://rpc.example.com{bad_path}"))
                .header(http::header::CONTENT_TYPE, "application/grpc")
                .header("x-forwarded-for", "1.1.1.1")
                .body(())
                .unwrap();
            let (resp_fut, _send) = ready.send_request(req, false).unwrap();
            let resp = resp_fut.await.unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        }

        // 2. Configured `/CustomSecretRpc/Tun` and `/CustomSecretRpc/TunMulti` both succeed and multiplex!
        let target = TargetAddr::new("rpc.example.com", 443);
        for svc in ["CustomSecretRpc", "CustomSecretRpc/TunMulti"] {
            let out = GrpcOutbound::new(GrpcOutboundConfig {
                service_name: svc.to_string(),
                authority: "rpc.example.com".to_string(),
                ..GrpcOutboundConfig::default()
            });
            let mut s = out
                .open_with_h2_sender(sender.clone(), &target)
                .await
                .unwrap();
            s.write_all(b"grpc-ok").await.unwrap();
            s.flush().await.unwrap();
            let mut echo = [0u8; 7];
            s.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"grpc-ok");
        }
        drop(sender);
        srv_task.await.unwrap();
    }
}
