use anyhow::{Result, anyhow, bail};
use bytes::Bytes;
use http::{Method, Request};

use super::{DEFAULT_GRPC_SERVICE_NAME, GrpcStream};
use crate::chain::OutboundTransportLayer;
use crate::transport::h2::H2Stream;
use crate::{BoxFuture, BoxStream, ConnectionMeta, TargetAddr};

/// Configuration for [`GrpcOutbound`].
#[derive(Clone, Debug)]
pub struct GrpcOutboundConfig {
    pub service_name: String,
    pub authority: String,
    pub user_agent: String,
}

impl Default for GrpcOutboundConfig {
    fn default() -> Self {
        Self {
            service_name: DEFAULT_GRPC_SERVICE_NAME.to_string(),
            authority: String::new(),
            user_agent: "grpc-go/1.66.0".to_string(),
        }
    }
}

impl GrpcOutboundConfig {
    pub fn tun_path(&self) -> String {
        let svc = self.service_name.trim_matches('/');
        let svc = if svc.is_empty() {
            DEFAULT_GRPC_SERVICE_NAME
        } else {
            svc
        };
        if svc.ends_with("/Tun") || svc.ends_with("/TunMulti") {
            format!("/{svc}")
        } else {
            format!("/{svc}/Tun")
        }
    }
}

/// Outbound gRPC (`application/grpc` over HTTP/2) transport layer (, dispatch table).
///
/// Supports opening new `POST /{service_name}/Tun` RPC streams either by handshaking a fresh
/// underlying transport stream or by multiplexing onto an existing `h2::client::SendRequest<Bytes>`.
#[derive(Clone, Debug, Default)]
pub struct GrpcOutbound {
    config: GrpcOutboundConfig,
}

impl GrpcOutbound {
    pub fn new(config: GrpcOutboundConfig) -> Self {
        Self { config }
    }

    /// Opens a multiplexed gRPC `Tun` stream over an already-established HTTP/2 `SendRequest` handle.
    pub async fn open_with_h2_sender(
        &self,
        send_req: h2::client::SendRequest<Bytes>,
        target: &TargetAddr,
    ) -> Result<BoxStream> {
        let mut ready = send_req
            .ready()
            .await
            .map_err(|e| anyhow!("gRPC HTTP/2 connection not ready: {e}"))?;

        let authority = if !self.config.authority.is_empty() {
            self.config.authority.clone()
        } else {
            target.host.host_str()
        };
        let uri = format!("https://{authority}{}", self.config.tun_path());

        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .header("te", "trailers")
            .header(http::header::USER_AGENT, self.config.user_agent.as_str())
            .body(())
            .map_err(|e| anyhow!("failed to build gRPC Tun request: {e}"))?;

        let (resp_fut, send_stream) = ready
            .send_request(req, false)
            .map_err(|e| anyhow!("gRPC H2 send_request failed: {e}"))?;

        let resp = resp_fut
            .await
            .map_err(|e| anyhow!("gRPC H2 response error: {e}"))?;
        if !resp.status().is_success() {
            bail!("gRPC server returned HTTP status {}", resp.status());
        }

        let h2_stream = H2Stream::new(resp.into_body(), send_stream);
        Ok(Box::new(GrpcStream::new(h2_stream)))
    }
}

impl OutboundTransportLayer for GrpcOutbound {
    fn name(&self) -> &'static str {
        "grpc"
    }

    fn wrap_stream<'a>(
        &'a self,
        stream: BoxStream,
        target: &'a TargetAddr,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let (send_req, conn) = h2::client::Builder::new()
                .initial_window_size(1_048_576)
                .initial_connection_window_size(2_097_152)
                .handshake::<BoxStream, Bytes>(stream)
                .await
                .map_err(|e| anyhow!("gRPC HTTP/2 client handshake failed: {e}"))?;

            tokio::spawn(async move {
                let _ = conn.await;
            });

            self.open_with_h2_sender(send_req, target).await
        })
    }
}
