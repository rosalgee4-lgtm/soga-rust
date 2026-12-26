use std::collections::HashMap;

use anyhow::{Result, anyhow, bail};
use bytes::Bytes;
use http::{Method, Request};

use super::H2Stream;
use crate::chain::OutboundTransportLayer;
use crate::{BoxFuture, BoxStream, ConnectionMeta, TargetAddr};

/// Configuration for [`H2Outbound`].
#[derive(Clone, Debug)]
pub struct H2OutboundConfig {
    pub path: String,
    pub host: String,
    pub method: String,
    pub headers: HashMap<String, String>,
}

impl Default for H2OutboundConfig {
    fn default() -> Self {
        Self {
            path: "/".to_string(),
            host: String::new(),
            method: "PUT".to_string(),
            headers: HashMap::new(),
        }
    }
}

/// Outbound HTTP/2 (`h2`) streaming transport layer.
#[derive(Clone, Debug, Default)]
pub struct H2Outbound {
    config: H2OutboundConfig,
}

impl H2Outbound {
    pub fn new(config: H2OutboundConfig) -> Self {
        Self { config }
    }

    /// Performs an HTTP/2 client handshake on `stream` and opens a bidirectional [`H2Stream`].
    pub async fn open_on_stream(
        &self,
        stream: BoxStream,
        target: &TargetAddr,
    ) -> Result<BoxStream> {
        let (send_req, conn) = h2::client::Builder::new()
            .initial_window_size(1_048_576)
            .initial_connection_window_size(2_097_152)
            .handshake::<BoxStream, Bytes>(stream)
            .await
            .map_err(|e| anyhow!("HTTP/2 client handshake failed: {e}"))?;

        tokio::spawn(async move {
            let _ = conn.await;
        });

        Self::open_with_sender(&self.config, send_req, target).await
    }

    pub async fn open_with_sender(
        config: &H2OutboundConfig,
        send_req: h2::client::SendRequest<Bytes>,
        target: &TargetAddr,
    ) -> Result<BoxStream> {
        let mut ready = send_req
            .ready()
            .await
            .map_err(|e| anyhow!("HTTP/2 connection not ready: {e}"))?;

        let host = if !config.host.is_empty() {
            config.host.clone()
        } else {
            target.host.host_str()
        };
        let path = if config.path.is_empty() {
            "/"
        } else {
            config.path.as_str()
        };
        let method = Method::from_bytes(config.method.as_bytes()).unwrap_or(Method::PUT);
        let uri = format!("https://{host}{path}");

        let mut builder = Request::builder().method(method).uri(uri);
        for (k, v) in &config.headers {
            builder = builder.header(k.as_str(), v.as_str());
        }
        let req = builder
            .body(())
            .map_err(|e| anyhow!("failed to build HTTP/2 request: {e}"))?;

        let (resp_fut, send_stream) = ready
            .send_request(req, false)
            .map_err(|e| anyhow!("HTTP/2 send_request failed: {e}"))?;

        let resp = resp_fut
            .await
            .map_err(|e| anyhow!("HTTP/2 response failed: {e}"))?;
        if !resp.status().is_success() {
            bail!("HTTP/2 server returned non-2xx status {}", resp.status());
        }

        Ok(Box::new(H2Stream::new(resp.into_body(), send_stream)))
    }
}

impl OutboundTransportLayer for H2Outbound {
    fn name(&self) -> &'static str {
        "h2"
    }

    fn wrap_stream<'a>(
        &'a self,
        stream: BoxStream,
        target: &'a TargetAddr,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move { self.open_on_stream(stream, target).await })
    }
}
