use std::collections::HashMap;

use anyhow::{Result, anyhow};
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
        let trimmed_path = config.path.trim();
        let path = if trimmed_path.is_empty() {
            std::borrow::Cow::Borrowed("/")
        } else if trimmed_path.starts_with('/') {
            std::borrow::Cow::Borrowed(trimmed_path)
        } else {
            std::borrow::Cow::Owned(format!("/{trimmed_path}"))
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

        Ok(Box::new(H2Stream::new_client_pending(resp_fut, send_stream)))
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use http::{Response, StatusCode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::InboundTransportLayer;
    use crate::transport::h2::{H2Inbound, H2InboundConfig};

    #[tokio::test]
    async fn test_h2_outbound_sends_first_frame_before_server_200_headers_no_deadlock() {
        let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);

        // Simulate Xray / sing-box server that waits for client's first DATA payload BEFORE sending 200 OK headers!
        let srv_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(srv_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let conn_driver = tokio::spawn(async move {
                while let Some(Ok(_)) = conn.accept().await {}
            });
            assert_eq!(req.uri().path(), "/h2-no-slash");

            let mut body = req.into_body();
            let first_chunk = body.data().await.unwrap().unwrap();
            assert_eq!(first_chunk.as_ref(), b"vless-first-frame");

            let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
            let mut send = respond.send_response(resp, false).unwrap();
            send.send_data(Bytes::from_static(b"server-ack"), true).unwrap();
            drop(body);
            let _ = conn_driver.await;
        });

        let outbound = H2Outbound::new(H2OutboundConfig {
            path: "h2-no-slash".to_string(),
            host: "xray.example.com".to_string(),
            ..H2OutboundConfig::default()
        });
        let target = TargetAddr::new("xray.example.com", 443);
        let meta = ConnectionMeta::new("127.0.0.1:50010".parse().unwrap(), "tcp");

        let mut cli = tokio::time::timeout(
            Duration::from_secs(3),
            outbound.wrap_stream(Box::new(cli_io), &target, &meta),
        )
        .await
        .expect("H2Outbound::wrap_stream must not block waiting for server response headers")
        .unwrap();

        cli.write_all(b"vless-first-frame").await.unwrap();
        cli.flush().await.unwrap();

        let mut reply = [0u8; 10];
        cli.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"server-ack");
        drop(cli);
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_h2_path_without_leading_slash_and_non_200_error_on_read() {
        let inbound = H2Inbound::new(H2InboundConfig {
            path: "unprefixed/h2".to_string(),
            host: None,
            accept_proxy_headers: false,
        });
        let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
        let meta = ConnectionMeta::new("127.0.0.1:50011".parse().unwrap(), "tcp");

        let srv_task = tokio::spawn(async move {
            let (mut s, _) = inbound.upgrade(Box::new(srv_io), meta).await.unwrap();
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"ping");
            s.write_all(b"pong").await.unwrap();
        });

        let (sender, conn) = h2::client::handshake(cli_io).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let target = TargetAddr::new("example.com", 443);

        // 1. Non-matching path returns 404 lazily on `read`
        let bad_cfg = H2OutboundConfig {
            path: "wrong".to_string(),
            ..H2OutboundConfig::default()
        };
        let mut bad_s = H2Outbound::open_with_sender(&bad_cfg, sender.clone(), &target)
            .await
            .unwrap();
        let mut buf = [0u8; 8];
        let err = bad_s.read(&mut buf).await.unwrap_err();
        assert!(err.to_string().contains("404"), "unexpected error: {err}");

        // 2. Unprefixed matching path `"unprefixed/h2"` normalizes to `"/unprefixed/h2"` and succeeds
        let ok_cfg = H2OutboundConfig {
            path: "unprefixed/h2".to_string(),
            ..H2OutboundConfig::default()
        };
        let mut ok_s = H2Outbound::open_with_sender(&ok_cfg, sender, &target)
            .await
            .unwrap();
        ok_s.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        ok_s.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"pong");
        srv_task.await.unwrap();
    }
}
