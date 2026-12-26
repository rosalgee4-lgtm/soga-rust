use std::collections::HashMap;

use anyhow::{Result, anyhow, bail};
use tokio::io::AsyncWriteExt;

use super::read_http_header;
use crate::chain::OutboundTransportLayer;
use crate::prefixed::PrefixedStream;
use crate::{BoxFuture, BoxStream, ConnectionMeta, TargetAddr};

/// Configuration for v3 [`HttpOutbound`] streaming / `httpupgrade` transport.
#[derive(Clone, Debug)]
pub struct HttpOutboundConfig {
    pub path: String,
    pub host: String,
    pub method: String,
    /// When `true` (default), sends Xray-compatible `Upgrade: websocket` (`httpupgrade` raw mode).
    pub http_upgrade: bool,
    pub headers: HashMap<String, String>,
}

impl Default for HttpOutboundConfig {
    fn default() -> Self {
        Self {
            path: "/".to_string(),
            host: String::new(),
            method: "GET".to_string(),
            http_upgrade: true,
            headers: HashMap::new(),
        }
    }
}

/// v3 HTTP/1.1 streaming & `httpupgrade` outbound transport layer.
#[derive(Clone, Debug, Default)]
pub struct HttpOutbound {
    config: HttpOutboundConfig,
}

impl HttpOutbound {
    pub fn new(config: HttpOutboundConfig) -> Self {
        Self { config }
    }
}

impl OutboundTransportLayer for HttpOutbound {
    fn name(&self) -> &'static str {
        "http"
    }

    fn wrap_stream<'a>(
        &'a self,
        mut stream: BoxStream,
        target: &'a TargetAddr,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let trimmed_path = self.config.path.trim();
            let path = if trimmed_path.is_empty() {
                std::borrow::Cow::Borrowed("/")
            } else if trimmed_path.starts_with('/') {
                std::borrow::Cow::Borrowed(trimmed_path)
            } else {
                std::borrow::Cow::Owned(format!("/{trimmed_path}"))
            };
            let host = if !self.config.host.is_empty() {
                self.config.host.clone()
            } else {
                target.host.host_str()
            };
            let method = if self.config.http_upgrade {
                "GET"
            } else if self.config.method.is_empty() {
                "POST"
            } else {
                self.config.method.as_str()
            };

            let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
            if self.config.http_upgrade {
                req.push_str("Connection: Upgrade\r\nUpgrade: websocket\r\n");
            } else {
                req.push_str("Connection: keep-alive\r\nContent-Type: application/octet-stream\r\n");
            }
            for (k, v) in &self.config.headers {
                if !k.eq_ignore_ascii_case("host")
                    && !k.eq_ignore_ascii_case("connection")
                    && !k.eq_ignore_ascii_case("upgrade")
                {
                    req.push_str(&format!("{k}: {v}\r\n"));
                }
            }
            req.push_str("\r\n");

            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;

            let (hdr_text, leftover) = read_http_header(&mut stream).await?;
            let mut full_hdr = Vec::with_capacity(hdr_text.len() + 4);
            full_hdr.extend_from_slice(hdr_text.as_bytes());
            full_hdr.extend_from_slice(b"\r\n\r\n");

            let mut raw_headers = [httparse::EMPTY_HEADER; 64];
            let mut resp = httparse::Response::new(&mut raw_headers);
            resp.parse(&full_hdr)?;
            let code = resp
                .code
                .ok_or_else(|| anyhow!("missing HTTP status code in HTTP transport response"))?;
            if code != 101 && code != 200 {
                bail!("HTTP transport rejected with status code {code}");
            }

            Ok(PrefixedStream::boxed(leftover, stream))
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn test_http_transport_outbound_rejects_multibyte_utf8_status_without_panic() {
        let layer = HttpOutbound::default();
        let target = TargetAddr::new("example.com", 443);
        let meta = ConnectionMeta::new("127.0.0.1:50000".parse().unwrap(), "tcp");

        for malicious_resp in ["HTTP/1.1 2€\r\n\r\n", "HTTP/1.1 €€\r\n\r\n"] {
            let (c_raw, mut s_raw) = tokio::io::duplex(4096);
            let resp_bytes = malicious_resp.as_bytes().to_vec();
            let srv = tokio::spawn(async move {
                let mut req_buf = [0u8; 256];
                let _ = s_raw.read(&mut req_buf).await.unwrap();
                s_raw.write_all(&resp_bytes).await.unwrap();
            });

            let res = layer.wrap_stream(Box::new(c_raw), &target, &meta).await;
            assert!(res.is_err());
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_http_path_without_leading_slash_auto_normalized() {
        use crate::InboundTransportLayer;
        use crate::transport::http::{HttpInbound, HttpInboundConfig};

        let (c_raw, s_raw) = tokio::io::duplex(8192);
        let inbound = HttpInbound::new(HttpInboundConfig {
            path: "http-no-slash".to_string(),
            host: None,
            accept_proxy_headers: false,
        });
        let outbound = HttpOutbound::new(HttpOutboundConfig {
            path: "http-no-slash".to_string(),
            ..HttpOutboundConfig::default()
        });

        let target = TargetAddr::new("example.com", 443);
        let meta = ConnectionMeta::new("127.0.0.1:50002".parse().unwrap(), "tcp");

        let (c_res, s_res) = tokio::join!(
            outbound.wrap_stream(Box::new(c_raw), &target, &meta),
            inbound.upgrade(Box::new(s_raw), meta.clone()),
        );
        let mut cli = c_res.unwrap();
        let (mut srv, _) = s_res.unwrap();
        cli.write_all(b"ok").await.unwrap();
        let mut got = [0u8; 2];
        srv.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ok");
    }
}
