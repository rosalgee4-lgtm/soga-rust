use std::net::SocketAddr;

use anyhow::{Result, anyhow, bail};
use tokio::io::AsyncWriteExt;

use super::read_http_header;
use crate::prefixed::PrefixedStream;
use crate::transport::ws::extract_forwarded_ip;
use crate::{BoxFuture, BoxStream, ConnectionMeta, InboundTransportLayer};

/// Configuration for v3 [`HttpInbound`] streaming / `httpupgrade` transport.
#[derive(Clone, Debug, Default)]
pub struct HttpInboundConfig {
    pub path: String,
    pub host: Option<String>,
    pub accept_proxy_headers: bool,
}

/// v3 HTTP/1.1 streaming & `httpupgrade` inbound transport layer.
///
/// Supports both:
/// - **HTTPUpgrade** (`Connection: Upgrade` + `Upgrade: websocket` / `h2c` returning `101 Switching Protocols`,
///   followed by unframed raw stream bytes);
/// - **V2Ray HTTP/1.1 Streaming** (`POST` / `GET` / `PUT` returning `200 OK` bidirectional raw stream).
#[derive(Clone, Debug, Default)]
pub struct HttpInbound {
    config: HttpInboundConfig,
}

impl HttpInbound {
    pub fn new(config: HttpInboundConfig) -> Self {
        Self { config }
    }
}

impl InboundTransportLayer for HttpInbound {
    fn name(&self) -> &'static str {
        "http"
    }

    fn upgrade<'a>(
        &'a self,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<(BoxStream, ConnectionMeta)>> {
        Box::pin(async move {
            let (hdr_text, leftover) = read_http_header(&mut stream).await?;
            let mut full_hdr = Vec::with_capacity(hdr_text.len() + 4);
            full_hdr.extend_from_slice(hdr_text.as_bytes());
            full_hdr.extend_from_slice(b"\r\n\r\n");

            let mut raw_headers = [httparse::EMPTY_HEADER; 64];
            let mut req = httparse::Request::new(&mut raw_headers);
            req.parse(&full_hdr)?;

            let raw_uri = req.path.ok_or_else(|| anyhow!("missing HTTP request URI"))?;
            let req_path = raw_uri.split('?').next().unwrap_or(raw_uri);

            let cfg_path_trimmed = self.config.path.trim();
            if !cfg_path_trimmed.is_empty() && cfg_path_trimmed != "/" {
                let raw_expected = cfg_path_trimmed
                    .split('?')
                    .next()
                    .unwrap_or(cfg_path_trimmed);
                if !raw_expected.is_empty() && raw_expected != "/" {
                    let expected = if raw_expected.starts_with('/') {
                        std::borrow::Cow::Borrowed(raw_expected)
                    } else {
                        std::borrow::Cow::Owned(format!("/{raw_expected}"))
                    };
                    if req_path != expected.as_ref() {
                        bail!(
                            "HTTP transport path mismatch: expected '{}', got '{}'",
                            expected,
                            req_path
                        );
                    }
                }
            }

            let mut upgrade_proto: Option<&str> = None;
            let mut req_host: Option<&str> = None;
            for h in req.headers.iter() {
                if h.name.eq_ignore_ascii_case("Upgrade") {
                    upgrade_proto = std::str::from_utf8(h.value).ok().map(str::trim);
                } else if h.name.eq_ignore_ascii_case("Host") {
                    req_host = std::str::from_utf8(h.value).ok().map(str::trim);
                }
            }

            if let Some(ref expected_host) = self.config.host
                && !expected_host.is_empty()
            {
                let got_host = req_host.unwrap_or("").split(':').next().unwrap_or("");
                if !got_host.eq_ignore_ascii_case(expected_host) {
                    bail!(
                        "HTTP transport Host mismatch: expected '{}', got '{}'",
                        expected_host,
                        got_host
                    );
                }
            }

            if self.config.accept_proxy_headers
                && let Some(real_ip) =
                    extract_forwarded_ip(req.headers.iter().map(|h| (h.name, h.value)))
            {
                meta.real_peer_addr = SocketAddr::new(real_ip, meta.real_peer_addr.port());
            }

            let resp = if let Some(proto) = upgrade_proto {
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Connection: Upgrade\r\n\
                     Upgrade: {proto}\r\n\r\n"
                )
            } else {
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: application/octet-stream\r\n\
                 Cache-Control: no-store\r\n\
                 Connection: keep-alive\r\n\r\n"
                    .to_string()
            };

            stream.write_all(resp.as_bytes()).await?;
            stream.flush().await?;

            meta.network = "http";
            meta.clear_vision_direct();
            Ok((PrefixedStream::boxed(leftover, stream), meta))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http_inbound_config_defaults_accept_proxy_headers_false() {
        assert!(!HttpInboundConfig::default().accept_proxy_headers);
    }
}
