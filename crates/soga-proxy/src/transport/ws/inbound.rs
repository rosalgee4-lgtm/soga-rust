use std::net::SocketAddr;

use anyhow::{Result, anyhow, bail};
use bytes::Bytes;
use tokio::io::AsyncWriteExt;

use super::{WsStream, compute_ws_accept_key, decode_ws_early_data, extract_forwarded_ip};
use crate::buffer::SlidingReadBuf;
use crate::prefixed::PrefixedStream;
use crate::{BoxFuture, BoxStream, ConnectionMeta, InboundTransportLayer};

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Configuration for [`WsInbound`].
#[derive(Clone, Debug, Default)]
pub struct WsInboundConfig {
    /// Expected URL path (e.g. `"/ws"`; empty or `"/"` accepts any or root path as configured).
    pub path: String,
    /// Optional expected `Host` header.
    pub host: Option<String>,
    /// Trust `X-Forwarded-For` and `X-Real-IP` headers for updating `ConnectionMeta::real_peer_addr`.
    pub accept_proxy_headers: bool,
}

impl WsInboundConfig {
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            host: None,
            accept_proxy_headers: false,
        }
    }
}

/// Inbound RFC 6455 WebSocket HTTP/1.1 Upgrade layer supporting
/// `X-Forwarded-For` / `X-Real-IP` extraction and `Sec-WebSocket-Protocol` / `?ed=` 0-RTT Early-Data.
#[derive(Clone, Debug, Default)]
pub struct WsInbound {
    config: WsInboundConfig,
}

impl WsInbound {
    pub fn new(config: WsInboundConfig) -> Self {
        Self { config }
    }
}

impl InboundTransportLayer for WsInbound {
    fn name(&self) -> &'static str {
        "ws"
    }

    fn upgrade<'a>(
        &'a self,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<(BoxStream, ConnectionMeta)>> {
        Box::pin(async move {
            let mut rbuf = SlidingReadBuf::with_capacity(2048);
            let hdr_end = loop {
                if let Some(pos) = find_double_crlf(rbuf.as_slice()) {
                    break pos;
                }
                if rbuf.len() >= MAX_HTTP_HEADER_BYTES {
                    bail!("WebSocket HTTP upgrade header exceeds {MAX_HTTP_HEADER_BYTES} bytes");
                }
                let n = rbuf.read_more(&mut stream, 1024).await?;
                if n == 0 {
                    bail!("unexpected EOF before WebSocket HTTP upgrade completed");
                }
            };

            let header_slice = &rbuf.as_slice()[..hdr_end];
            let mut raw_headers = [httparse::EMPTY_HEADER; 64];
            let mut req = httparse::Request::new(&mut raw_headers);
            match req.parse(header_slice)? {
                httparse::Status::Complete(parsed_len) if parsed_len == hdr_end => {}
                _ => bail!("incomplete WebSocket HTTP request header"),
            }

            if !req
                .method
                .is_some_and(|m| m.eq_ignore_ascii_case("GET"))
            {
                bail!("WebSocket upgrade requires HTTP GET method");
            }

            let raw_uri = req.path.ok_or_else(|| anyhow!("missing WebSocket request URI"))?;
            let (req_path, req_query) = raw_uri.split_once('?').unwrap_or((raw_uri, ""));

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
                            "WebSocket path mismatch: expected '{}', got '{}'",
                            expected,
                            req_path
                        );
                    }
                }
            }

            let mut ws_key: Option<&str> = None;
            let mut ws_version_ok = false;
            let mut upgrade_ws = false;
            let mut req_host: Option<&str> = None;
            let mut ws_protocol_raw: Option<&str> = None;

            for h in req.headers.iter() {
                if h.name.eq_ignore_ascii_case("Sec-WebSocket-Key") {
                    ws_key = std::str::from_utf8(h.value).ok().map(str::trim);
                } else if h.name.eq_ignore_ascii_case("Sec-WebSocket-Version") {
                    ws_version_ok = std::str::from_utf8(h.value)
                        .ok()
                        .is_some_and(|v| v.trim() == "13");
                } else if h.name.eq_ignore_ascii_case("Upgrade") {
                    upgrade_ws = std::str::from_utf8(h.value)
                        .ok()
                        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
                } else if h.name.eq_ignore_ascii_case("Host") {
                    req_host = std::str::from_utf8(h.value).ok().map(str::trim);
                } else if h.name.eq_ignore_ascii_case("Sec-WebSocket-Protocol") {
                    ws_protocol_raw = std::str::from_utf8(h.value).ok().map(str::trim);
                }
            }

            if !upgrade_ws {
                bail!("missing 'Upgrade: websocket' header");
            }
            if !ws_version_ok {
                bail!("unsupported or missing Sec-WebSocket-Version (expected 13)");
            }
            let ws_key = ws_key.ok_or_else(|| anyhow!("missing Sec-WebSocket-Key header"))?;

            if let Some(ref expected_host) = self.config.host
                && !expected_host.is_empty()
            {
                let got_host = req_host
                    .unwrap_or("")
                    .split(':')
                    .next()
                    .unwrap_or("");
                if !got_host.eq_ignore_ascii_case(expected_host) {
                    bail!(
                        "WebSocket Host mismatch: expected '{}', got '{}'",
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

            // Extract 0-RTT Early-Data from `Sec-WebSocket-Protocol` or `?ed=` query parameter.
            let mut early_data = Vec::new();
            if let Some(proto_val) = ws_protocol_raw
                && let Some(decoded) = decode_ws_early_data(proto_val)
            {
                early_data = decoded;
            } else if !req_query.is_empty() {
                for (k, v) in form_urlencoded::parse(req_query.as_bytes()) {
                    if k == "ed"
                        && v.parse::<usize>().is_err()
                        && let Some(decoded) = decode_ws_early_data(&v)
                    {
                        early_data = decoded;
                        break;
                    }
                }
            }

            let accept_key = compute_ws_accept_key(ws_key);
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept_key}\r\n\r\n"
            );

            rbuf.consume(hdr_end);
            let trailing_wire = rbuf.take_remaining();

            stream.write_all(response.as_bytes()).await?;
            stream.flush().await?;

            meta.network = "ws";
            // WebSocket framing breaks raw TCP Vision direct splice.
            meta.clear_vision_direct();

            let ws_stream = WsStream::new(stream, false, trailing_wire);
            let out_stream = PrefixedStream::boxed(Bytes::from(early_data), ws_stream);
            Ok((out_stream, meta))
        })
    }
}

pub(crate) fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ws_inbound_config_defaults_accept_proxy_headers_false() {
        assert!(!WsInboundConfig::default().accept_proxy_headers);
        assert!(!WsInboundConfig::new("/ws").accept_proxy_headers);
    }
}
