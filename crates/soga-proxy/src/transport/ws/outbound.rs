use std::collections::HashMap;

use anyhow::{Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore;
use tokio::io::AsyncWriteExt;

use super::inbound::find_double_crlf;
use super::{WsStream, compute_ws_accept_key, encode_ws_early_data};
use crate::buffer::SlidingReadBuf;
use crate::chain::OutboundTransportLayer;
use crate::{BoxFuture, BoxStream, ConnectionMeta, TargetAddr};

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Configuration for [`WsOutbound`].
#[derive(Clone, Debug, Default)]
pub struct WsOutboundConfig {
    pub path: String,
    pub host: String,
    pub headers: HashMap<String, String>,
    /// Optional 0-RTT early-data bytes sent via `Sec-WebSocket-Protocol` on initial upgrade.
    pub early_data: Vec<u8>,
}

/// Outbound RFC 6455 WebSocket HTTP/1.1 Upgrade client layer.
#[derive(Clone, Debug, Default)]
pub struct WsOutbound {
    config: WsOutboundConfig,
}

impl WsOutbound {
    pub fn new(config: WsOutboundConfig) -> Self {
        Self { config }
    }
}

impl OutboundTransportLayer for WsOutbound {
    fn name(&self) -> &'static str {
        "ws"
    }

    fn wrap_stream<'a>(
        &'a self,
        mut stream: BoxStream,
        target: &'a TargetAddr,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let mut nonce = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut nonce);
            let sec_key = STANDARD.encode(nonce);
            let expected_accept = compute_ws_accept_key(&sec_key);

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

            let mut req = format!(
                "GET {path} HTTP/1.1\r\n\
                 Host: {host}\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Key: {sec_key}\r\n\
                 Sec-WebSocket-Version: 13\r\n"
            );

            if !self.config.early_data.is_empty() {
                let b64_ed = encode_ws_early_data(&self.config.early_data);
                req.push_str(&format!("Sec-WebSocket-Protocol: {b64_ed}\r\n"));
            }

            for (k, v) in &self.config.headers {
                if !k.eq_ignore_ascii_case("host")
                    && !k.eq_ignore_ascii_case("upgrade")
                    && !k.eq_ignore_ascii_case("connection")
                    && !k.eq_ignore_ascii_case("sec-websocket-key")
                    && !k.eq_ignore_ascii_case("sec-websocket-version")
                {
                    req.push_str(&format!("{k}: {v}\r\n"));
                }
            }
            req.push_str("\r\n");

            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;

            let mut rbuf = SlidingReadBuf::with_capacity(2048);
            let hdr_end = loop {
                if let Some(pos) = find_double_crlf(rbuf.as_slice()) {
                    break pos;
                }
                if rbuf.len() >= MAX_HTTP_HEADER_BYTES {
                    bail!("WebSocket server response header too large");
                }
                let n = rbuf.read_more(&mut stream, 1024).await?;
                if n == 0 {
                    bail!("unexpected EOF waiting for WebSocket 101 Switching Protocols");
                }
            };

            let mut raw_headers = [httparse::EMPTY_HEADER; 64];
            let mut resp = httparse::Response::new(&mut raw_headers);
            resp.parse(&rbuf.as_slice()[..hdr_end])?;

            let code = resp
                .code
                .ok_or_else(|| anyhow!("missing HTTP status code in WebSocket upgrade"))?;
            if code != 101 {
                bail!("WebSocket upgrade rejected with HTTP status {code}");
            }

            let mut got_accept = None;
            for h in resp.headers.iter() {
                if h.name.eq_ignore_ascii_case("Sec-WebSocket-Accept") {
                    got_accept = std::str::from_utf8(h.value).ok().map(str::trim);
                }
            }
            if got_accept != Some(expected_accept.as_str()) {
                bail!(
                    "WebSocket Sec-WebSocket-Accept mismatch: expected '{}', got '{:?}'",
                    expected_accept,
                    got_accept
                );
            }

            rbuf.consume(hdr_end);
            let trailing_frames = rbuf.take_remaining();
            Ok(Box::new(WsStream::new(stream, true, trailing_frames)) as BoxStream)
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::transport::ws::{WsInbound, WsInboundConfig};
    use crate::InboundTransportLayer;

    #[tokio::test]
    async fn test_ws_inbound_and_outbound_upgrade_with_early_data_and_xff() {
        let (cli_raw, srv_raw) = tokio::io::duplex(32 * 1024);

        let inbound = WsInbound::new(WsInboundConfig {
            path: "/v2-ws".to_string(),
            host: Some("cdn.example.com".to_string()),
            accept_proxy_headers: true,
        });

        let mut headers = HashMap::new();
        headers.insert(
            "X-Forwarded-For".to_string(),
            "203.0.113.77, 172.68.1.1".to_string(),
        );
        let outbound = WsOutbound::new(WsOutboundConfig {
            path: "/v2-ws?ed=2048".to_string(),
            host: "cdn.example.com".to_string(),
            headers,
            early_data: b"0rtt-vless-head-".to_vec(),
        });

        let target = TargetAddr::new("cdn.example.com", 443);
        let cli_meta = ConnectionMeta::new("127.0.0.1:50000".parse().unwrap(), "tcp");
        let srv_meta = ConnectionMeta::new("127.0.0.1:50000".parse().unwrap(), "tcp");

        let (cli_res, srv_res) = tokio::join!(
            outbound.wrap_stream(Box::new(cli_raw), &target, &cli_meta),
            inbound.upgrade(Box::new(srv_raw), srv_meta),
        );

        let mut ws_cli = cli_res.unwrap();
        let (mut ws_srv, upgraded_meta) = srv_res.unwrap();
        assert_eq!(
            upgraded_meta.real_peer_addr.ip(),
            "203.0.113.77".parse::<std::net::IpAddr>().unwrap()
        );

        ws_cli.write_all(b"live-body").await.unwrap();
        ws_cli.flush().await.unwrap();

        let mut full = [0u8; 25];
        ws_srv.read_exact(&mut full).await.unwrap();
        assert_eq!(&full, b"0rtt-vless-head-live-body");
    }

    #[tokio::test]
    async fn test_ws_path_without_leading_slash_auto_normalized() {
        let (cli_raw, srv_raw) = tokio::io::duplex(16 * 1024);

        let inbound = WsInbound::new(WsInboundConfig {
            path: "ws-no-slash".to_string(),
            host: None,
            accept_proxy_headers: false,
        });
        let outbound = WsOutbound::new(WsOutboundConfig {
            path: "ws-no-slash?ed=2048".to_string(),
            ..WsOutboundConfig::default()
        });

        let target = TargetAddr::new("example.com", 443);
        let meta = ConnectionMeta::new("127.0.0.1:50001".parse().unwrap(), "tcp");

        let (cli_res, srv_res) = tokio::join!(
            outbound.wrap_stream(Box::new(cli_raw), &target, &meta),
            inbound.upgrade(Box::new(srv_raw), meta.clone()),
        );

        let mut ws_cli = cli_res.unwrap();
        let (mut ws_srv, _) = srv_res.unwrap();
        ws_cli.write_all(b"ping").await.unwrap();
        ws_cli.flush().await.unwrap();
        let mut got = [0u8; 4];
        ws_srv.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
    }
}
