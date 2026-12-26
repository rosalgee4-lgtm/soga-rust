use std::net::SocketAddr;

use anyhow::{Result, anyhow, bail};
use bytes::Bytes;
use http::{Response, StatusCode};
use tokio::sync::mpsc;

use super::H2Stream;
use crate::transport::ws::extract_forwarded_ip;
use crate::{BoxFuture, BoxStream, ConnectionMeta, InboundTransportLayer, InboundUpgrade};

/// Configuration for [`H2Inbound`].
#[derive(Clone, Debug, Default)]
pub struct H2InboundConfig {
    pub path: String,
    pub host: Option<String>,
    pub accept_proxy_headers: bool,
}

/// Inbound HTTP/2 (`h2`) streaming transport layer.
#[derive(Clone, Debug, Default)]
pub struct H2Inbound {
    config: H2InboundConfig,
}

impl H2Inbound {
    pub fn new(config: H2InboundConfig) -> Self {
        Self { config }
    }

    #[inline]
    pub fn config(&self) -> &H2InboundConfig {
        &self.config
    }
}

/// Accepts an HTTP/2 connection and multiplexes all incoming streams onto a channel of `(BoxStream, ConnectionMeta)`.
pub async fn accept_h2_multiplexed(
    stream: BoxStream,
    mut base_meta: ConnectionMeta,
    config: H2InboundConfig,
) -> Result<mpsc::Receiver<(BoxStream, ConnectionMeta)>> {
    base_meta.clear_vision_direct();
    let mut conn = h2::server::Builder::new()
        .initial_window_size(1_048_576)
        .initial_connection_window_size(2_097_152)
        .handshake::<BoxStream, Bytes>(stream)
        .await
        .map_err(|e| anyhow!("HTTP/2 server handshake failed: {e}"))?;

    let expected_path: Option<String> = {
        let trimmed = config.path.trim();
        let base = trimmed.split('?').next().unwrap_or(trimmed);
        if base.is_empty() || base == "/" {
            None
        } else if base.starts_with('/') {
            Some(base.to_string())
        } else {
            Some(format!("/{base}"))
        }
    };

    let (tx, rx) = mpsc::channel::<(BoxStream, ConnectionMeta)>(128);
    tokio::spawn(async move {
        while let Some(Ok((req, mut respond))) = conn.accept().await {
            if let Some(ref exp_path) = expected_path
                && req.uri().path() != exp_path
            {
                let reject = Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(())
                    .unwrap();
                let _ = respond.send_response(reject, true);
                continue;
            }

            if let Some(ref expected_host) = config.host
                && !expected_host.is_empty()
            {
                let got_host = req
                    .uri()
                    .host()
                    .or_else(|| req.headers().get(http::header::HOST).and_then(|v| v.to_str().ok()))
                    .unwrap_or("")
                    .split(':')
                    .next()
                    .unwrap_or("");
                if !got_host.eq_ignore_ascii_case(expected_host) {
                    let reject = Response::builder()
                        .status(StatusCode::MISDIRECTED_REQUEST)
                        .body(())
                        .unwrap();
                    let _ = respond.send_response(reject, true);
                    continue;
                }
            }

            let mut stream_meta = base_meta.clone();
            stream_meta.network = "h2";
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

            let ok_resp = Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/octet-stream")
                .body(())
                .unwrap();

            if let Ok(send_stream) = respond.send_response(ok_resp, false) {
                let h2_stream = H2Stream::new(req.into_body(), send_stream);
                if tx.send((Box::new(h2_stream), stream_meta)).await.is_err() {
                    break;
                }
            }
        }
    });

    Ok(rx)
}

impl InboundTransportLayer for H2Inbound {
    fn name(&self) -> &'static str {
        "h2"
    }

    fn upgrade<'a>(
        &'a self,
        stream: BoxStream,
        meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<(BoxStream, ConnectionMeta)>> {
        Box::pin(async move {
            let mut rx = accept_h2_multiplexed(stream, meta, self.config.clone()).await?;
            match rx.recv().await {
                Some(pair) => {
                    // Keep draining any additional streams on this H2 connection gracefully if used in 1:1 mode.
                    tokio::spawn(async move { while rx.recv().await.is_some() {} });
                    Ok(pair)
                }
                None => bail!("HTTP/2 connection closed before opening a request stream"),
            }
        })
    }

    fn upgrade_outcome<'a>(
        &'a self,
        stream: BoxStream,
        meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundUpgrade>> {
        Box::pin(async move {
            let rx = accept_h2_multiplexed(stream, meta, self.config.clone()).await?;
            Ok(InboundUpgrade::Multiplexed(rx))
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::TargetAddr;
    use crate::transport::h2::{H2Outbound, H2OutboundConfig};

    #[tokio::test]
    async fn test_h2_inbound_upgrade_outcome_multiplexes_all_streams_and_default_no_proxy_headers() {
        let cfg = H2InboundConfig {
            path: "/h2mux".to_string(),
            host: Some("h2.example.com".to_string()),
            ..H2InboundConfig::default()
        };
        assert!(!cfg.accept_proxy_headers);

        let inbound = H2Inbound::new(cfg);
        let (cli_io, srv_io) = tokio::io::duplex(128 * 1024);
        let srv_meta = ConnectionMeta::new("198.51.100.5:12345".parse().unwrap(), "tcp");

        let srv_task = tokio::spawn(async move {
            let InboundUpgrade::Multiplexed(mut rx) = inbound
                .upgrade_outcome(Box::new(srv_io), srv_meta)
                .await
                .unwrap()
            else {
                panic!("expected InboundUpgrade::Multiplexed");
            };

            let mut workers = Vec::new();
            for _ in 0..3 {
                let (mut s, m) = rx.recv().await.expect("expected 3 multiplexed H2 streams");
                // Spoofed X-Forwarded-For must be ignored when accept_proxy_headers == false!
                assert_eq!(m.real_peer_addr, "198.51.100.5:12345".parse().unwrap());
                workers.push(tokio::spawn(async move {
                    let mut b = [0u8; 6];
                    s.read_exact(&mut b).await.unwrap();
                    s.write_all(&b).await.unwrap();
                }));
            }
            for w in workers {
                w.await.unwrap();
            }
        });

        let (sender, conn) = h2::client::handshake(cli_io).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut headers = std::collections::HashMap::new();
        headers.insert("X-Forwarded-For".to_string(), "1.2.3.4".to_string());
        let out_cfg = H2OutboundConfig {
            path: "/h2mux".to_string(),
            host: "h2.example.com".to_string(),
            method: "PUT".to_string(),
            headers,
        };
        let target = TargetAddr::new("h2.example.com", 443);

        for i in 0..3u8 {
            let mut s = H2Outbound::open_with_sender(&out_cfg, sender.clone(), &target)
                .await
                .unwrap();
            let msg = [b'h', b'2', b'-', b'0' + i, b'!', b'!'];
            s.write_all(&msg).await.unwrap();
            let mut echo = [0u8; 6];
            s.read_exact(&mut echo).await.unwrap();
            assert_eq!(echo, msg);
        }

        srv_task.await.unwrap();
    }
}
