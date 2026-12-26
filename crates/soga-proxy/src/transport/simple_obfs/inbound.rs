use anyhow::{Result, bail};
use bytes::Bytes;

use super::SimpleObfsMode;
use super::http::ObfsHttpServerStream;
use super::tls::{ObfsTlsStream, parse_obfs_tls_client_hello};
use crate::buffer::SlidingReadBuf;
use crate::prefixed::PrefixedStream;
use crate::transport::http::find_http_header_end;
use crate::{BoxFuture, BoxStream, ConnectionMeta, InboundTransportLayer};

const MAX_OBFS_HEADER_LEN: usize = 16 * 1024;

pub(crate) fn normalize_obfs_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        match rest.find(']') {
            Some(end) => &rest[..end],
            None => trimmed,
        }
    } else {
        match trimmed.find(':') {
            Some(pos) if trimmed[pos + 1..].find(':').is_none() => &trimmed[..pos],
            _ => trimmed,
        }
    };
    let host = host.trim();
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// Configuration for [`SimpleObfsInbound`].
#[derive(Clone, Debug)]
pub struct SimpleObfsInboundConfig {
    pub mode: SimpleObfsMode,
    pub host: Option<String>,
    pub path: Option<String>,
    /// When `true`, non-obfs connections pass through unmodified via [`PrefixedStream`].
    pub compatible: bool,
}

impl SimpleObfsInboundConfig {
    pub fn new(mode: SimpleObfsMode) -> Self {
        Self {
            mode,
            host: None,
            path: None,
            compatible: false,
        }
    }
}

/// Inbound Shadowsocks SIP003 `simple-obfs` (`obfs=http` & `obfs=tls`) transport layer.
#[derive(Clone, Debug)]
pub struct SimpleObfsInbound {
    config: SimpleObfsInboundConfig,
}

impl SimpleObfsInbound {
    pub fn new(config: SimpleObfsInboundConfig) -> Self {
        Self { config }
    }
}

impl InboundTransportLayer for SimpleObfsInbound {
    fn name(&self) -> &'static str {
        "simple_obfs"
    }

    fn upgrade<'a>(
        &'a self,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<(BoxStream, ConnectionMeta)>> {
        Box::pin(async move {
            meta.clear_vision_direct();
            match self.config.mode {
                SimpleObfsMode::Http => {
                    let mut rbuf = SlidingReadBuf::with_capacity(2048);
                    let probe = rbuf.fill_exact(&mut stream, 4).await?;
                    let looks_http = probe.starts_with(b"GET ")
                        || probe.starts_with(b"POST")
                        || probe.starts_with(b"HEAD")
                        || probe.starts_with(b"PUT ");

                    if !looks_http {
                        if self.config.compatible {
                            let all = Bytes::copy_from_slice(rbuf.as_slice());
                            return Ok((PrefixedStream::boxed(all, stream), meta));
                        }
                        bail!("not a simple-obfs HTTP request");
                    }

                    let hdr_end = loop {
                        if let Some(pos) = find_http_header_end(rbuf.as_slice()) {
                            break pos;
                        }
                        if rbuf.len() >= MAX_OBFS_HEADER_LEN {
                            bail!("simple-obfs HTTP header too large");
                        }
                        if rbuf.read_more(&mut stream, 1024).await? == 0 {
                            bail!("unexpected EOF in simple-obfs HTTP header");
                        }
                    };

                    let mut raw_headers = [httparse::EMPTY_HEADER; 64];
                    let mut req = httparse::Request::new(&mut raw_headers);
                    req.parse(&rbuf.as_slice()[..hdr_end])?;

                    if let Some(ref exp_path) = self.config.path
                        && !exp_path.is_empty()
                        && let Some(got_uri) = req.path
                    {
                        let got_path = got_uri.split('?').next().unwrap_or(got_uri);
                        if got_path != exp_path {
                            bail!("simple-obfs HTTP path mismatch");
                        }
                    }

                    let extracted_host = req
                        .headers
                        .iter()
                        .find(|h| h.name.eq_ignore_ascii_case("Host"))
                        .and_then(|h| std::str::from_utf8(h.value).ok())
                        .and_then(normalize_obfs_host);

                    if let Some(ref exp_host) = self.config.host
                        && !exp_host.is_empty()
                    {
                        let expected =
                            normalize_obfs_host(exp_host).unwrap_or_else(|| exp_host.clone());
                        let got_host = extracted_host.as_deref().unwrap_or("");
                        if !got_host.eq_ignore_ascii_case(&expected) {
                            bail!("simple-obfs HTTP host mismatch");
                        }
                    }

                    meta.obfs_host = extracted_host;

                    rbuf.consume(hdr_end);
                    let initial_body = rbuf.take_remaining();
                    let obfs_stream = ObfsHttpServerStream::new(stream, initial_body);
                    Ok((Box::new(obfs_stream) as BoxStream, meta))
                }
                SimpleObfsMode::Tls => {
                    let mut rbuf = SlidingReadBuf::with_capacity(2048);
                    let hdr = rbuf.fill_exact(&mut stream, 5).await?;
                    if hdr[0] != 0x16 || hdr[1] != 0x03 {
                        if self.config.compatible {
                            let all = Bytes::copy_from_slice(rbuf.as_slice());
                            return Ok((PrefixedStream::boxed(all, stream), meta));
                        }
                        bail!("not a tls handshake record");
                    }

                    let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                    let full_rec = rbuf.fill_exact(&mut stream, 5 + rec_len).await?;
                    let parsed = parse_obfs_tls_client_hello(&full_rec[5..5 + rec_len])?;
                    let clean_sni = parsed.sni.as_deref().and_then(normalize_obfs_host);

                    if let Some(ref exp_host) = self.config.host
                        && !exp_host.is_empty()
                    {
                        let expected =
                            normalize_obfs_host(exp_host).unwrap_or_else(|| exp_host.clone());
                        if let Some(ref got_sni) = clean_sni
                            && !got_sni.eq_ignore_ascii_case(&expected)
                        {
                            bail!("simple-obfs TLS SNI mismatch");
                        }
                    }

                    meta.sni = clean_sni.clone();
                    meta.obfs_host = clean_sni;
                    rbuf.consume(5 + rec_len);
                    let trailing_wire = rbuf.take_remaining();

                    let obfs_stream = ObfsTlsStream::new_server(
                        stream,
                        parsed.session_id,
                        parsed.ticket_payload,
                        trailing_wire,
                    );
                    Ok((Box::new(obfs_stream) as BoxStream, meta))
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::TargetAddr;
    use crate::chain::OutboundTransportLayer;
    use crate::transport::simple_obfs::{SimpleObfsOutbound, SimpleObfsOutboundConfig};

    #[tokio::test]
    async fn test_simple_obfs_inbound_populates_meta_obfs_host_stripping_port() {
        for (mode, wire_host, expected_host) in [
            (SimpleObfsMode::Http, "user42.cdn.test:8443", "user42.cdn.test"),
            (SimpleObfsMode::Tls, "tls-user.cdn.test", "tls-user.cdn.test"),
        ] {
            let (c_raw, s_raw) = tokio::io::duplex(16 * 1024);
            let inbound = SimpleObfsInbound::new(SimpleObfsInboundConfig::new(mode));
            let outbound =
                SimpleObfsOutbound::new(SimpleObfsOutboundConfig::new(mode, wire_host));
            let target = TargetAddr::new(expected_host, 443);
            let meta = ConnectionMeta::new("127.0.0.1:34567".parse().unwrap(), "tcp");

            let mut cli = outbound
                .wrap_stream(Box::new(c_raw), &target, &meta)
                .await
                .unwrap();
            cli.write_all(b"obfs-probe").await.unwrap();
            cli.flush().await.unwrap();

            let (mut srv, out_meta) = inbound.upgrade(Box::new(s_raw), meta).await.unwrap();
            assert_eq!(out_meta.obfs_host.as_deref(), Some(expected_host));
            let mut got = [0u8; 10];
            srv.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"obfs-probe");
        }
    }
}
