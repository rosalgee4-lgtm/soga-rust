use std::sync::Arc;

use anyhow::{Result, bail};
use bytes::{Bytes, BytesMut};
use soga_crypto::TimedExactReplayFilter;
use tokio::io::AsyncWriteExt;

use super::SsrObfsKind;
use super::http::{SsrHttpServerStream, parse_ssr_http_request};
use super::ticket::{
    DEFAULT_TICKET_MAX_TIME_DIFF_SECS, SsrTicketStream, build_ticket_server_hello,
    parse_and_verify_ticket_client_hello,
};
use crate::buffer::SlidingReadBuf;
use crate::prefixed::PrefixedStream;
use crate::transport::http::find_http_header_end;
use crate::transport::simple_obfs::inbound::normalize_obfs_host;
use crate::transport::simple_obfs::{SimpleObfsInbound, SimpleObfsInboundConfig, SimpleObfsMode};
use crate::{BoxFuture, BoxStream, ConnectionMeta, InboundTransportLayer};

const MAX_SSR_HEADER_LEN: usize = 16 * 1024;

/// Configuration for [`SsrObfsInbound`].
#[derive(Clone, Debug)]
pub struct SsrObfsInboundConfig {
    pub kind: SsrObfsKind,
    pub compatible: bool,
    /// Derived SSR master key (`evp_bytes_to_key_md5(node_password, key_len)`), used by `tls1.2_ticket_auth`.
    pub master_key: Vec<u8>,
    pub obfs_param_host: Option<String>,
}

impl SsrObfsInboundConfig {
    pub fn new(kind: SsrObfsKind, master_key: Vec<u8>) -> Self {
        Self {
            kind,
            compatible: false,
            master_key,
            obfs_param_host: None,
        }
    }
}

/// Inbound ShadowsocksR transport obfuscation layer (`http_simple`, `http_post`, `tls1.2_ticket_auth`).
#[derive(Clone, Debug)]
pub struct SsrObfsInbound {
    config: SsrObfsInboundConfig,
    replay_filter: Arc<TimedExactReplayFilter>,
}

impl SsrObfsInbound {
    pub fn new(config: SsrObfsInboundConfig) -> Self {
        Self {
            config,
            replay_filter: Arc::new(TimedExactReplayFilter::new(
                DEFAULT_TICKET_MAX_TIME_DIFF_SECS,
            )),
        }
    }
}

impl InboundTransportLayer for SsrObfsInbound {
    fn name(&self) -> &'static str {
        "ssr_obfs"
    }

    fn upgrade<'a>(
        &'a self,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<(BoxStream, ConnectionMeta)>> {
        Box::pin(async move {
            meta.clear_vision_direct();
            match self.config.kind {
                SsrObfsKind::Plain => Ok((stream, meta)),

                SsrObfsKind::HttpSimple | SsrObfsKind::HttpPost => {
                    let mut rbuf = SlidingReadBuf::with_capacity(2048);
                    let probe = rbuf.fill_exact(&mut stream, 4).await?;
                    let is_http = probe.starts_with(b"GET ") || probe.starts_with(b"POST");
                    if !is_http {
                        if self.config.compatible {
                            let all = Bytes::copy_from_slice(rbuf.as_slice());
                            return Ok((PrefixedStream::boxed(all, stream), meta));
                        }
                        bail!("invalid SSR http_simple/http_post request prefix");
                    }

                    let hdr_end = loop {
                        if let Some(pos) = find_http_header_end(rbuf.as_slice()) {
                            break pos;
                        }
                        if rbuf.len() >= MAX_SSR_HEADER_LEN {
                            bail!("SSR HTTP obfs header too large");
                        }
                        if rbuf.read_more(&mut stream, 1024).await? == 0 {
                            bail!("unexpected EOF in SSR HTTP obfs header");
                        }
                    };

                    let (decoded_head, host) =
                        parse_ssr_http_request(&rbuf.as_slice()[..hdr_end])?;
                    meta.obfs_host = host.as_deref().and_then(normalize_obfs_host);
                    rbuf.consume(hdr_end);
                    let trailing = rbuf.take_remaining();

                    let mut reconstructed =
                        BytesMut::with_capacity(decoded_head.len() + trailing.len());
                    reconstructed.extend_from_slice(&decoded_head);
                    reconstructed.extend_from_slice(&trailing);

                    Ok((
                        Box::new(SsrHttpServerStream::new(stream, reconstructed.freeze()))
                            as BoxStream,
                        meta,
                    ))
                }

                SsrObfsKind::Tls12TicketAuth => {
                    let mut rbuf = SlidingReadBuf::with_capacity(2048);
                    let hdr = rbuf.fill_exact(&mut stream, 5).await?;
                    if hdr[0] != 0x16 || hdr[1] != 0x03 {
                        if self.config.compatible {
                            let all = Bytes::copy_from_slice(rbuf.as_slice());
                            return Ok((PrefixedStream::boxed(all, stream), meta));
                        }
                        bail!("tls1.2_ticket_auth client hello mismatch");
                    }

                    let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                    let full = rbuf.fill_exact(&mut stream, 5 + rec_len).await?;
                    let (session_id, sni) = parse_and_verify_ticket_client_hello(
                        &full[5..5 + rec_len],
                        &self.config.master_key,
                        Some(&self.replay_filter),
                    )?;

                    let clean_sni = sni.as_deref().and_then(normalize_obfs_host);
                    meta.sni = clean_sni.clone();
                    meta.obfs_host = clean_sni;
                    rbuf.consume(5 + rec_len);
                    let trailing = rbuf.take_remaining();

                    // Send authenticated ServerHello + ChangeCipherSpec + EncryptedFinished immediately (1-RTT ticket handshake)
                    let server_hello =
                        build_ticket_server_hello(&self.config.master_key, &session_id);
                    stream.write_all(&server_hello).await?;
                    stream.flush().await?;

                    let ticket_stream = SsrTicketStream::new_server(
                        stream,
                        trailing,
                        self.config.master_key.clone(),
                        session_id,
                        Some(Arc::clone(&self.replay_filter)),
                    );
                    Ok((Box::new(ticket_stream) as BoxStream, meta))
                }

                SsrObfsKind::SimpleObfsHttp | SsrObfsKind::SimpleObfsTls => {
                    let mode = if self.config.kind == SsrObfsKind::SimpleObfsHttp {
                        SimpleObfsMode::Http
                    } else {
                        SimpleObfsMode::Tls
                    };
                    let simple = SimpleObfsInbound::new(SimpleObfsInboundConfig {
                        mode,
                        host: None,
                        path: None,
                        compatible: self.config.compatible,
                    });
                    simple.upgrade(stream, meta).await
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use soga_crypto::aead::evp_bytes_to_key_md5;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::TargetAddr;
    use crate::chain::OutboundTransportLayer;
    use crate::transport::ssr_obfs::{SsrObfsOutbound, SsrObfsOutboundConfig};

    #[tokio::test]
    async fn test_ssr_obfs_inbound_populates_meta_obfs_host_for_http_and_ticket() {
        let master_key = evp_bytes_to_key_md5(b"ssr-multiuser-secret", 16);

        // 1. http_simple & http_post with `:port` in Host header
        for kind in [SsrObfsKind::HttpSimple, SsrObfsKind::HttpPost] {
            let (c_raw, s_raw) = tokio::io::duplex(16 * 1024);
            let inbound =
                SsrObfsInbound::new(SsrObfsInboundConfig::new(kind, master_key.clone()));
            let outbound = SsrObfsOutbound::new(SsrObfsOutboundConfig::new(
                kind,
                master_key.clone(),
                "ssr-user1.example.net:8080",
            ));
            let target = TargetAddr::new("ssr-user1.example.net", 8080);
            let meta = ConnectionMeta::new("127.0.0.1:45678".parse().unwrap(), "tcp");

            let mut cli = outbound
                .wrap_stream(Box::new(c_raw), &target, &meta)
                .await
                .unwrap();
            cli.write_all(b"ssr-iv-and-payload").await.unwrap();
            cli.flush().await.unwrap();

            let (mut srv, out_meta) = inbound.upgrade(Box::new(s_raw), meta).await.unwrap();
            assert_eq!(out_meta.obfs_host.as_deref(), Some("ssr-user1.example.net"));
            let mut got = [0u8; 18];
            srv.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"ssr-iv-and-payload");
        }

        // 2. tls1.2_ticket_auth SNI
        {
            let (c_raw, s_raw) = tokio::io::duplex(16 * 1024);
            let inbound = SsrObfsInbound::new(SsrObfsInboundConfig::new(
                SsrObfsKind::Tls12TicketAuth,
                master_key.clone(),
            ));
            let outbound = SsrObfsOutbound::new(SsrObfsOutboundConfig::new(
                SsrObfsKind::Tls12TicketAuth,
                master_key,
                "ticket-user2.example.net",
            ));
            let target = TargetAddr::new("ticket-user2.example.net", 443);
            let meta_c = ConnectionMeta::new("127.0.0.1:45679".parse().unwrap(), "tcp");
            let meta_s = meta_c.clone();

            let (cli_res, srv_res) = tokio::join!(
                outbound.wrap_stream(Box::new(c_raw), &target, &meta_c),
                inbound.upgrade(Box::new(s_raw), meta_s),
            );
            let _cli = cli_res.unwrap();
            let (_srv, out_meta) = srv_res.unwrap();
            assert_eq!(
                out_meta.obfs_host.as_deref(),
                Some("ticket-user2.example.net")
            );
            assert_eq!(out_meta.sni.as_deref(), Some("ticket-user2.example.net"));
        }
    }

    #[tokio::test]
    async fn test_ssr_obfs_fastauth_and_simple_obfs_http_tls_roundtrip() {
        assert_eq!(
            SsrObfsKind::parse_name("tls1.2_ticket_fastauth").unwrap(),
            (SsrObfsKind::Tls12TicketAuth, false)
        );
        assert_eq!(
            SsrObfsKind::parse_name("tls1.2_ticket_fastauth_compatible").unwrap(),
            (SsrObfsKind::Tls12TicketAuth, true)
        );
        assert_eq!(
            SsrObfsKind::parse_name("simple_obfs_http").unwrap(),
            (SsrObfsKind::SimpleObfsHttp, false)
        );
        assert_eq!(
            SsrObfsKind::parse_name("simple_obfs_http_compatible").unwrap(),
            (SsrObfsKind::SimpleObfsHttp, true)
        );
        assert_eq!(
            SsrObfsKind::parse_name("simple_obfs_tls").unwrap(),
            (SsrObfsKind::SimpleObfsTls, false)
        );
        assert_eq!(
            SsrObfsKind::parse_name("simple_obfs_tls_compatible").unwrap(),
            (SsrObfsKind::SimpleObfsTls, true)
        );
        assert_eq!(
            SsrObfsKind::parse_name("none").unwrap(),
            (SsrObfsKind::Plain, false)
        );

        let master_key = evp_bytes_to_key_md5(b"fastauth-simple-obfs-key", 16);

        for (obfs_name, host) in [
            ("tls1.2_ticket_fastauth", "fastauth.mu.example.com"),
            ("simple_obfs_http", "http.simple.example.com"),
            ("simple_obfs_tls", "tls.simple.example.com"),
        ] {
            let (kind, compat) = SsrObfsKind::parse_name(obfs_name).unwrap();
            let mut in_cfg = SsrObfsInboundConfig::new(kind, master_key.clone());
            in_cfg.compatible = compat;
            let inbound = SsrObfsInbound::new(in_cfg);
            let outbound = SsrObfsOutbound::new(SsrObfsOutboundConfig::new(
                kind,
                master_key.clone(),
                host,
            ));

            let (c_raw, s_raw) = tokio::io::duplex(32 * 1024);
            let target = TargetAddr::new(host, 443);
            let meta_c = ConnectionMeta::new("127.0.0.1:46000".parse().unwrap(), "tcp");
            let meta_s = meta_c.clone();

            let cli_task = async {
                let mut cli = outbound
                    .wrap_stream(Box::new(c_raw), &target, &meta_c)
                    .await
                    .unwrap();
                cli.write_all(b"ssr-obfs-uplink-frame").await.unwrap();
                cli.flush().await.unwrap();
                let mut reply = [0u8; 23];
                cli.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"ssr-obfs-downlink-frame");
            };
            let srv_task = async {
                let (mut srv, out_meta) = inbound.upgrade(Box::new(s_raw), meta_s).await.unwrap();
                assert_eq!(
                    out_meta.obfs_host.as_deref(),
                    Some(host),
                    "{obfs_name} must extract normalized meta.obfs_host"
                );
                let mut req = [0u8; 21];
                srv.read_exact(&mut req).await.unwrap();
                assert_eq!(&req, b"ssr-obfs-uplink-frame");
                srv.write_all(b"ssr-obfs-downlink-frame").await.unwrap();
                srv.flush().await.unwrap();
            };
            tokio::join!(cli_task, srv_task);
        }

        // Also verify `simple_obfs_http_compatible` passes raw non-HTTP SSR bytes straight through!
        {
            let (kind, compat) = SsrObfsKind::parse_name("simple_obfs_http_compatible").unwrap();
            let mut in_cfg = SsrObfsInboundConfig::new(kind, master_key);
            in_cfg.compatible = compat;
            let inbound = SsrObfsInbound::new(in_cfg);

            let (mut c_raw, s_raw) = tokio::io::duplex(4096);
            c_raw.write_all(b"\x9f\x12\x34raw-ssr-stream").await.unwrap();
            let (mut srv, _) = inbound
                .upgrade(
                    Box::new(s_raw),
                    ConnectionMeta::new("127.0.0.1:46001".parse().unwrap(), "tcp"),
                )
                .await
                .unwrap();
            let mut buf = [0u8; 17];
            srv.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"\x9f\x12\x34raw-ssr-stream");
        }
    }
}
