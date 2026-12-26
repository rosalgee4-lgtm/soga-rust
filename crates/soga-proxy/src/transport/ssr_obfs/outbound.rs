use anyhow::{Result, bail};
use rand::RngCore;
use tokio::io::AsyncWriteExt;

use super::SsrObfsKind;
use super::http::SsrHttpClientStream;
use super::ticket::{
    SsrTicketStream, build_ticket_client_hello, verify_ticket_server_hello_flight,
};
use crate::buffer::SlidingReadBuf;
use crate::chain::OutboundTransportLayer;
use crate::transport::simple_obfs::{SimpleObfsMode, SimpleObfsOutbound, SimpleObfsOutboundConfig};
use crate::{BoxFuture, BoxStream, ConnectionMeta, TargetAddr};

/// Configuration for [`SsrObfsOutbound`].
#[derive(Clone, Debug)]
pub struct SsrObfsOutboundConfig {
    pub kind: SsrObfsKind,
    pub master_key: Vec<u8>,
    pub host: String,
    pub path: String,
}

impl SsrObfsOutboundConfig {
    pub fn new(kind: SsrObfsKind, master_key: Vec<u8>, host: impl Into<String>) -> Self {
        Self {
            kind,
            master_key,
            host: host.into(),
            path: "/".to_string(),
        }
    }
}

/// Outbound ShadowsocksR transport obfuscation layer (`http_simple`, `http_post`, `tls1.2_ticket_auth`).
#[derive(Clone, Debug)]
pub struct SsrObfsOutbound {
    config: SsrObfsOutboundConfig,
}

impl SsrObfsOutbound {
    pub fn new(config: SsrObfsOutboundConfig) -> Self {
        Self { config }
    }
}

impl OutboundTransportLayer for SsrObfsOutbound {
    fn name(&self) -> &'static str {
        "ssr_obfs"
    }

    fn wrap_stream<'a>(
        &'a self,
        mut stream: BoxStream,
        target: &'a TargetAddr,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let host = if !self.config.host.is_empty() {
                self.config.host.clone()
            } else {
                target.host.host_str()
            };

            match self.config.kind {
                SsrObfsKind::Plain => Ok(stream),

                SsrObfsKind::HttpSimple => Ok(Box::new(SsrHttpClientStream::new(
                    stream,
                    false,
                    host,
                    self.config.path.clone(),
                )) as BoxStream),

                SsrObfsKind::HttpPost => Ok(Box::new(SsrHttpClientStream::new(
                    stream,
                    true,
                    host,
                    self.config.path.clone(),
                )) as BoxStream),

                SsrObfsKind::Tls12TicketAuth => {
                    let mut session_id = [0u8; 32];
                    rand::thread_rng().fill_bytes(&mut session_id);

                    let ch = build_ticket_client_hello(
                        &self.config.master_key,
                        &session_id,
                        &host,
                    );
                    stream.write_all(&ch).await?;
                    stream.flush().await?;

                    // Read & verify complete ServerHello + ChangeCipherSpec + Finished flight & trailing 10B HMAC-SHA1
                    let mut rbuf = SlidingReadBuf::with_capacity(512);
                    let sh_hdr = rbuf.fill_exact(&mut stream, 5).await?;
                    if sh_hdr[0] != 0x16 || sh_hdr[1] != 0x03 {
                        bail!("invalid SSR tls1.2_ticket_auth ServerHello record header");
                    }
                    let sh_len = u16::from_be_bytes([sh_hdr[3], sh_hdr[4]]) as usize;
                    let after_ccs_fin_hdr = 5 + sh_len + 6 + 5;
                    let hdrs_slice = rbuf.fill_exact(&mut stream, after_ccs_fin_hdr).await?;
                    let fin_hdr_off = 5 + sh_len + 6;
                    if hdrs_slice[fin_hdr_off] != 0x16 || hdrs_slice[fin_hdr_off + 1] != 0x03 {
                        bail!("invalid SSR tls1.2_ticket_auth Server Finished record header");
                    }
                    let fin_len = u16::from_be_bytes([
                        hdrs_slice[fin_hdr_off + 3],
                        hdrs_slice[fin_hdr_off + 4],
                    ]) as usize;
                    if !(10..=256).contains(&fin_len) {
                        bail!("invalid SSR tls1.2_ticket_auth Server Finished length {fin_len}");
                    }
                    let total_flight_len = after_ccs_fin_hdr + fin_len;
                    let full_flight = rbuf.fill_exact(&mut stream, total_flight_len).await?;
                    verify_ticket_server_hello_flight(
                        &full_flight[..total_flight_len],
                        &self.config.master_key,
                        &session_id,
                    )?;

                    rbuf.consume(total_flight_len);
                    let trailing = rbuf.take_remaining();

                    Ok(Box::new(SsrTicketStream::new_client(
                        stream,
                        trailing,
                        self.config.master_key.clone(),
                        session_id,
                    )) as BoxStream)
                }

                SsrObfsKind::SimpleObfsHttp | SsrObfsKind::SimpleObfsTls => {
                    let mode = if self.config.kind == SsrObfsKind::SimpleObfsHttp {
                        SimpleObfsMode::Http
                    } else {
                        SimpleObfsMode::Tls
                    };
                    let simple = SimpleObfsOutbound::new(SimpleObfsOutboundConfig {
                        mode,
                        host,
                        path: self.config.path.clone(),
                    });
                    simple.wrap_stream(stream, target, _meta).await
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
    use crate::transport::ssr_obfs::{SsrObfsInbound, SsrObfsInboundConfig};
    use crate::InboundTransportLayer;

    #[tokio::test]
    async fn test_ssr_obfs_http_simple_and_tls12_ticket_auth_roundtrip() {
        let master_key = evp_bytes_to_key_md5(b"ssr-secret-password", 16);

        for kind in [
            SsrObfsKind::HttpSimple,
            SsrObfsKind::HttpPost,
            SsrObfsKind::Tls12TicketAuth,
        ] {
            let (c_raw, s_raw) = tokio::io::duplex(32 * 1024);
            let inbound =
                SsrObfsInbound::new(SsrObfsInboundConfig::new(kind, master_key.clone()));
            let outbound = SsrObfsOutbound::new(SsrObfsOutboundConfig::new(
                kind,
                master_key.clone(),
                "microsoft.com",
            ));

            let target = TargetAddr::new("microsoft.com", 443);
            let meta1 = ConnectionMeta::new("127.0.0.1:40000".parse().unwrap(), "tcp");
            let meta2 = meta1.clone();

            let (cli_res, srv_res) = tokio::join!(
                outbound.wrap_stream(Box::new(c_raw), &target, &meta1),
                async {
                    if kind == SsrObfsKind::Tls12TicketAuth {
                        inbound.upgrade(Box::new(s_raw), meta2).await
                    } else {
                        Ok((Box::new(s_raw) as BoxStream, meta2))
                    }
                }
            );

            let mut cli = cli_res.unwrap();
            if kind == SsrObfsKind::Tls12TicketAuth {
                let (mut srv, _) = srv_res.unwrap();
                cli.write_all(b"ssr-auth-chain-a-payload").await.unwrap();
                cli.flush().await.unwrap();

                let mut buf = [0u8; 24];
                srv.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ssr-auth-chain-a-payload");

                srv.write_all(b"ssr-server-reply").await.unwrap();
                srv.flush().await.unwrap();

                let mut r = [0u8; 16];
                cli.read_exact(&mut r).await.unwrap();
                assert_eq!(&r, b"ssr-server-reply");
            } else {
                let (raw_s, m2) = srv_res.unwrap();
                cli.write_all(b"0123456789abcdef-ssr-head-body").await.unwrap();
                cli.flush().await.unwrap();

                let (mut srv, _) = inbound.upgrade(raw_s, m2).await.unwrap();
                let mut got = [0u8; 30];
                srv.read_exact(&mut got).await.unwrap();
                assert_eq!(&got, b"0123456789abcdef-ssr-head-body");

                srv.write_all(b"http-simple-ok").await.unwrap();
                srv.flush().await.unwrap();

                let mut r = [0u8; 14];
                cli.read_exact(&mut r).await.unwrap();
                assert_eq!(&r, b"http-simple-ok");
            }
        }
    }
}
