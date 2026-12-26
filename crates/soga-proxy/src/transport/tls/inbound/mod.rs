pub mod ech;

use std::sync::Arc;

use anyhow::{Result, anyhow};
use arc_swap::ArcSwap;
use bytes::BytesMut;
use rustls::ServerConnection;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use self::ech::{
    EchInterceptOutcome, EchServerInterceptor, complete_native_ech_tls13_server_handshake,
};
use super::direct::DirectTlsStream;
use super::{EchTls13Credentials, lookup_ech_server_credentials, ring_crypto_provider};
use crate::prefixed::PrefixedStream;
use crate::{BoxFuture, BoxStream, ConnectionMeta, InboundTransportLayer};

/// Configuration for [`TlsInbound`].
#[derive(Clone, Debug)]
pub struct TlsInboundConfig {
    /// Hot-reloadable `ArcSwap<rustls::ServerConfig>` supporting zero-downtime ACME cert renewals.
    pub server_config: Arc<ArcSwap<rustls::ServerConfig>>,
    /// Optional RFC 9849 ECH (`0xFE0D`) HPKE interceptor.
    pub ech: Option<EchServerInterceptor>,
    /// Enable `DirectTlsStream` (`supports_vision_direct = true` on TLS 1.3) for XTLS-RPRX-Vision.
    pub enable_vision_direct: bool,
}

impl TlsInboundConfig {
    pub fn new(server_config: Arc<rustls::ServerConfig>) -> Self {
        Self {
            server_config: Arc::new(ArcSwap::from(server_config)),
            ech: None,
            enable_vision_direct: true,
        }
    }

    pub fn with_ech(mut self, ech: Option<EchServerInterceptor>) -> Self {
        self.ech = ech;
        self
    }
}

/// Inbound TLS 1.2 / TLS 1.3 transport layer integrating RFC 9849 ECH decapsulation
/// and [`DirectTlsStream`] raw TCP splice support for `XTLS-RPRX-Vision`.
#[derive(Clone, Debug)]
pub struct TlsInbound {
    config: TlsInboundConfig,
    credentials: Arc<ArcSwap<Option<EchTls13Credentials>>>,
}

impl TlsInbound {
    pub fn new(config: TlsInboundConfig) -> Self {
        let initial_cfg = config.server_config.load_full();
        let creds = lookup_ech_server_credentials(&initial_cfg);
        Self {
            config,
            credentials: Arc::new(ArcSwap::from(Arc::new(creds))),
        }
    }

    /// Explicitly attaches DER certificate chain and PKCS#8/SEC1/PKCS#1 private key credentials
    /// for native RFC 9849 TLS 1.3 ECH handshakes.
    pub fn with_cert_and_key(
        self,
        certs: Vec<CertificateDer<'static>>,
        key: &PrivateKeyDer<'_>,
    ) -> Result<Self> {
        self.reload_cert_and_key(certs, key)?;
        Ok(self)
    }

    pub fn reload_cert_and_key(
        &self,
        certs: Vec<CertificateDer<'static>>,
        key: &PrivateKeyDer<'_>,
    ) -> Result<()> {
        let signing_key = ring_crypto_provider()
            .key_provider
            .load_private_key(key.clone_key())
            .map_err(|e| anyhow!("unsupported private key for native TLS 1.3 ECH signing: {e}"))?;
        self.credentials.store(Arc::new(Some(EchTls13Credentials {
            cert_chain: certs,
            signing_key,
        })));
        Ok(())
    }

    /// Atomically swaps in a renewed `rustls::ServerConfig` (used by ACME renewal tasks).
    pub fn reload_server_config(&self, new_cfg: Arc<rustls::ServerConfig>) {
        if let Some(creds) = lookup_ech_server_credentials(&new_cfg) {
            self.credentials.store(Arc::new(Some(creds)));
        }
        self.config.server_config.store(new_cfg);
    }
}

impl InboundTransportLayer for TlsInbound {
    fn name(&self) -> &'static str {
        "tls"
    }

    fn upgrade<'a>(
        &'a self,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<(BoxStream, ConnectionMeta)>> {
        Box::pin(async move {
            let rustls_cfg = self.config.server_config.load_full();

            if let Some(ref ech_interceptor) = self.config.ech {
                match ech_interceptor.intercept_outcome(stream).await? {
                    EchInterceptOutcome::Passthrough(passthrough) => {
                        stream = passthrough;
                    }
                    EchInterceptOutcome::Accepted {
                        stream: raw_stream,
                        reconstructed_record,
                        ch_inner_hs,
                        trailing_wire,
                    } => {
                        let creds_arc = self.credentials.load_full();
                        let resolved_creds = creds_arc
                            .as_ref()
                            .clone()
                            .or_else(|| lookup_ech_server_credentials(&rustls_cfg));

                        if let Some(ref creds) = resolved_creds {
                            let out = complete_native_ech_tls13_server_handshake(
                                raw_stream,
                                &ch_inner_hs,
                                trailing_wire,
                                creds,
                                &rustls_cfg.alpn_protocols,
                            )
                            .await?;

                            meta.sni = out.inner_sni;
                            meta.alpn = out.negotiated_alpn;
                            if self.config.enable_vision_direct {
                                meta.set_vision_direct(out.vision_ctrl);
                            } else {
                                meta.clear_vision_direct();
                            }
                            return Ok((out.stream, meta));
                        }

                        tracing::warn!(
                            "TlsInbound ECH accepted ClientHelloInner but server private key credentials are unavailable for native RFC 9849 confirmation; falling back to unconfirmed inner handshake"
                        );
                        let mut replay = BytesMut::with_capacity(
                            reconstructed_record.len() + trailing_wire.len(),
                        );
                        replay.extend_from_slice(&reconstructed_record);
                        replay.extend_from_slice(&trailing_wire);
                        stream = PrefixedStream::boxed(replay.freeze(), raw_stream);
                    }
                }
            }

            let srv_conn = ServerConnection::new(rustls_cfg)
                .map_err(|e| anyhow!("failed to initialize rustls ServerConnection: {e}"))?;

            let mut tls_stream = DirectTlsStream::new_server(stream, srv_conn);
            tls_stream.complete_handshake().await?;

            meta.sni = tls_stream.server_name();
            meta.alpn = tls_stream.negotiated_alpn();
            if self.config.enable_vision_direct && tls_stream.is_tls13() {
                meta.set_vision_direct(tls_stream.direct_control());
            } else {
                meta.clear_vision_direct();
            }

            Ok((Box::new(tls_stream) as BoxStream, meta))
        })
    }
}

#[cfg(test)]
mod tests {
    use rustls::RootCertStore;
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::transport::tls::{
        VisionDirectControl, build_server_tls_config, ensure_rustls_crypto_provider,
        generate_self_signed_cert, ring_crypto_provider,
    };

    #[tokio::test]
    async fn test_tls_inbound_injects_vision_direct_on_tls13_and_clears_on_tls12() {
        ensure_rustls_crypto_provider();
        let (certs, key) = generate_self_signed_cert(&["vision.tls.local".to_string()]).unwrap();
        let srv_cfg = build_server_tls_config(certs.clone(), key, &["h2".to_string()]).unwrap();
        let inbound = TlsInbound::new(TlsInboundConfig::new(srv_cfg));

        // 1. TLS 1.3 handshake must populate `meta.vision_direct_control` and `supports_vision_direct = true`.
        {
            let mut roots = RootCertStore::empty();
            roots.add(certs[0].clone()).unwrap();
            let cli_cfg = Arc::new(
                rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            );

            let (c_raw, s_raw) = tokio::io::duplex(32 * 1024);
            let c_conn = rustls::ClientConnection::new(
                cli_cfg,
                ServerName::try_from("vision.tls.local").unwrap(),
            )
            .unwrap();
            let mut cli = DirectTlsStream::new_client(c_raw, c_conn);
            let meta = ConnectionMeta::new("127.0.0.1:40001".parse().unwrap(), "tcp");

            let (cli_hs, srv_res) =
                tokio::join!(cli.complete_handshake(), inbound.upgrade(Box::new(s_raw), meta));
            cli_hs.unwrap();
            let (mut srv_stream, srv_meta) = srv_res.unwrap();

            assert!(srv_meta.supports_vision_direct);
            let srv_ctrl = srv_meta
                .vision_direct_control
                .expect("TLS 1.3 TlsInbound must attach VisionDirectControl");

            // Switch both client and server into Vision Direct raw TCP splice via their control handles!
            cli.direct_control().enable_both_direct();
            srv_ctrl.enable_both_direct();

            cli.write_all(b"\x17\x03\x03\x00\x06direct").await.unwrap();
            let mut got = [0u8; 11];
            srv_stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"\x17\x03\x03\x00\x06direct");
        }

        // 2. TLS 1.2 handshake must clear `supports_vision_direct` and `vision_direct_control`.
        {
            let mut roots = RootCertStore::empty();
            roots.add(certs[0].clone()).unwrap();
            let cli_cfg = Arc::new(
                rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
                    .with_protocol_versions(&[&rustls::version::TLS12])
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            );

            let (c_raw, s_raw) = tokio::io::duplex(32 * 1024);
            let c_conn = rustls::ClientConnection::new(
                cli_cfg,
                ServerName::try_from("vision.tls.local").unwrap(),
            )
            .unwrap();
            let mut cli = DirectTlsStream::new_client(c_raw, c_conn);
            let mut meta = ConnectionMeta::new("127.0.0.1:40002".parse().unwrap(), "tcp");
            // Pre-populate a dummy handle to verify TLS 1.2 actively clears it.
            meta.set_vision_direct(VisionDirectControl::new());

            let (cli_hs, srv_res) =
                tokio::join!(cli.complete_handshake(), inbound.upgrade(Box::new(s_raw), meta));
            cli_hs.unwrap();
            let (_srv_stream, srv_meta) = srv_res.unwrap();

            assert!(!srv_meta.supports_vision_direct);
            assert!(srv_meta.vision_direct_control.is_none());
        }
    }
}
