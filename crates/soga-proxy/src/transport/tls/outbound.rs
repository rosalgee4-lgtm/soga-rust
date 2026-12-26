use std::sync::Arc;

use anyhow::{Result, anyhow};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};

use super::direct::DirectTlsStream;
use super::{ensure_rustls_crypto_provider, ring_crypto_provider};
use crate::chain::OutboundTransportLayer;
use crate::{BoxFuture, BoxStream, ConnectionMeta, TargetAddr};

/// Configuration for [`TlsOutbound`].
#[derive(Clone, Debug)]
pub struct TlsOutboundConfig {
    pub server_name: Option<String>,
    pub alpn: Vec<String>,
    pub allow_insecure: bool,
    pub extra_roots: Vec<CertificateDer<'static>>,
}

impl Default for TlsOutboundConfig {
    fn default() -> Self {
        Self {
            server_name: None,
            alpn: Vec::new(),
            allow_insecure: false,
            extra_roots: Vec::new(),
        }
    }
}

/// Outbound TLS 1.2 / 1.3 transport layer (, dispatch table) backed by [`DirectTlsStream`]
/// so outbound VLESS `XTLS-RPRX-Vision` connections also support zero-copy Direct splice.
#[derive(Clone, Debug)]
pub struct TlsOutbound {
    client_config: Arc<ClientConfig>,
    server_name_override: Option<String>,
}

impl TlsOutbound {
    pub fn new(cfg: TlsOutboundConfig) -> Result<Self> {
        ensure_rustls_crypto_provider();
        let provider = ring_crypto_provider();

        let mut client_cfg = if cfg.allow_insecure {
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .map_err(|e| anyhow!("invalid TLS versions: {e}"))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(InsecureNoCertVerifier))
                .with_no_client_auth()
        } else {
            let mut roots = RootCertStore::empty();
            for cert in cfg.extra_roots {
                roots
                    .add(cert)
                    .map_err(|e| anyhow!("invalid extra root certificate: {e}"))?;
            }
            if roots.is_empty() {
                let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                    Arc::new(default_webpki_roots()),
                    Arc::clone(&provider),
                )
                .build()
                .map_err(|e| anyhow!("failed to build WebPKI verifier: {e}"))?;
                ClientConfig::builder_with_provider(Arc::clone(&provider))
                    .with_safe_default_protocol_versions()
                    .map_err(|e| anyhow!("invalid TLS versions: {e}"))?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth()
            } else {
                ClientConfig::builder_with_provider(Arc::clone(&provider))
                    .with_safe_default_protocol_versions()
                    .map_err(|e| anyhow!("invalid TLS versions: {e}"))?
                    .with_root_certificates(roots)
                    .with_no_client_auth()
            }
        };

        client_cfg.alpn_protocols = cfg
            .alpn
            .iter()
            .filter(|a| !a.is_empty())
            .map(|a| a.as_bytes().to_vec())
            .collect();

        Ok(Self {
            client_config: Arc::new(client_cfg),
            server_name_override: cfg.server_name.filter(|s| !s.is_empty()),
        })
    }

    /// Performs the outbound TLS handshake and returns the concrete [`DirectTlsStream`]
    /// so callers (such as outbound VLESS Vision) can inspect `is_tls13()` and `direct_control()`.
    pub async fn connect_direct(
        &self,
        stream: BoxStream,
        target: &TargetAddr,
    ) -> Result<DirectTlsStream<BoxStream>> {
        let sni_str = self
            .server_name_override
            .clone()
            .unwrap_or_else(|| target.host.host_str());
        let server_name = ServerName::try_from(sni_str.clone())
            .map_err(|_| anyhow!("invalid TLS SNI server name '{sni_str}'"))?;

        let conn = ClientConnection::new(Arc::clone(&self.client_config), server_name)
            .map_err(|e| anyhow!("failed to initialize rustls ClientConnection: {e}"))?;
        let mut tls_stream = DirectTlsStream::new_client(stream, conn);
        tls_stream.complete_handshake().await?;
        Ok(tls_stream)
    }
}

impl OutboundTransportLayer for TlsOutbound {
    fn name(&self) -> &'static str {
        "tls"
    }

    fn wrap_stream<'a>(
        &'a self,
        stream: BoxStream,
        target: &'a TargetAddr,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let tls_stream = self.connect_direct(stream, target).await?;
            Ok(Box::new(tls_stream) as BoxStream)
        })
    }

    fn wrap_stream_with_vision<'a>(
        &'a self,
        stream: BoxStream,
        target: &'a TargetAddr,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<(BoxStream, Option<Arc<super::direct::VisionDirectControl>>)>> {
        Box::pin(async move {
            let tls_stream = self.connect_direct(stream, target).await?;
            let ctrl = tls_stream.is_tls13().then(|| tls_stream.direct_control());
            Ok((Box::new(tls_stream) as BoxStream, ctrl))
        })
    }
}

fn default_webpki_roots() -> RootCertStore {
    let mut store = RootCertStore::empty();
    // Load OS/system PEM bundle if present on standard Unix paths (`/etc/ssl/cert.pem` on macOS/BSD,
    // `/etc/ssl/certs/ca-certificates.crt` on Debian/Ubuntu/Alpine, `/etc/pki/tls/certs/ca-bundle.crt` on RHEL).
    for path in [
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ] {
        if let Ok(bytes) = std::fs::read(path) {
            use rustls::pki_types::pem::PemObject;
            for cert in CertificateDer::pem_slice_iter(&bytes).flatten() {
                let _ = store.add(cert);
            }
            if !store.is_empty() {
                break;
            }
        }
    }
    store
}

#[derive(Debug)]
struct InsecureNoCertVerifier;

impl ServerCertVerifier for InsecureNoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use rustls::ServerConnection;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::transport::tls::{build_server_tls_config, generate_self_signed_cert};

    #[tokio::test]
    async fn test_tls_outbound_wrap_stream_with_vision_returns_control_for_tls13() {
        ensure_rustls_crypto_provider();
        let (certs, key) = generate_self_signed_cert(&["vision-out.example.com".to_string()]).unwrap();
        let srv_cfg = build_server_tls_config(certs.clone(), key, &["h2".to_string()]).unwrap();

        let outbound = TlsOutbound::new(TlsOutboundConfig {
            server_name: Some("vision-out.example.com".to_string()),
            alpn: vec!["h2".to_string()],
            allow_insecure: false,
            extra_roots: certs,
        })
        .unwrap();

        let (c_raw, s_raw) = tokio::io::duplex(32 * 1024);
        let mut srv = DirectTlsStream::new_server(s_raw, ServerConnection::new(srv_cfg).unwrap());
        let target = TargetAddr::new("vision-out.example.com", 443);
        let meta = ConnectionMeta::new("127.0.0.1:44444".parse().unwrap(), "tcp");

        let (cli_res, srv_hs) = tokio::join!(
            outbound.wrap_stream_with_vision(Box::new(c_raw), &target, &meta),
            srv.complete_handshake(),
        );
        srv_hs.unwrap();
        let (mut cli_box, cli_ctrl) = cli_res.unwrap();
        let cli_ctrl = cli_ctrl.expect("TLS 1.3 outbound must expose VisionDirectControl");

        cli_ctrl.enable_both_direct();
        srv.direct_control().enable_both_direct();

        cli_box.write_all(b"raw-vision-splice-ok").await.unwrap();
        cli_box.flush().await.unwrap();

        let mut got = [0u8; 20];
        srv.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"raw-vision-splice-ok");
    }
}
