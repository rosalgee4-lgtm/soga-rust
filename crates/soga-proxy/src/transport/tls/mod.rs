pub mod direct;
pub mod inbound;
pub mod outbound;

use std::sync::{Arc, OnceLock, Weak};

use anyhow::{Context, Result, anyhow, bail};
use parking_lot::Mutex;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

pub use direct::{DirectTlsStream, VisionDirectControl};
pub use inbound::ech::{EchConfigEntry, EchServerInterceptor, generate_ech_keypair};
pub use inbound::{TlsInbound, TlsInboundConfig};
pub use outbound::{TlsOutbound, TlsOutboundConfig};

/// Certificate chain DER + loaded `SigningKey` used by [`TlsInbound`] to execute native
/// RFC 9849 TLS 1.3 ECH handshakes with authentic `ServerHello.random[24..32]` `accept_confirmation`.
#[derive(Clone, Debug)]
pub struct EchTls13Credentials {
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub signing_key: Arc<dyn rustls::sign::SigningKey>,
}

static ECH_CRED_REGISTRY: OnceLock<
    Mutex<Vec<(Weak<rustls::ServerConfig>, EchTls13Credentials)>>,
> = OnceLock::new();

pub fn register_ech_server_credentials(
    cfg: &Arc<rustls::ServerConfig>,
    creds: EchTls13Credentials,
) {
    let reg = ECH_CRED_REGISTRY.get_or_init(|| Mutex::new(Vec::new()));
    let mut guard = reg.lock();
    guard.retain(|(w, _)| w.strong_count() > 0);
    guard.push((Arc::downgrade(cfg), creds));
}

pub fn lookup_ech_server_credentials(
    cfg: &Arc<rustls::ServerConfig>,
) -> Option<EchTls13Credentials> {
    let reg = ECH_CRED_REGISTRY.get()?;
    let mut guard = reg.lock();
    guard.retain(|(w, _)| w.strong_count() > 0);
    for (w, creds) in guard.iter() {
        if let Some(strong) = w.upgrade()
            && Arc::ptr_eq(&strong, cfg)
        {
            return Some(creds.clone());
        }
    }
    None
}

#[allow(deprecated)]
pub fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Installs the `ring` crypto provider for `rustls 0.23` idempotently across threads.
pub fn ensure_rustls_crypto_provider() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Parses PEM-encoded X.509 certificate chain bytes into [`CertificateDer`] items.
pub fn parse_pem_certs(pem_bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem_bytes)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("failed to parse PEM certificate chain")?;
    if certs.is_empty() {
        bail!("no PEM certificates found");
    }
    Ok(certs)
}

/// Parses a PEM-encoded PKCS#8, PKCS#1 RSA, or SEC1 EC private key.
pub fn parse_pem_private_key(pem_bytes: &[u8]) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_slice(pem_bytes)
        .map_err(|e| anyhow!("no private key found in PEM input: {e}"))
}

/// Generates an ephemeral self-signed ECDSA P-256 `(cert_chain, private_key)` pair via `rcgen`
/// (used for `cert_mode = auto` / self-signed nodes and unit tests).
pub fn generate_self_signed_cert(
    domains: &[String],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let subject_alt_names = if domains.is_empty() {
        vec!["localhost".to_string()]
    } else {
        domains.to_vec()
    };
    let certified = rcgen::generate_simple_self_signed(subject_alt_names)
        .context("rcgen self-signed certificate generation failed")?;
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());
    Ok((vec![cert_der], key_der))
}

/// Builds a standard `Arc<rustls::ServerConfig>` with optional ALPN protocols,
/// also registering its certificate chain DER and signing key for native RFC 9849 TLS 1.3 ECH handshakes.
pub fn build_server_tls_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpn_protocols: &[String],
) -> Result<Arc<rustls::ServerConfig>> {
    ensure_rustls_crypto_provider();
    let provider = ring_crypto_provider();
    let ech_creds = provider
        .key_provider
        .load_private_key(key.clone_key())
        .ok()
        .map(|signing_key| EchTls13Credentials {
            cert_chain: certs.clone(),
            signing_key,
        });
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("invalid TLS protocol versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| anyhow!("invalid server TLS certificate/key: {e}"))?;
    cfg.alpn_protocols = alpn_protocols
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| s.as_bytes().to_vec())
        .collect();
    let arc_cfg = Arc::new(cfg);
    if let Some(creds) = ech_creds {
        register_ech_server_credentials(&arc_cfg, creds);
    }
    Ok(arc_cfg)
}
