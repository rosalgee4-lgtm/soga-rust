pub mod direct;
pub mod inbound;
pub mod outbound;

use std::sync::{Arc, OnceLock, Weak};

use anyhow::{Context, Result, anyhow, bail};
use parking_lot::Mutex;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

pub use direct::{DirectTlsStream, VisionDirectControl};
pub use inbound::ech::{
    EchConfigEntry, EchQuicServerConfig, EchServerInterceptor, generate_ech_keypair,
};
pub use inbound::{TlsInbound, TlsInboundConfig};
pub use outbound::{TlsOutbound, TlsOutboundConfig};

/// Certificate chain DER + loaded `SigningKey` used by [`TlsInbound`] and [`EchQuicServerConfig`]
/// to execute native RFC 9849 TLS 1.3 ECH handshakes with authentic `ServerHello.random[24..32]`
/// `accept_confirmation`.
#[derive(Clone, Debug)]
pub struct EchTls13Credentials {
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub signing_key: Arc<dyn rustls::sign::SigningKey>,
}

struct RegisteredEchCred {
    cfg_weak: Weak<rustls::ServerConfig>,
    resolver_weak: Weak<dyn rustls::server::ResolvesServerCert>,
    resolver_addr: usize,
    alpn_protocols: Vec<Vec<u8>>,
    creds: EchTls13Credentials,
}

impl RegisteredEchCred {
    #[inline]
    fn is_alive(&self) -> bool {
        self.cfg_weak.strong_count() > 0 || self.resolver_weak.strong_count() > 0
    }
}

static ECH_CRED_REGISTRY: OnceLock<Mutex<Vec<RegisteredEchCred>>> = OnceLock::new();

#[inline]
fn cert_resolver_addr(cfg: &rustls::ServerConfig) -> usize {
    Arc::as_ptr(&cfg.cert_resolver) as *const () as usize
}

pub fn register_ech_server_credentials(
    cfg: &Arc<rustls::ServerConfig>,
    creds: EchTls13Credentials,
) {
    let reg = ECH_CRED_REGISTRY.get_or_init(|| Mutex::new(Vec::new()));
    let mut guard = reg.lock();
    guard.retain(RegisteredEchCred::is_alive);
    guard.push(RegisteredEchCred {
        cfg_weak: Arc::downgrade(cfg),
        resolver_weak: Arc::downgrade(&cfg.cert_resolver),
        resolver_addr: cert_resolver_addr(cfg),
        alpn_protocols: cfg.alpn_protocols.clone(),
        creds,
    });
}

/// Convenience helper loading `key` via the `ring` provider and registering `(certs, signing_key)`
/// against `cfg` for both TCP TLS and QUIC RFC 9849 ECH handshakes.
pub fn register_ech_credentials_for_config(
    cfg: &Arc<rustls::ServerConfig>,
    certs: Vec<CertificateDer<'static>>,
    key: &PrivateKeyDer<'static>,
) {
    if let Ok(signing_key) = ring_crypto_provider()
        .key_provider
        .load_private_key(key.clone_key())
    {
        register_ech_server_credentials(
            cfg,
            EchTls13Credentials {
                cert_chain: certs,
                signing_key,
            },
        );
    }
}

pub fn lookup_ech_server_credentials(
    cfg: &Arc<rustls::ServerConfig>,
) -> Option<EchTls13Credentials> {
    let reg = ECH_CRED_REGISTRY.get()?;
    let mut guard = reg.lock();
    guard.retain(RegisteredEchCred::is_alive);
    for entry in guard.iter().rev() {
        if let Some(strong) = entry.cfg_weak.upgrade()
            && Arc::ptr_eq(&strong, cfg)
        {
            return Some(entry.creds.clone());
        }
    }
    let target_resolver = cert_resolver_addr(cfg);
    for entry in guard.iter().rev() {
        if entry.resolver_weak.strong_count() > 0 && entry.resolver_addr == target_resolver {
            return Some(entry.creds.clone());
        }
    }
    None
}

/// Looks up [`EchTls13Credentials`] matching `tls_cfg.cert_resolver` (surviving `ServerConfig::clone()`).
pub fn lookup_ech_credentials_for_tls_config(
    tls_cfg: &rustls::ServerConfig,
) -> Option<EchTls13Credentials> {
    let reg = ECH_CRED_REGISTRY.get()?;
    let mut guard = reg.lock();
    guard.retain(RegisteredEchCred::is_alive);
    let target_resolver = cert_resolver_addr(tls_cfg);
    for entry in guard.iter().rev() {
        if entry.resolver_weak.strong_count() > 0 && entry.resolver_addr == target_resolver {
            return Some(entry.creds.clone());
        }
    }
    None
}

pub(crate) fn lookup_ech_credentials_by_leaf_cert_or_latest(
    leaf_cert_der: Option<&[u8]>,
) -> Option<(EchTls13Credentials, Vec<Vec<u8>>)> {
    let reg = ECH_CRED_REGISTRY.get()?;
    let mut guard = reg.lock();
    guard.retain(RegisteredEchCred::is_alive);
    if let Some(leaf) = leaf_cert_der {
        for entry in guard.iter().rev() {
            if entry
                .creds
                .cert_chain
                .first()
                .is_some_and(|c| c.as_ref() == leaf)
            {
                return Some((entry.creds.clone(), entry.alpn_protocols.clone()));
            }
        }
    }
    guard
        .last()
        .map(|entry| (entry.creds.clone(), entry.alpn_protocols.clone()))
}

pub(crate) fn registered_ech_candidate_alpns() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = vec![
        b"h3".to_vec(),
        b"hq-29".to_vec(),
        b"h2".to_vec(),
        b"http/1.1".to_vec(),
    ];
    if let Some(reg) = ECH_CRED_REGISTRY.get() {
        let mut guard = reg.lock();
        guard.retain(RegisteredEchCred::is_alive);
        for entry in guard.iter() {
            for proto in &entry.alpn_protocols {
                if !proto.is_empty() && !out.iter().any(|p| p == proto) {
                    out.push(proto.clone());
                }
            }
        }
    }
    out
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
