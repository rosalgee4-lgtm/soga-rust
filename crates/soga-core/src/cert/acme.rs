use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use dashmap::DashMap;
use hyper::body::{Body, Frame};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use super::dns_provider::build_dns_provider;
use super::self_signed::{resolve_ecdsa_alg, sanitize_domain_filename};
use super::{ResolvedTlsMaterial, atomic_write_cert_pair, atomic_write_secret_file};

#[path = "acme/dns01.rs"]
pub mod dns01;

const HTTP01_TOTAL_TIMEOUT: Duration = Duration::from_secs(180);
const DNS01_TOTAL_TIMEOUT: Duration = Duration::from_secs(1500);
const HTTP01_CONN_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP01_MAX_BUF_BYTES: usize = 8192;
const ACME_CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";

/// Minimal zero-dependency `hyper::body::Body` wrapping a single [`Bytes`] chunk for the standalone HTTP-01 server.
pub struct BytesReplyBody(Option<Bytes>);

impl BytesReplyBody {
    pub fn from_bytes(b: impl Into<Bytes>) -> Self {
        Self(Some(b.into()))
    }

    pub fn empty() -> Self {
        Self(None)
    }
}

impl Body for BytesReplyBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(self.0.take().map(Frame::data).map(Ok))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_none()
    }
}

/// Validates a single HTTP-01 challenge token (`RFC 8555`: base64url characters `[A-Za-z0-9_-]`).
fn is_valid_acme_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 256
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Handles a single incoming HTTP-01 challenge request (`GET /.well-known/acme-challenge/{token}`).
pub fn handle_http01_request(
    req: &Request<impl Body>,
    tokens: &DashMap<String, String>,
) -> Response<BytesReplyBody> {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(BytesReplyBody::from_bytes("method not allowed"))
            .unwrap();
    }

    let path = req.uri().path();
    if path.len() > 1024 {
        return Response::builder()
            .status(StatusCode::URI_TOO_LONG)
            .body(BytesReplyBody::from_bytes("request too large"))
            .unwrap();
    }

    if let Some(token) = path.strip_prefix(ACME_CHALLENGE_PREFIX)
        && is_valid_acme_token(token)
        && let Some(key_auth) = tokens.get(token)
    {
        let body = if req.method() == Method::HEAD {
            BytesReplyBody::empty()
        } else {
            BytesReplyBody::from_bytes(Bytes::from(key_auth.value().clone()))
        };
        return Response::builder()
            .status(StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/octet-stream")
            .body(body)
            .unwrap();
    }

    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(BytesReplyBody::from_bytes("not found"))
        .unwrap()
}

/// Binds and spawns a temporary standalone HTTP-01 `hyper` server on `http_port` (default `80`).
/// Automatically tears down the listener socket when `stop_token` is cancelled.
pub async fn spawn_http01_challenge_server(
    http_port: u16,
    tokens: Arc<DashMap<String, String>>,
    stop_token: CancellationToken,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = match TcpListener::bind(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], http_port)))
        .await
    {
        Ok(l) => l,
        Err(_) => TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], http_port)))
            .await
            .with_context(|| {
                format!("failed to bind ACME HTTP-01 challenge server on port {http_port}")
            })?,
    };
    let bound_addr = listener.local_addr()?;
    info!("ACME HTTP-01 temporary challenge server listening on {bound_addr}");

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_token.cancelled() => {
                    break;
                }
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
                        continue;
                    };
                    let tokens_ref = Arc::clone(&tokens);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req| {
                            let resp = handle_http01_request(&req, &tokens_ref);
                            async move { Ok::<_, Infallible>(resp) }
                        });
                        let mut builder = http1::Builder::new();
                        builder.max_buf_size(HTTP01_MAX_BUF_BYTES);
                        builder.keep_alive(false);
                        let conn = builder.serve_connection(io, svc);
                        let _ = tokio::time::timeout(HTTP01_CONN_TIMEOUT, conn).await;
                    });
                }
            }
        }
    });

    Ok((bound_addr, handle))
}

pub const ACME_ACCOUNT_FILENAME: &str = "acme_account.json";
const LEGACY_ACME_ACCOUNT_FILENAME: &str = "account_credentials.json";

pub fn acme_account_paths(cert_dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    (
        cert_dir.join(ACME_ACCOUNT_FILENAME),
        cert_dir.join(LEGACY_ACME_ACCOUNT_FILENAME),
    )
}

/// Loads persisted ACME account credentials from `{cert_dir}/acme_account.json` (with read-only fallback to legacy `account_credentials.json`),
pub async fn load_or_create_acme_account(
    cert_dir: &Path,
    acme_email: Option<&str>,
    directory_url: &str,
) -> Result<Account> {
    let (primary_path, legacy_path) = acme_account_paths(cert_dir);

    for candidate in [&primary_path, &legacy_path] {
        if let Ok(json_str) = tokio::fs::read_to_string(candidate).await
            && let Ok(creds) = serde_json::from_str::<AccountCredentials>(&json_str)
        {
            match Account::builder()
                .context("failed to initialize ACME HTTP client")?
                .from_credentials(creds)
                .await
            {
                Ok(account) => return Ok(account),
                Err(err) => {
                    warn!(
                        "failed to restore ACME account from {}: {err}; registering fresh account",
                        candidate.display()
                    );
                }
            }
        }
    }

    let mailto_storage: Option<String> = acme_email
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|email| {
            if email.starts_with("mailto:") {
                email.to_owned()
            } else {
                format!("mailto:{email}")
            }
        });
    let contacts: Vec<&str> = mailto_storage.iter().map(String::as_str).collect();

    let new_acc = NewAccount {
        contact: &contacts,
        terms_of_service_agreed: true,
        only_return_existing: false,
    };

    let (account, credentials) = Account::builder()
        .context("failed to initialize ACME HTTP client")?
        .create(&new_acc, directory_url.to_owned(), None)
        .await
        .context("failed to register ACME account with directory")?;

    let serialized = serde_json::to_string_pretty(&credentials)
        .context("failed to serialize ACME account credentials")?;
    atomic_write_secret_file(&primary_path, serialized.as_bytes())
        .await
        .with_context(|| {
            format!(
                "failed to persist ACME account credentials to {}",
                primary_path.display()
            )
        })?;

    Ok(account)
}

/// Generates an ECDSA (`ec-256` or `ec-384`) Certificate Signing Request (DER) and PEM private key
/// using `rcgen`, finalizes `order`, and polls until the PEM certificate chain is issued.
pub async fn finalize_order_with_ecdsa_csr(
    order: &mut Order,
    domains: &[String],
    cert_key_length: &str,
) -> Result<(String, String)> {
    let alg = resolve_ecdsa_alg(cert_key_length)?;
    let key_pair =
        KeyPair::generate_for(alg).context("failed to generate ACME ECDSA private key")?;

    let mut params =
        CertificateParams::new(domains.to_vec()).context("invalid ACME CSR domain list")?;
    params.distinguished_name = DistinguishedName::new();
    let csr = params
        .serialize_request(&key_pair)
        .context("failed to serialize ACME ECDSA CSR")?;

    order
        .finalize_csr(csr.der())
        .await
        .context("ACME order finalize_csr failed")?;

    let retry = RetryPolicy::new()
        .initial_delay(Duration::from_secs(1))
        .backoff(1.5)
        .timeout(Duration::from_secs(120));
    let cert_chain_pem = order
        .poll_certificate(&retry)
        .await
        .context("ACME poll_certificate failed")?;
    let key_pem = key_pair.serialize_pem();
    Ok((cert_chain_pem, key_pem))
}

/// Validates and normalizes ACME target domain names (rejecting bare IP literals, which Let's Encrypt
/// standard DNS/HTTP orders or wildcard HTTP-01 orders cannot satisfy).
pub fn normalize_acme_domains(raw_domains: &[String], allow_wildcard: bool) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for raw in raw_domains {
        for part in raw.split(',') {
            let trimmed = part.trim().trim_end_matches('.').to_ascii_lowercase();
            if trimmed.is_empty() {
                continue;
            }
            if IpAddr::from_str(&trimmed).is_ok() {
                bail!("ACME certificate issuance requires a DNS domain name, got IP '{trimmed}'");
            }
            if trimmed.starts_with("*.") && !allow_wildcard {
                bail!(
                    "wildcard domain '{trimmed}' requires cert_mode=dns (HTTP-01 cannot issue wildcard certificates)"
                );
            }
            let ascii = if let Some(rest) = trimmed.strip_prefix("*.") {
                let puny = idna::domain_to_ascii(rest)
                    .map_err(|_| anyhow::anyhow!("invalid wildcard domain '{trimmed}'"))?;
                format!("*.{puny}")
            } else {
                idna::domain_to_ascii(&trimmed)
                    .map_err(|_| anyhow::anyhow!("invalid domain '{trimmed}'"))?
            };
            if !ascii.contains('.') {
                bail!("ACME domain '{ascii}' must be a fully-qualified domain name");
            }
            if !out.contains(&ascii) {
                out.push(ascii);
            }
        }
    }
    if out.is_empty() {
        bail!("cert_domain is empty; ACME issuance requires at least one domain");
    }
    Ok(out)
}

/// Full ACME **HTTP-01** certificate issuance lifecycle ( +) with 180s timeout
/// and atomic `{domain}.{crt,key}` persistence.
pub async fn issue_http01_certificate(
    cert_dir: &Path,
    raw_domains: &[String],
    cert_key_length: &str,
    http_port: u16,
    acme_email: Option<&str>,
    directory_url_override: Option<&str>,
) -> Result<ResolvedTlsMaterial> {
    let domains = normalize_acme_domains(raw_domains, false)?;
    let dir_url = directory_url_override.unwrap_or_else(|| LetsEncrypt::Production.url());

    let tokens: Arc<DashMap<String, String>> = Arc::new(DashMap::new());
    let stop_srv = CancellationToken::new();
    let (_bound, srv_handle) =
        spawn_http01_challenge_server(http_port, Arc::clone(&tokens), stop_srv.clone()).await?;

    let outcome = tokio::time::timeout(HTTP01_TOTAL_TIMEOUT, async {
        let account = load_or_create_acme_account(cert_dir, acme_email, dir_url).await?;
        let identifiers: Vec<Identifier> = domains
            .iter()
            .map(|d| Identifier::Dns(d.clone()))
            .collect();
        let mut order = account
            .new_order(&NewOrder::new(&identifiers))
            .await
            .context("failed to create ACME HTTP-01 order")?;

        {
            let mut auths = order.authorizations();
            while let Some(auth_res) = auths.next().await {
                let mut auth = auth_res.context("failed to fetch ACME authorization")?;
                match auth.status {
                    AuthorizationStatus::Valid => continue,
                    AuthorizationStatus::Pending => {}
                    other => bail!("unexpected ACME authorization status: {other:?}"),
                }
                let domain = auth.identifier().to_string();
                let mut challenge = auth.challenge(ChallengeType::Http01).ok_or_else(|| {
                    anyhow::anyhow!("ACME server did not offer http-01 challenge for '{domain}'")
                })?;
                let token = challenge.token.clone();
                let key_auth = challenge.key_authorization().as_str().to_owned();
                tokens.insert(token, key_auth);
                challenge
                    .set_ready()
                    .await
                    .context("failed to mark ACME http-01 challenge ready")?;
            }
        }

        let retry = RetryPolicy::new()
            .initial_delay(Duration::from_secs(1))
            .backoff(1.5)
            .timeout(Duration::from_secs(120));
        let status = order
            .poll_ready(&retry)
            .await
            .context("ACME HTTP-01 order poll_ready failed")?;
        if status != OrderStatus::Ready {
            bail!("ACME HTTP-01 order entered unexpected status {status:?}");
        }

        finalize_order_with_ecdsa_csr(&mut order, &domains, cert_key_length).await
    })
    .await;

    stop_srv.cancel();
    let _ = srv_handle.await;

    let (cert_pem, key_pem) = outcome
        .map_err(|_| anyhow::anyhow!("ACME HTTP-01 issuance timed out after 180s"))??;

    let safe_primary = sanitize_domain_filename(&domains[0]);
    let crt_path = cert_dir.join(format!("{safe_primary}.crt"));
    let key_path = cert_dir.join(format!("{safe_primary}.key"));
    atomic_write_cert_pair(&crt_path, &key_path, &cert_pem, &key_pem).await?;

    ResolvedTlsMaterial::from_pem_str(&cert_pem, &key_pem)
}

/// Full ACME **DNS-01** certificate issuance lifecycle across all 7 DNS providers,
/// with DoH propagation polling, guaranteed TXT cleanup, 1500s timeout, and atomic `{domain}.{crt,key}` persistence.
pub async fn issue_dns01_certificate(
    cert_dir: &Path,
    raw_domains: &[String],
    cert_key_length: &str,
    dns_provider_name: &str,
    dns_env: &HashMap<String, String>,
    acme_email: Option<&str>,
    directory_url_override: Option<&str>,
) -> Result<ResolvedTlsMaterial> {
    let domains = normalize_acme_domains(raw_domains, true)?;
    if dns_provider_name.trim().is_empty() {
        bail!("cert_mode is 'dns' but dns_provider is empty");
    }
    let provider = build_dns_provider(dns_provider_name, dns_env)?;
    let dir_url = directory_url_override.unwrap_or_else(|| LetsEncrypt::Production.url());

    let (cert_pem, key_pem) = tokio::time::timeout(DNS01_TOTAL_TIMEOUT, async {
        let account = load_or_create_acme_account(cert_dir, acme_email, dir_url).await?;
        let identifiers: Vec<Identifier> = domains
            .iter()
            .map(|d| Identifier::Dns(d.clone()))
            .collect();
        let mut order = account
            .new_order(&NewOrder::new(&identifiers))
            .await
            .context("failed to create ACME DNS-01 order")?;

        dns01::fulfill_dns01_order(&mut order, &provider).await?;
        finalize_order_with_ecdsa_csr(&mut order, &domains, cert_key_length).await
    })
    .await
    .map_err(|_| anyhow::anyhow!("ACME DNS-01 issuance timed out after 1500s"))??;

    let safe_primary = sanitize_domain_filename(&domains[0]);
    let crt_path = cert_dir.join(format!("{safe_primary}.crt"));
    let key_path = cert_dir.join(format!("{safe_primary}.key"));
    atomic_write_cert_pair(&crt_path, &key_path, &cert_pem, &key_pem).await?;

    ResolvedTlsMaterial::from_pem_str(&cert_pem, &key_pem)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_http01_standalone_hyper_server_serves_token_and_404s_others() {
        let tokens = Arc::new(DashMap::new());
        tokens.insert(
            "valid_token_abc-123".to_owned(),
            "valid_token_abc-123.thumbprint_xyz".to_owned(),
        );
        let cancel = CancellationToken::new();
        let (addr, handle) =
            spawn_http01_challenge_server(0, Arc::clone(&tokens), cancel.clone())
                .await
                .unwrap();

        let client = soga_common::http::default_client();
        let target = SocketAddr::new(IpAddr::from([127, 0, 0, 1]), addr.port());

        let ok_resp = client
            .get(format!(
                "http://{target}/.well-known/acme-challenge/valid_token_abc-123"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        assert_eq!(
            ok_resp.text().await.unwrap(),
            "valid_token_abc-123.thumbprint_xyz"
        );

        let missing_resp = client
            .get(format!(
                "http://{target}/.well-known/acme-challenge/unknown_token"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);

        cancel.cancel();
        handle.await.unwrap();
    }

    #[test]
    fn test_acme_account_filename_uses_acme_account_json_as_primary() {
        let dir = Path::new("/etc/soga/certs");
        let (primary, legacy) = acme_account_paths(dir);
        assert_eq!(primary, dir.join("acme_account.json"));
        assert_eq!(legacy, dir.join("account_credentials.json"));

        // Verify IDN domain normalized by `normalize_acme_domains` produces the exact same disk stem
        // as `sanitize_domain_filename` on raw Unicode input.
        let norm = normalize_acme_domains(&["中文.com".to_owned()], false).unwrap();
        assert_eq!(norm, vec!["xn--fiq228c.com"]);
        assert_eq!(
            sanitize_domain_filename(&norm[0]),
            sanitize_domain_filename("中文.com")
        );

        let norm_wc = normalize_acme_domains(&["*.中文.com".to_owned()], true).unwrap();
        assert_eq!(norm_wc, vec!["*.xn--fiq228c.com"]);
        assert_eq!(
            sanitize_domain_filename(&norm_wc[0]),
            sanitize_domain_filename("*.中文.com")
        );
    }
}
