use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use dashmap::DashMap;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use soga_config::{Conf, NodeSpec};
use soga_panel::PanelNodeConfig;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use x509_parser::prelude::{FromDer, X509Certificate};

pub mod acme;
pub mod dns_provider;
pub mod node;
pub mod self_signed;

use node::{EffectiveCertMode, resolve_node_cert_policy};

/// Normal certificate renewal check interval (`12 hours = 43,200s`).
pub const CERT_RENEWAL_CHECK_INTERVAL: Duration = Duration::from_secs(43_200);
/// Transient issuance/renewal retry backoff when no valid certificate is available (`12 minutes = 720s`).
pub const CERT_TRANSIENT_RETRY_BACKOFF: Duration = Duration::from_secs(720);

/// Resolved server X.509 certificate chain, DER/PEM private key material, and SHA-256 identity fingerprint.
#[derive(Clone, Debug)]
pub struct ResolvedTlsMaterial {
    pub certs: Vec<CertificateDer<'static>>,
    /// PKCS#8 / SEC1 / PKCS#1 DER bytes; call [`ResolvedTlsMaterial::private_key_der`] for typed `rustls` key.
    pub key_der: Vec<u8>,
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint_sha256: [u8; 32],
}

impl ResolvedTlsMaterial {
    /// Parses PEM-encoded certificate chain and private key into [`ResolvedTlsMaterial`].
    pub fn from_pem_str(cert_pem: &str, key_pem: &str) -> Result<Self> {
        use rustls::pki_types::pem::PemObject;
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("failed to parse X.509 certificate PEM")?;
        if certs.is_empty() {
            bail!("certificate PEM contains no X.509 certificates");
        }

        let parsed_key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .map_err(|e| anyhow::anyhow!("private key PEM contains no supported PKCS#8/SEC1/PKCS#1 key: {e}"))?;

        let key_der = parsed_key.secret_der().to_vec();

        let mut hasher = Sha256::new();
        for c in &certs {
            hasher.update(c.as_ref());
        }
        hasher.update(&key_der);
        let fingerprint_sha256: [u8; 32] = hasher.finalize().into();

        Ok(Self {
            certs,
            key_der,
            cert_pem: cert_pem.to_owned(),
            key_pem: key_pem.to_owned(),
            fingerprint_sha256,
        })
    }

    /// Reconstructs a `rustls::pki_types::PrivateKeyDer<'static>` from `key_pem` or `key_der`.
    pub fn private_key_der(&self) -> Result<PrivateKeyDer<'static>> {
        use rustls::pki_types::pem::PemObject;
        if !self.key_pem.is_empty()
            && let Ok(pk) = PrivateKeyDer::from_pem_slice(self.key_pem.as_bytes())
        {
            return Ok(pk);
        }
        if self.key_der.is_empty() {
            bail!("ResolvedTlsMaterial.key_der is empty");
        }
        PrivateKeyDer::try_from(self.key_der.clone())
            .map_err(|e| anyhow::anyhow!("failed to decode DER private key: {e}"))
    }
}

/// X.509 remaining lifetime inspection result ().
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertValidityStatus {
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub total_lifetime_secs: i64,
    pub remaining_secs: i64,
    pub renew_threshold_secs: i64,
    pub is_expired: bool,
    pub needs_renewal: bool,
}

/// Inspects a leaf X.509 DER certificate via `x509-parser` and triggers renewal when
/// `remaining < total_lifetime / 3` (`(not_after - not_before) / 3`).
pub fn inspect_cert_renewal(cert_der: &[u8], now_unix: i64) -> Result<CertValidityStatus> {
    let (_, x509) =
        X509Certificate::from_der(cert_der).context("failed to parse DER X.509 certificate")?;
    let not_before_unix = x509.validity().not_before.timestamp();
    let not_after_unix = x509.validity().not_after.timestamp();

    let total_lifetime_secs = (not_after_unix - not_before_unix).max(0);
    let remaining_secs = not_after_unix - now_unix;
    let renew_threshold_secs = total_lifetime_secs / 3;
    let is_expired = remaining_secs <= 0;
    let needs_renewal = remaining_secs < renew_threshold_secs;

    Ok(CertValidityStatus {
        not_before_unix,
        not_after_unix,
        total_lifetime_secs,
        remaining_secs,
        renew_threshold_secs,
        is_expired,
        needs_renewal,
    })
}

/// Atomically writes `contents` to `path` via a uniquely created `{path}.tmp` file opened directly
/// with `unix_mode` (`0o600` for secrets, `0o644` for public certificates) at `open(2)` time.
async fn atomic_write_file_with_mode(path: &Path, contents: &[u8], unix_mode: u32) -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::AsyncWriteExt;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_extension(format!(
        "{}.tmp.{}.{}",
        path.extension().and_then(|s| s.to_str()).unwrap_or("dat"),
        std::process::id(),
        seq
    ));

    // Remove any stale temporary file first, then `.create_new(true)` with explicit Unix mode
    // so an existing permissive file can never be reused and the inode is born with restricted mode.
    let _ = tokio::fs::remove_file(&tmp_path).await;

    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(unix_mode);
    }

    let mut file = opts
        .open(&tmp_path)
        .await
        .with_context(|| format!("failed to open temporary file {}", tmp_path.display()))?;

    let write_and_rename = async {
        file.write_all(contents)
            .await
            .with_context(|| format!("failed to write temporary file {}", tmp_path.display()))?;
        file.flush()
            .await
            .with_context(|| format!("failed to flush temporary file {}", tmp_path.display()))?;
        drop(file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(unix_mode);
            tokio::fs::set_permissions(&tmp_path, perms)
                .await
                .with_context(|| {
                    format!(
                        "failed to set mode {:04o} on temporary file {}",
                        unix_mode,
                        tmp_path.display()
                    )
                })?;
        }

        tokio::fs::rename(&tmp_path, path)
            .await
            .with_context(|| format!("failed to rename {} -> {}", tmp_path.display(), path.display()))?;
        Ok::<(), anyhow::Error>(())
    }
    .await;

    if let Err(err) = write_and_rename {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(err);
    }
    Ok(())
}

/// Atomically writes sensitive bytes (`0600` on Unix at file creation time) via `{path}.tmp` + `rename`.
pub(crate) async fn atomic_write_secret_file(path: &Path, contents: &[u8]) -> Result<()> {
    atomic_write_file_with_mode(path, contents, 0o600).await
}

/// Atomically persists a PEM certificate (`0644`) and private key (`0600`) pair.
pub(crate) async fn atomic_write_cert_pair(
    crt_path: &Path,
    key_path: &Path,
    cert_pem: &str,
    key_pem: &str,
) -> Result<()> {
    atomic_write_secret_file(key_path, key_pem.as_bytes()).await?;
    atomic_write_file_with_mode(crt_path, cert_pem.as_bytes(), 0o644).await?;
    Ok(())
}

/// Cross-process POSIX `flock(LOCK_EX)` guard on `{cert_dir}/acme.lock`.
struct AcmeFileLockGuard {
    file: std::fs::File,
}

impl Drop for AcmeFileLockGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            unsafe {
                let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

async fn acquire_acme_file_lock(cert_dir: &Path) -> Option<AcmeFileLockGuard> {
    let _ = tokio::fs::create_dir_all(cert_dir).await;
    let lock_path = cert_dir.join("acme.lock");
    tokio::task::spawn_blocking(move || {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .ok()?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return None;
            }
        }
        Some(AcmeFileLockGuard { file })
    })
    .await
    .ok()
    .flatten()
}

#[derive(Clone, Debug)]
struct ManagedPolicyEntry {
    policy: EffectiveCertMode,
    material: Arc<ResolvedTlsMaterial>,
    manual_mtimes: Option<(Option<SystemTime>, Option<SystemTime>)>,
}

#[derive(Clone, Copy, Debug)]
struct FailureBackoff {
    retry_after: Instant,
}

/// Central TLS certificate provisioning, `acme.lock` synchronization, and 12h/12m graded renewal manager.
pub struct CertManager {
    conf: ArcSwap<Conf>,
    acme_task_mutex: Mutex<()>,
    managed: DashMap<String, ManagedPolicyEntry>,
    node_bindings: DashMap<NodeSpec, String>,
    backoff: DashMap<String, FailureBackoff>,
}

impl CertManager {
    pub fn new(conf: Arc<Conf>) -> Arc<Self> {
        Arc::new(Self {
            conf: ArcSwap::new(conf),
            acme_task_mutex: Mutex::new(()),
            managed: DashMap::new(),
            node_bindings: DashMap::new(),
            backoff: DashMap::new(),
        })
    }

    pub fn update_conf(&self, conf: Arc<Conf>) {
        self.conf.store(conf);
    }

    /// Resolves TLS certificates for `(spec, panel_node)`.
    /// Returns `Ok(None)` if the node does not use server TLS (`tls_mode != TlsMode::Tls` and not `Hysteria`/`Anytls`).
    pub async fn resolve_for_node(
        &self,
        spec: NodeSpec,
        panel_node: &PanelNodeConfig,
    ) -> Result<Option<Arc<ResolvedTlsMaterial>>> {
        let conf = self.conf.load_full();
        let Some(policy) = resolve_node_cert_policy(&conf, spec, panel_node)? else {
            self.node_bindings.remove(&spec);
            return Ok(None);
        };

        let key = policy.cache_key();
        let material = self.resolve_policy(&key, &policy, false).await?;
        self.node_bindings.insert(spec, key);
        Ok(Some(material))
    }

    async fn load_manual_files(
        cert_file: &Path,
        key_file: &Path,
    ) -> Result<(
        Arc<ResolvedTlsMaterial>,
        (Option<SystemTime>, Option<SystemTime>),
    )> {
        let cert_meta = tokio::fs::metadata(cert_file).await.with_context(|| {
            format!("failed to stat manual cert_file '{}'", cert_file.display())
        })?;
        let key_meta = tokio::fs::metadata(key_file).await.with_context(|| {
            format!("failed to stat manual key_file '{}'", key_file.display())
        })?;
        let cert_pem = tokio::fs::read_to_string(cert_file)
            .await
            .with_context(|| format!("failed to read cert_file '{}'", cert_file.display()))?;
        let key_pem = tokio::fs::read_to_string(key_file)
            .await
            .with_context(|| format!("failed to read key_file '{}'", key_file.display()))?;
        let mat = Arc::new(ResolvedTlsMaterial::from_pem_str(&cert_pem, &key_pem)?);
        Ok((mat, (cert_meta.modified().ok(), key_meta.modified().ok())))
    }

    async fn try_load_valid_disk_cert(
        crt_path: &Path,
        key_path: &Path,
    ) -> Option<(Arc<ResolvedTlsMaterial>, CertValidityStatus)> {
        let cert_pem = tokio::fs::read_to_string(crt_path).await.ok()?;
        let key_pem = tokio::fs::read_to_string(key_path).await.ok()?;
        let mat = ResolvedTlsMaterial::from_pem_str(&cert_pem, &key_pem).ok()?;
        let leaf = mat.certs.first()?;
        let now_unix = soga_common::ntp::now_secs() as i64;
        let status = inspect_cert_renewal(leaf.as_ref(), now_unix).ok()?;
        Some((Arc::new(mat), status))
    }

    async fn resolve_policy(
        &self,
        cache_key: &str,
        policy: &EffectiveCertMode,
        background_only: bool,
    ) -> Result<Arc<ResolvedTlsMaterial>> {
        match policy {
            EffectiveCertMode::PanelInline { cert_pem, key_pem } => {
                if let Some(existing) = self.managed.get(cache_key) {
                    return Ok(Arc::clone(&existing.material));
                }
                let mat = Arc::new(ResolvedTlsMaterial::from_pem_str(cert_pem, key_pem)?);
                self.managed.insert(
                    cache_key.to_owned(),
                    ManagedPolicyEntry {
                        policy: policy.clone(),
                        material: Arc::clone(&mat),
                        manual_mtimes: None,
                    },
                );
                Ok(mat)
            }
            EffectiveCertMode::ManualFile {
                cert_file,
                key_file,
            } => {
                let cur_mtimes = (
                    tokio::fs::metadata(cert_file)
                        .await
                        .ok()
                        .and_then(|m| m.modified().ok()),
                    tokio::fs::metadata(key_file)
                        .await
                        .ok()
                        .and_then(|m| m.modified().ok()),
                );
                if let Some(existing) = self.managed.get(cache_key)
                    && existing.manual_mtimes == Some(cur_mtimes)
                    && cur_mtimes.0.is_some()
                    && cur_mtimes.1.is_some()
                {
                    return Ok(Arc::clone(&existing.material));
                }
                let (mat, mtimes) = Self::load_manual_files(cert_file, key_file).await?;
                self.managed.insert(
                    cache_key.to_owned(),
                    ManagedPolicyEntry {
                        policy: policy.clone(),
                        material: Arc::clone(&mat),
                        manual_mtimes: Some(mtimes),
                    },
                );
                Ok(mat)
            }
            EffectiveCertMode::SelfSigned {
                domains,
                cert_key_length,
                cert_dir,
            } => {
                if let Some(existing) = self.managed.get(cache_key)
                    && let Some(leaf) = existing.material.certs.first()
                    && let Ok(st) = inspect_cert_renewal(
                        leaf.as_ref(),
                        soga_common::ntp::now_secs() as i64,
                    )
                    && !st.is_expired
                    && !st.needs_renewal
                {
                    return Ok(Arc::clone(&existing.material));
                }
                let mat = Arc::new(
                    self_signed::load_or_create_self_signed(cert_dir, domains, cert_key_length)
                        .await?,
                );
                self.managed.insert(
                    cache_key.to_owned(),
                    ManagedPolicyEntry {
                        policy: policy.clone(),
                        material: Arc::clone(&mat),
                        manual_mtimes: None,
                    },
                );
                Ok(mat)
            }
            EffectiveCertMode::AcmeHttp01 { cert_dir, .. }
            | EffectiveCertMode::AcmeDns01 { cert_dir, .. } => {
                let (crt_path, key_path) = policy
                    .acme_disk_paths()
                    .expect("ACME modes always yield disk paths");

                // First lock-free check on disk certificate before acquiring `acme.lock`.
                if let Some((disk_mat, status)) =
                    Self::try_load_valid_disk_cert(&crt_path, &key_path).await
                    && !status.is_expired
                    && !status.needs_renewal
                {
                    self.managed.insert(
                        cache_key.to_owned(),
                        ManagedPolicyEntry {
                            policy: policy.clone(),
                            material: Arc::clone(&disk_mat),
                            manual_mtimes: None,
                        },
                    );
                    return Ok(disk_mat);
                }

                // Respect graded failure backoff during background renewal ticks or when a valid fallback exists.
                if let Some(bo) = self.backoff.get(cache_key)
                    && Instant::now() < bo.retry_after
                {
                    if let Some((disk_mat, status)) =
                        Self::try_load_valid_disk_cert(&crt_path, &key_path).await
                        && !status.is_expired
                    {
                        return Ok(disk_mat);
                    }
                    if background_only {
                        bail!("ACME issuance for '{cache_key}' is in retry backoff window");
                    }
                }

                // Serialize across concurrent tasks (`acme_task_mutex`) AND OS processes (`acme.lock`).
                let _task_guard = self.acme_task_mutex.lock().await;
                let _file_guard = acquire_acme_file_lock(cert_dir).await;

                // Double-Checked Disk Reload ( ->): another sibling node or process
                // may have just completed issuance while we waited on `acme.lock`!
                let pre_disk = Self::try_load_valid_disk_cert(&crt_path, &key_path).await;
                if let Some((ref disk_mat, status)) = pre_disk
                    && !status.is_expired
                    && !status.needs_renewal
                {
                    self.backoff.remove(cache_key);
                    self.managed.insert(
                        cache_key.to_owned(),
                        ManagedPolicyEntry {
                            policy: policy.clone(),
                            material: Arc::clone(disk_mat),
                            manual_mtimes: None,
                        },
                    );
                    return Ok(Arc::clone(disk_mat));
                }

                let issue_res = match policy {
                    EffectiveCertMode::AcmeHttp01 {
                        domains,
                        cert_key_length,
                        http_port,
                        acme_email,
                        directory_url,
                        cert_dir,
                    } => {
                        acme::issue_http01_certificate(
                            cert_dir,
                            domains,
                            cert_key_length,
                            *http_port,
                            acme_email.as_deref(),
                            directory_url.as_deref(),
                        )
                        .await
                    }
                    EffectiveCertMode::AcmeDns01 {
                        domains,
                        cert_key_length,
                        dns_provider,
                        dns_env,
                        acme_email,
                        directory_url,
                        cert_dir,
                    } => {
                        acme::issue_dns01_certificate(
                            cert_dir,
                            domains,
                            cert_key_length,
                            dns_provider,
                            dns_env,
                            acme_email.as_deref(),
                            directory_url.as_deref(),
                        )
                        .await
                    }
                    _ => unreachable!(),
                };

                match issue_res {
                    Ok(fresh) => {
                        let arc_mat = Arc::new(fresh);
                        self.backoff.remove(cache_key);
                        self.managed.insert(
                            cache_key.to_owned(),
                            ManagedPolicyEntry {
                                policy: policy.clone(),
                                material: Arc::clone(&arc_mat),
                                manual_mtimes: None,
                            },
                        );
                        Ok(arc_mat)
                    }
                    Err(err) => {
                        // Graded renewal failure backoff (`43,200s` if existing cert is still valid;
                        // `720s` if missing or expired).
                        if let Some((fallback_mat, status)) = pre_disk
                            && !status.is_expired
                        {
                            warn!(
                                "ACME renewal failed for '{cache_key}' ({err:#}); continuing with existing valid certificate ({}s remaining), retry in 12h",
                                status.remaining_secs
                            );
                            self.backoff.insert(
                                cache_key.to_owned(),
                                FailureBackoff {
                                    retry_after: Instant::now() + CERT_RENEWAL_CHECK_INTERVAL,
                                },
                            );
                            self.managed.insert(
                                cache_key.to_owned(),
                                ManagedPolicyEntry {
                                    policy: policy.clone(),
                                    material: Arc::clone(&fallback_mat),
                                    manual_mtimes: None,
                                },
                            );
                            return Ok(fallback_mat);
                        }

                        self.backoff.insert(
                            cache_key.to_owned(),
                            FailureBackoff {
                                retry_after: Instant::now() + CERT_TRANSIENT_RETRY_BACKOFF,
                            },
                        );
                        Err(err)
                    }
                }
            }
        }
    }

    async fn run_renewal_pass(&self) {
        let active_keys: Vec<(String, EffectiveCertMode)> = self
            .managed
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().policy.clone()))
            .collect();

        for (key, policy) in active_keys {
            if let Err(err) = self.resolve_policy(&key, &policy, true).await {
                warn!("background certificate renewal check for '{key}' failed: {err:#}");
            } else {
                info!("certificate check/refresh passed for '{key}'");
            }
        }
    }

    /// Spawns the background certificate renewal inspector (`12h` normal check interval, `12m` transient retry tick).
    pub fn spawn_renewal_loop(self: &Arc<Self>, cancel: CancellationToken) -> JoinHandle<()> {
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            // Wake every 720s (12m) so any policy in 720s retry backoff is retried promptly,
            // while healthy certificates (> 1/3 lifetime remaining) perform a fast in-memory/stat check.
            let mut ticker = tokio::time::interval(CERT_TRANSIENT_RETRY_BACKOFF);
            ticker.tick().await; // consume immediate first tick

            loop {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        break;
                    }
                    _ = ticker.tick() => {
                        mgr.run_renewal_pass().await;
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
    use soga_config::{CliArgs, ServerType, load_with_env};
    use soga_proxy::TlsMode;
    use time::{Duration as TimeDuration, OffsetDateTime};

    fn make_cert_with_window(not_before_offset_secs: i64, not_after_offset_secs: i64) -> (Vec<u8>, i64) {
        let now = OffsetDateTime::now_utc();
        let now_unix = now.unix_timestamp();
        let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec!["example.com".to_owned()]).unwrap();
        params.not_before = now + TimeDuration::seconds(not_before_offset_secs);
        params.not_after = now + TimeDuration::seconds(not_after_offset_secs);
        let cert = params.self_signed(&kp).unwrap();
        (cert.der().to_vec(), now_unix)
    }

    #[test]
    fn test_one_third_remaining_lifetime_renewal_math_for_90d_and_6d_certs() {
        // 1. Standard 90-day Let's Encrypt cert (total = 90d):
        //    - Issued 59 days ago -> 31 days remaining (>= 30d) -> NO renewal
        let day = 86_400i64;
        let (der_31d, now1) = make_cert_with_window(-59 * day, 31 * day);
        let st1 = inspect_cert_renewal(&der_31d, now1).unwrap();
        assert_eq!(st1.total_lifetime_secs, 90 * day);
        assert_eq!(st1.renew_threshold_secs, 30 * day);
        assert!(!st1.is_expired);
        assert!(!st1.needs_renewal);

        //    - Issued 61 days ago -> 29 days remaining (< 30d = 90d / 3) -> TRIGGERS renewal!
        let (der_29d, now2) = make_cert_with_window(-61 * day, 29 * day);
        let st2 = inspect_cert_renewal(&der_29d, now2).unwrap();
        assert!(!st2.is_expired);
        assert!(st2.needs_renewal);

        // 2. Short-lived 6-day Let's Encrypt cert (total = 6d, threshold = 2d):
        //    - 1.5 days remaining (< 2d) -> TRIGGERS renewal!
        let (der_6d, now3) = make_cert_with_window(-(4 * day + 12 * 3600), day + 12 * 3600);
        let st3 = inspect_cert_renewal(&der_6d, now3).unwrap();
        assert_eq!(st3.total_lifetime_secs, 6 * day);
        assert_eq!(st3.renew_threshold_secs, 2 * day);
        assert!(st3.needs_renewal);
    }

    #[tokio::test]
    async fn test_cert_manager_non_tls_vs_self_signed_and_panel_inline() {
        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("node_id=1\ncert_mode=self\ncert_domain=node.example.com"),
                &[],
            )
            .unwrap(),
        );
        let mgr = CertManager::new(conf);

        // Non-TLS VMess node -> Ok(None)
        let mut panel_node = PanelNodeConfig::new(ServerType::Vmess, 443);
        panel_node.tls_mode = TlsMode::None;
        let none_res = mgr
            .resolve_for_node(NodeSpec::new(1, ServerType::Vmess), &panel_node)
            .await
            .unwrap();
        assert!(none_res.is_none());

        // Hysteria2 node always requires server TLS even when tls_mode == None -> resolves self-signed!
        let hy_node = PanelNodeConfig::new(ServerType::Hysteria, 8443);
        let hy_mat = mgr
            .resolve_for_node(NodeSpec::new(2, ServerType::Hysteria), &hy_node)
            .await
            .unwrap()
            .expect("Hysteria must get server TLS");
        assert_eq!(hy_mat.certs.len(), 1);
        assert!(hy_mat.private_key_der().is_ok());

        // Panel-pushed inline PEM overrides cert_mode
        let inline_gen = self_signed::generate_self_signed(&["inline.example.com".to_owned()], "ec-384").unwrap();
        let mut vless_node = PanelNodeConfig::new(ServerType::Vless, 443);
        vless_node.tls_mode = TlsMode::Tls;
        vless_node.panel_cert_pem = Some(inline_gen.cert_pem.clone());
        vless_node.panel_key_pem = Some(inline_gen.key_pem.clone());

        let resolved_inline = mgr
            .resolve_for_node(NodeSpec::new(3, ServerType::Vless), &vless_node)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            resolved_inline.fingerprint_sha256,
            inline_gen.fingerprint_sha256
        );
    }

    #[tokio::test]
    async fn test_force_close_ssl_skips_cert_except_hysteria_and_tls_tunnel() {
        let conf_closed = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("node_id=1\nforce_close_ssl=true\ncert_mode=self\ncert_domain=node.example.com"),
                &[],
            )
            .unwrap(),
        );
        let mgr = CertManager::new(conf_closed);

        // VLESS / Trojan / AnyTLS with TLS enabled on panel MUST return Ok(None) when force_close_ssl=true
        let inline_gen =
            self_signed::generate_self_signed(&["inline.example.com".to_owned()], "ec-256")
                .unwrap();
        let mut vless_tls = PanelNodeConfig::new(ServerType::Vless, 443);
        vless_tls.tls_mode = TlsMode::Tls;
        vless_tls.panel_cert_pem = Some(inline_gen.cert_pem);
        vless_tls.panel_key_pem = Some(inline_gen.key_pem);
        assert!(
            mgr.resolve_for_node(NodeSpec::new(1, ServerType::Vless), &vless_tls)
                .await
                .unwrap()
                .is_none()
        );

        let anytls_node = PanelNodeConfig::new(ServerType::Anytls, 443);
        assert!(
            mgr.resolve_for_node(NodeSpec::new(2, ServerType::Anytls), &anytls_node)
                .await
                .unwrap()
                .is_none()
        );

        // Hysteria2 requires QUIC TLS 1.3 and MUST still provision server TLS even when force_close_ssl=true
        let hy_node = PanelNodeConfig::new(ServerType::Hysteria, 8443);
        assert!(
            mgr.resolve_for_node(NodeSpec::new(3, ServerType::Hysteria), &hy_node)
                .await
                .unwrap()
                .is_some()
        );

        // When a TLS/WSS/QUIC tunnel is enabled, tunnel certificate provisioning is preserved
        let conf_ws_tls_tunnel = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(
                    "node_id=1\nforce_close_ssl=true\ntunnel_enable=true\ntunnel_type=ws-tls-tunnel\ncert_mode=self\ncert_domain=tunnel.example.com",
                ),
                &[],
            )
            .unwrap(),
        );
        mgr.update_conf(conf_ws_tls_tunnel);
        assert!(
            mgr.resolve_for_node(NodeSpec::new(1, ServerType::Vless), &vless_tls)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_atomic_write_secret_file_0600_and_cert_pair_0644_modes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "soga_cert_atomic_mode_{}",
            uuid::Uuid::new_v4()
        ));
        let secret_path = dir.join("acme_account.json");
        let crt_path = dir.join("node.crt");
        let key_path = dir.join("node.key");

        atomic_write_secret_file(&secret_path, b"{\"secret\":true}")
            .await
            .unwrap();
        atomic_write_cert_pair(&crt_path, &key_path, "CERT_PEM", "KEY_PEM")
            .await
            .unwrap();

        let secret_mode = tokio::fs::metadata(&secret_path)
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let key_mode = tokio::fs::metadata(&key_path)
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let crt_mode = tokio::fs::metadata(&crt_path)
            .await
            .unwrap()
            .permissions()
            .mode()
            & 0o777;

        assert_eq!(secret_mode, 0o600);
        assert_eq!(key_mode, 0o600);
        assert_eq!(crt_mode, 0o644);
        assert_eq!(
            tokio::fs::read_to_string(&secret_path).await.unwrap(),
            "{\"secret\":true}"
        );

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
