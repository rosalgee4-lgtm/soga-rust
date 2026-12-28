use std::path::Path;
use std::sync::{Arc, OnceLock, Weak};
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

        let signing_key = soga_proxy::transport::tls::ring_crypto_provider()
            .key_provider
            .load_private_key(parsed_key.clone_key())
            .map_err(|e| anyhow::anyhow!("failed to load private key material: {e}"))?;
        rustls::sign::CertifiedKey::new(certs.clone(), signing_key)
            .keys_match()
            .map_err(|e| {
                anyhow::anyhow!("leaf certificate public key does not match private key: {e}")
            })?;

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

struct BgRenewalGuard {
    mgr: Arc<CertManager>,
    key: String,
}

impl Drop for BgRenewalGuard {
    fn drop(&mut self) {
        self.mgr.bg_renewing.remove(&self.key);
    }
}

/// Central TLS certificate provisioning, `acme.lock` synchronization, and 12h/12m graded renewal manager.
pub struct CertManager {
    conf: ArcSwap<Conf>,
    acme_task_mutex: Mutex<()>,
    managed: DashMap<String, ManagedPolicyEntry>,
    node_bindings: DashMap<NodeSpec, String>,
    pending_bindings: DashMap<NodeSpec, String>,
    fallback_nodes: DashMap<NodeSpec, ()>,
    backoff: DashMap<String, FailureBackoff>,
    bg_renewing: DashMap<String, ()>,
    weak_self: OnceLock<Weak<Self>>,
}

impl CertManager {
    pub fn new(conf: Arc<Conf>) -> Arc<Self> {
        let mgr = Arc::new(Self {
            conf: ArcSwap::new(conf),
            acme_task_mutex: Mutex::new(()),
            managed: DashMap::new(),
            node_bindings: DashMap::new(),
            pending_bindings: DashMap::new(),
            fallback_nodes: DashMap::new(),
            backoff: DashMap::new(),
            bg_renewing: DashMap::new(),
            weak_self: OnceLock::new(),
        });
        let _ = mgr.weak_self.set(Arc::downgrade(&mgr));
        mgr
    }

    pub fn update_conf(&self, conf: Arc<Conf>) {
        let prev = self.conf.load_full();
        let cert_changed =
            prev.cert != conf.cert || prev.log.log_file_dir != conf.log.log_file_dir;
        self.conf.store(conf);
        if cert_changed {
            self.backoff.clear();
        }
    }

    fn is_key_referenced(&self, key: &str) -> bool {
        self.node_bindings
            .iter()
            .any(|entry| entry.value() == key)
            || self
                .pending_bindings
                .iter()
                .any(|entry| entry.value() == key)
    }

    fn prune_key_if_unreferenced(&self, key: &str) {
        if !self.is_key_referenced(key) {
            self.managed.remove(key);
            self.backoff.remove(key);
        }
    }

    /// Unbinds `spec` when a node stops or is removed, pruning any certificate policy entry
    /// no longer referenced by any active node so stale certificates are never renewed in the background.
    pub fn remove_node(&self, spec: &NodeSpec) {
        self.fallback_nodes.remove(spec);
        let old_pending = self.pending_bindings.remove(spec).map(|(_, k)| k);
        let old_active = self.node_bindings.remove(spec).map(|(_, k)| k);
        if let Some(old_key) = old_active {
            self.prune_key_if_unreferenced(&old_key);
        }
        if let Some(pend_key) = old_pending {
            self.prune_key_if_unreferenced(&pend_key);
        }
    }

    fn spawn_async_renewal(&self, key: String, policy: EffectiveCertMode) {
        let Some(mgr) = self.weak_self.get().and_then(Weak::upgrade) else {
            return;
        };
        if self.bg_renewing.insert(key.clone(), ()).is_some() {
            return;
        }
        tokio::spawn(async move {
            let _guard = BgRenewalGuard {
                mgr: Arc::clone(&mgr),
                key: key.clone(),
            };
            if !mgr.is_key_referenced(&key) {
                mgr.prune_key_if_unreferenced(&key);
                return;
            }
            match mgr.resolve_policy(&key, &policy, true, false).await {
                Ok(_) => info!("background async certificate renewal completed for '{key}'"),
                Err(err) => warn!("background async certificate renewal failed for '{key}': {err:#}"),
            }
        });
    }

    /// Resolves TLS certificates for `(spec, panel_node)`.
    /// Returns `Ok(None)` if the node does not use server TLS (`tls_mode != TlsMode::Tls` and not `Hysteria`/`Anytls`).
    pub async fn resolve_for_node(
        &self,
        spec: NodeSpec,
        panel_node: &PanelNodeConfig,
    ) -> Result<Option<Arc<ResolvedTlsMaterial>>> {
        self.resolve_for_node_with_mode(spec, panel_node, false)
            .await
    }

    /// Resolves TLS certificates for `(spec, panel_node)`, optionally avoiding foreground ACME blocking
    /// when `non_blocking_if_missing_or_expired == true` (used for running nodes that already hold an active
    /// TLS listener so expired/missing disk certificates schedule background issuance without stalling pulls).
    pub async fn resolve_for_node_with_mode(
        &self,
        spec: NodeSpec,
        panel_node: &PanelNodeConfig,
        non_blocking_if_missing_or_expired: bool,
    ) -> Result<Option<Arc<ResolvedTlsMaterial>>> {
        let conf = self.conf.load_full();
        let Some(mut policy) = resolve_node_cert_policy(&conf, spec, panel_node)? else {
            self.remove_node(&spec);
            return Ok(None);
        };

        // `P5` + `R4` + `S1`:
        // - Allow falling back to local `soga.conf` certificate policy during initial startup
        //   (`!non_blocking_if_missing_or_expired`) OR when this node is ALREADY running on the
        //   local fallback certificate (`was_using_fallback`), so fallback ACME certificates stay
        //   registered for renewal and topology hot-rebinds continue working (`S1`).
        // - Forbid switching a running node that previously loaded a real panel certificate over
        //   to a local `self`-signed fallback during transient cert-file rotation (`R4`).
        let was_using_fallback = self.fallback_nodes.contains_key(&spec);
        let mut used_fallback = false;
        if (!non_blocking_if_missing_or_expired || was_using_fallback)
            && let EffectiveCertMode::ManualFile {
                ref cert_file,
                ref key_file,
            } = policy
            && (panel_node.cert_file_override.is_some()
                || panel_node.key_file_override.is_some()
                || panel_node.cert_mode_override.is_some())
            && (!cert_file.exists() || !key_file.exists())
        {
            let mut local_only = panel_node.clone();
            local_only.cert_mode_override = None;
            local_only.cert_file_override = None;
            local_only.key_file_override = None;
            if let Ok(Some(fallback_policy)) = resolve_node_cert_policy(&conf, spec, &local_only) {
                let fallback_usable = match &fallback_policy {
                    EffectiveCertMode::ManualFile {
                        cert_file: lc,
                        key_file: lk,
                    } => lc.exists() && lk.exists(),
                    _ => true,
                };
                if fallback_usable {
                    if !was_using_fallback {
                        warn!(
                            "{spec} panel manual cert/key ('{}', '{}') not found on disk; falling back to local certificate policy",
                            cert_file.display(),
                            key_file.display()
                        );
                    }
                    policy = fallback_policy;
                    used_fallback = true;
                }
            }
        }

        let key = policy.cache_key();
        let is_acme = matches!(
            policy,
            EffectiveCertMode::AcmeHttp01 { .. } | EffectiveCertMode::AcmeDns01 { .. }
        );
        if is_acme && non_blocking_if_missing_or_expired {
            if let Some(prev_pend) = self.pending_bindings.insert(spec, key.clone())
                && prev_pend != key
            {
                self.prune_key_if_unreferenced(&prev_pend);
            }
        }

        // Only commit `node_bindings` and prune the previous active certificate key AFTER the new
        // certificate material resolves successfully (`S1`).
        let material = self
            .resolve_policy(&key, &policy, false, non_blocking_if_missing_or_expired)
            .await?;

        if used_fallback {
            self.fallback_nodes.insert(spec, ());
        } else {
            self.fallback_nodes.remove(&spec);
        }
        let prev_pend = self.pending_bindings.remove(&spec).map(|(_, k)| k);
        if let Some(prev_key) = self.node_bindings.insert(spec, key.clone())
            && prev_key != key
        {
            self.prune_key_if_unreferenced(&prev_key);
        }
        if let Some(pk) = prev_pend
            && pk != key
        {
            self.prune_key_if_unreferenced(&pk);
        }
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
        non_blocking_if_missing_or_expired: bool,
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

                // First lock-free check on disk certificate before touching backoff or `acme.lock`.
                if let Some((disk_mat, status)) =
                    Self::try_load_valid_disk_cert(&crt_path, &key_path).await
                    && !status.is_expired
                {
                    if !background_only || self.is_key_referenced(cache_key) {
                        self.managed.insert(
                            cache_key.to_owned(),
                            ManagedPolicyEntry {
                                policy: policy.clone(),
                                material: Arc::clone(&disk_mat),
                                manual_mtimes: None,
                            },
                        );
                    }
                    if !status.needs_renewal {
                        self.backoff.remove(cache_key);
                        return Ok(disk_mat);
                    }
                    // Existing certificate is still valid (`!is_expired`) but within `< 1/3` renewal window:
                    // trigger non-blocking background renewal for foreground node resolution!
                    if !background_only {
                        let in_backoff = self
                            .backoff
                            .get(cache_key)
                            .is_some_and(|bo| Instant::now() < bo.retry_after);
                        if !in_backoff {
                            self.spawn_async_renewal(cache_key.to_owned(), policy.clone());
                        }
                        return Ok(disk_mat);
                    }
                }

                // Enforce graded failure backoff (`720s` when missing/expired, `12h` when valid fallback exists)
                // for BOTH background ticks and foreground `resolve_for_node` calls so 60s panel pulls
                // never hammer Let's Encrypt during transient failures.
                let backoff_remaining = self.backoff.get(cache_key).and_then(|bo| {
                    let now = Instant::now();
                    (now < bo.retry_after).then(|| bo.retry_after.saturating_duration_since(now))
                });
                if let Some(rem) = backoff_remaining {
                    if let Some((disk_mat, status)) =
                        Self::try_load_valid_disk_cert(&crt_path, &key_path).await
                        && !status.is_expired
                    {
                        return Ok(disk_mat);
                    }
                    bail!(
                        "ACME issuance for '{cache_key}' is in retry backoff window ({}s remaining)",
                        rem.as_secs().max(1)
                    );
                }

                if !background_only && non_blocking_if_missing_or_expired {
                    self.spawn_async_renewal(cache_key.to_owned(), policy.clone());
                    bail!("ACME renewal scheduled asynchronously for running node '{cache_key}'");
                }

                // Serialize across concurrent tasks (`acme_task_mutex`) AND OS processes (`acme.lock`).
                let _task_guard = self.acme_task_mutex.lock().await;
                let _file_guard = acquire_acme_file_lock(cert_dir).await;

                // Double-Checked Disk Reload ( ->): another sibling node or process
                // may have just completed issuance (or entered backoff) while we waited on `acme.lock`!
                let pre_disk = Self::try_load_valid_disk_cert(&crt_path, &key_path).await;
                if let Some((ref disk_mat, status)) = pre_disk
                    && !status.is_expired
                    && !status.needs_renewal
                {
                    self.backoff.remove(cache_key);
                    if !background_only || self.is_key_referenced(cache_key) {
                        self.managed.insert(
                            cache_key.to_owned(),
                            ManagedPolicyEntry {
                                policy: policy.clone(),
                                material: Arc::clone(disk_mat),
                                manual_mtimes: None,
                            },
                        );
                    }
                    return Ok(Arc::clone(disk_mat));
                }

                let post_lock_backoff = self.backoff.get(cache_key).and_then(|bo| {
                    let now = Instant::now();
                    (now < bo.retry_after).then(|| bo.retry_after.saturating_duration_since(now))
                });
                if let Some(rem) = post_lock_backoff {
                    if let Some((disk_mat, status)) = pre_disk
                        && !status.is_expired
                    {
                        return Ok(disk_mat);
                    }
                    bail!(
                        "ACME issuance for '{cache_key}' is in retry backoff window ({}s remaining)",
                        rem.as_secs().max(1)
                    );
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
                        if !background_only || self.is_key_referenced(cache_key) {
                            self.managed.insert(
                                cache_key.to_owned(),
                                ManagedPolicyEntry {
                                    policy: policy.clone(),
                                    material: Arc::clone(&arc_mat),
                                    manual_mtimes: None,
                                },
                            );
                        }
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
                            if !background_only || self.is_key_referenced(cache_key) {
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
                            }
                            return Ok(fallback_mat);
                        }

                        if !background_only || self.is_key_referenced(cache_key) {
                            self.backoff.insert(
                                cache_key.to_owned(),
                                FailureBackoff {
                                    retry_after: Instant::now() + CERT_TRANSIENT_RETRY_BACKOFF,
                                },
                            );
                        }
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
            if !self.is_key_referenced(&key) {
                self.prune_key_if_unreferenced(&key);
                continue;
            }
            if let Err(err) = self.resolve_policy(&key, &policy, true, false).await {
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

    #[tokio::test]
    async fn test_acme_720s_foreground_backoff_and_non_blocking_async_renewal() {
        let dir = std::env::temp_dir().join(format!(
            "soga_cert_backoff_async_{}",
            uuid::Uuid::new_v4()
        ));
        tokio::fs::create_dir_all(&dir).await.unwrap();

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(&format!(
                    "node_id=1\nlog_file_dir={}\ncert_mode=dns\ndns_provider=cloudflare",
                    dir.display()
                )),
                &[],
            )
            .unwrap(),
        );
        let mgr = CertManager::new(conf);
        let spec1 = NodeSpec::new(1, ServerType::Vless);

        // 1. No valid cert on disk: 1st resolve_for_node fails offline (missing Cloudflare credentials) and sets 720s backoff.
        let mut pnode_missing = PanelNodeConfig::new(ServerType::Vless, 443);
        pnode_missing.tls_mode = TlsMode::Tls;
        pnode_missing.host = "backoff-check.example.com".to_owned();

        let err1 = mgr
            .resolve_for_node(spec1, &pnode_missing)
            .await
            .unwrap_err();
        assert!(
            err1.to_string().contains("Cloudflare") || err1.to_string().contains("CF_"),
            "unexpected 1st error: {err1:#}"
        );

        // Subsequent foreground `resolve_for_node` calls (e.g. 60s panel pull) MUST hit the 720s retry backoff!
        let err2 = mgr
            .resolve_for_node(spec1, &pnode_missing)
            .await
            .unwrap_err();
        assert!(
            err2.to_string().contains("in retry backoff window"),
            "foreground resolve_for_node must honor 720s backoff, got: {err2:#}"
        );

        // 2. Valid disk cert inside `< 1/3` renewal window (20d left out of 90d):
        //    Foreground `resolve_for_node` MUST return immediately with existing cert without blocking
        //    even while `acme_task_mutex` is held, and trigger background async renewal!
        let now = OffsetDateTime::now_utc();
        let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params =
            CertificateParams::new(vec!["async-renew.example.com".to_owned()]).unwrap();
        params.not_before = now - TimeDuration::days(70);
        params.not_after = now + TimeDuration::days(20);
        let cert = params.self_signed(&kp).unwrap();
        let cert_pem = cert.pem();
        let key_pem = kp.serialize_pem();
        let expected_mat = ResolvedTlsMaterial::from_pem_str(&cert_pem, &key_pem).unwrap();

        atomic_write_cert_pair(
            &dir.join("async-renew.example.com.crt"),
            &dir.join("async-renew.example.com.key"),
            &cert_pem,
            &key_pem,
        )
        .await
        .unwrap();

        let spec2 = NodeSpec::new(2, ServerType::Vless);
        let mut pnode_renew = PanelNodeConfig::new(ServerType::Vless, 443);
        pnode_renew.tls_mode = TlsMode::Tls;
        pnode_renew.host = "async-renew.example.com".to_owned();

        let acme_lock_hold = mgr.acme_task_mutex.lock().await;
        let returned_mat = tokio::time::timeout(
            Duration::from_millis(200),
            mgr.resolve_for_node(spec2, &pnode_renew),
        )
        .await
        .expect("resolve_for_node must not block on background < 1/3 renewal")
        .unwrap()
        .expect("existing valid cert returned");
        assert_eq!(
            returned_mat.fingerprint_sha256,
            expected_mat.fingerprint_sha256
        );

        // Release `acme_task_mutex` so the spawned background renewal task proceeds (and fails fast on occupied_port)
        drop(acme_lock_hold);
        for _ in 0..40 {
            if mgr
                .backoff
                .iter()
                .any(|e| e.key().contains("async-renew.example.com"))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            mgr.backoff
                .iter()
                .any(|e| e.key().contains("async-renew.example.com")),
            "background async renewal task must have run and recorded 12h backoff on transient failure"
        );

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn test_cert_manager_prunes_unreferenced_policies_on_domain_change_tls_disable_and_remove() {
        let dir = std::env::temp_dir().join(format!(
            "soga_cert_prune_{}",
            uuid::Uuid::new_v4()
        ));
        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(&format!(
                    "node_id=1\nlog_file_dir={}\ncert_mode=self",
                    dir.display()
                )),
                &[],
            )
            .unwrap(),
        );
        let mgr = CertManager::new(conf);
        let spec1 = NodeSpec::new(1, ServerType::Vless);
        let spec2 = NodeSpec::new(2, ServerType::Trojan);

        let mut p1 = PanelNodeConfig::new(ServerType::Vless, 443);
        p1.tls_mode = TlsMode::Tls;
        p1.host = "old-domain.example.com".to_owned();
        mgr.resolve_for_node(spec1, &p1).await.unwrap();
        assert_eq!(mgr.managed.len(), 1);
        assert!(
            mgr.managed
                .iter()
                .any(|e| e.key().contains("old-domain.example.com"))
        );

        // 1. Node 1 switches domain -> old-domain is immediately pruned from `managed`!
        p1.host = "shared-domain.example.com".to_owned();
        mgr.resolve_for_node(spec1, &p1).await.unwrap();
        assert_eq!(mgr.managed.len(), 1);
        assert!(
            !mgr.managed
                .iter()
                .any(|e| e.key().contains("old-domain.example.com"))
        );

        // 2. Node 2 shares `shared-domain.example.com`; removing Node 1 keeps policy alive for Node 2
        let mut p2 = PanelNodeConfig::new(ServerType::Trojan, 8443);
        p2.tls_mode = TlsMode::Tls;
        p2.host = "shared-domain.example.com".to_owned();
        mgr.resolve_for_node(spec2, &p2).await.unwrap();
        assert_eq!(mgr.managed.len(), 1);

        mgr.remove_node(&spec1);
        assert_eq!(mgr.managed.len(), 1);

        // 3. Node 2 disables TLS -> last reference dropped, `managed` becomes empty!
        p2.tls_mode = TlsMode::None;
        assert!(mgr.resolve_for_node(spec2, &p2).await.unwrap().is_none());
        assert!(mgr.managed.is_empty());

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn test_mismatched_cert_key_rejected_and_running_node_non_blocking_acme_plus_backoff_reset() {
        // 1. (#6) Mismatched leaf certificate and private key MUST fail upfront in `from_pem_str`
        //    and `resolve_for_node`.
        let pair_a =
            self_signed::generate_self_signed(&["a.example.com".to_owned()], "ec-256").unwrap();
        let pair_b =
            self_signed::generate_self_signed(&["a.example.com".to_owned()], "ec-256").unwrap();
        let mismatch_err =
            ResolvedTlsMaterial::from_pem_str(&pair_a.cert_pem, &pair_b.key_pem).unwrap_err();
        assert!(
            mismatch_err.to_string().contains("does not match private key"),
            "unexpected mismatch error: {mismatch_err:#}"
        );

        let dir = std::env::temp_dir().join(format!(
            "soga_cert_nonblocking_reset_{}",
            uuid::Uuid::new_v4()
        ));
        tokio::fs::create_dir_all(&dir).await.unwrap();

        let conf1 = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(&format!(
                    "node_id=1\nlog_file_dir={}\ncert_mode=dns\ndns_provider=cloudflare",
                    dir.display()
                )),
                &[],
            )
            .unwrap(),
        );
        let mgr = CertManager::new(Arc::clone(&conf1));
        let spec = NodeSpec::new(10, ServerType::Vless);

        // Panel inline with mismatched PEM also fails cleanly in `resolve_for_node`
        let mut p_inline_bad = PanelNodeConfig::new(ServerType::Vless, 443);
        p_inline_bad.tls_mode = TlsMode::Tls;
        p_inline_bad.panel_cert_pem = Some(pair_a.cert_pem.clone());
        p_inline_bad.panel_key_pem = Some(pair_b.key_pem.clone());
        assert!(mgr.resolve_for_node(spec, &p_inline_bad).await.is_err());

        // 2. (#30) Running node (`non_blocking_if_missing_or_expired = true`) with expired disk cert:
        //    Hold `acme_task_mutex` to simulate a slow 25-minute DNS-01 job, and verify
        //    `resolve_for_node_with_mode(..., true)` returns immediately without blocking!
        let now = OffsetDateTime::now_utc();
        let kp_exp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut exp_params =
            CertificateParams::new(vec!["expired-live.example.com".to_owned()]).unwrap();
        exp_params.not_before = now - TimeDuration::days(91);
        exp_params.not_after = now - TimeDuration::days(1);
        let exp_cert = exp_params.self_signed(&kp_exp).unwrap();
        atomic_write_cert_pair(
            &dir.join("expired-live.example.com.crt"),
            &dir.join("expired-live.example.com.key"),
            &exp_cert.pem(),
            &kp_exp.serialize_pem(),
        )
        .await
        .unwrap();

        let mut p_live = PanelNodeConfig::new(ServerType::Vless, 443);
        p_live.tls_mode = TlsMode::Tls;
        p_live.host = "expired-live.example.com".to_owned();

        let mutex_guard = mgr.acme_task_mutex.lock().await;
        let nb_err = tokio::time::timeout(
            Duration::from_millis(200),
            mgr.resolve_for_node_with_mode(spec, &p_live, true),
        )
        .await
        .expect("resolve_for_node_with_mode(..., true) must never block on acme_task_mutex")
        .unwrap_err();
        assert!(
            nb_err
                .to_string()
                .contains("ACME renewal scheduled asynchronously for running node"),
            "unexpected non-blocking error: {nb_err:#}"
        );

        // Release `acme_task_mutex` so the spawned background renewal finishes and enters 720s backoff
        drop(mutex_guard);
        for _ in 0..40 {
            if !mgr.backoff.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(mgr.backoff.len(), 1);

        // 3. (N22) Unchanged `conf.cert` reload keeps backoff; modifying `conf.cert` clears backoff immediately!
        let conf_same_cert = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(&format!(
                    "node_id=2\nlog_file_dir={}\ncert_mode=dns\ndns_provider=cloudflare",
                    dir.display()
                )),
                &[],
            )
            .unwrap(),
        );
        mgr.update_conf(conf_same_cert);
        assert_eq!(mgr.backoff.len(), 1);

        let conf_updated_cert = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(&format!(
                    "node_id=2\nlog_file_dir={}\ncert_mode=dns\ndns_provider=alidns",
                    dir.display()
                )),
                &[],
            )
            .unwrap(),
        );
        mgr.update_conf(conf_updated_cert);
        assert!(
            mgr.backoff.is_empty(),
            "updating conf.cert on SIGUSR1 must clear ACME failure backoff immediately"
        );

        // Once valid cert is written to disk, `resolve_for_node_with_mode(..., true)` picks it up immediately
        let fresh = self_signed::generate_self_signed(
            &["expired-live.example.com".to_owned()],
            "ec-256",
        )
        .unwrap();
        atomic_write_cert_pair(
            &dir.join("expired-live.example.com.crt"),
            &dir.join("expired-live.example.com.key"),
            &fresh.cert_pem,
            &fresh.key_pem,
        )
        .await
        .unwrap();
        let loaded = mgr
            .resolve_for_node_with_mode(spec, &p_live, true)
            .await
            .unwrap()
            .expect("fresh disk cert loaded");
        assert_eq!(loaded.fingerprint_sha256, fresh.fingerprint_sha256);

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn test_r4_running_node_missing_panel_manual_cert_does_not_fallback_to_self_signed() {
        let dir = std::env::temp_dir().join(format!(
            "soga_cert_r4_s1_fallback_{}",
            uuid::Uuid::new_v4()
        ));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(&format!(
                    "node_id=9\nlog_file_dir={}\ncert_mode=self\ncert_domain=local-self.example.com",
                    dir.display()
                )),
                &[],
            )
            .unwrap(),
        );
        let mgr = CertManager::new(conf);

        // Part A (`P5` + `S1`): Node `spec_fb` starts when panel `cert_file` does not exist on disk ->
        // falls back to local policy on startup (`P5`), AND on subsequent running-node pulls (`true`)
        // MUST continue using and retaining the fallback binding for renewal (`S1`) until the real panel
        // file actually appears on disk!
        let spec_fb = NodeSpec::new(9, ServerType::Vless);
        let fb_crt = dir.join("panel-missing-later-present.crt");
        let fb_key = dir.join("panel-missing-later-present.key");
        let mut pnode_fb = PanelNodeConfig::new(ServerType::Vless, 443);
        pnode_fb.tls_mode = TlsMode::Tls;
        pnode_fb.host = "panel-fb.example.com".to_owned();
        pnode_fb.cert_mode_override = Some("file".to_owned());
        pnode_fb.cert_file_override = Some(fb_crt.to_string_lossy().into_owned());
        pnode_fb.key_file_override = Some(fb_key.to_string_lossy().into_owned());

        let startup_mat = mgr
            .resolve_for_node_with_mode(spec_fb, &pnode_fb, false)
            .await
            .expect("initial startup should fall back to local policy when panel cert file does not exist")
            .expect("expected local fallback TLS material");
        let fb_bound_key = mgr
            .node_bindings
            .get(&spec_fb)
            .expect("fallback node binding recorded")
            .clone();
        assert!(mgr.managed.contains_key(&fb_bound_key));

        let second_pull_mat = mgr
            .resolve_for_node_with_mode(spec_fb, &pnode_fb, true)
            .await
            .expect("running node already on fallback must keep resolving fallback policy (S1)")
            .expect("expected fallback TLS material on running pull");
        assert_eq!(second_pull_mat.fingerprint_sha256, startup_mat.fingerprint_sha256);
        assert_eq!(
            mgr.node_bindings.get(&spec_fb).as_deref().map(String::as_str),
            Some(fb_bound_key.as_str()),
            "fallback certificate must remain bound in node_bindings and managed for renewal (S1)"
        );
        assert!(mgr.managed.contains_key(&fb_bound_key));

        // Once the panel's real `cert_file` / `key_file` finally appears on disk, `spec_fb` switches to it!
        let panel_real =
            self_signed::generate_self_signed(&["panel-fb.example.com".to_owned()], "ec-256")
                .unwrap();
        atomic_write_cert_pair(&fb_crt, &fb_key, &panel_real.cert_pem, &panel_real.key_pem)
            .await
            .unwrap();
        let promoted_mat = mgr
            .resolve_for_node_with_mode(spec_fb, &pnode_fb, true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(promoted_mat.fingerprint_sha256, panel_real.fingerprint_sha256);
        assert!(!mgr.fallback_nodes.contains_key(&spec_fb));

        // Part B (`R4` + `S1` delayed rebind): Node `spec_real` starts with an EXISTING real panel cert file;
        // when that file transiently disappears during external rotation while running (`true`), it MUST
        // return `Err` (never downgrading to self-signed `R4`) AND preserve `node_bindings` / `managed`!
        let spec_real = NodeSpec::new(10, ServerType::Vless);
        let rot_crt = dir.join("rotating-real.crt");
        let rot_key = dir.join("rotating-real.key");
        let real_pair =
            self_signed::generate_self_signed(&["panel-rot.example.com".to_owned()], "ec-256")
                .unwrap();
        atomic_write_cert_pair(&rot_crt, &rot_key, &real_pair.cert_pem, &real_pair.key_pem)
            .await
            .unwrap();

        let mut pnode_real = PanelNodeConfig::new(ServerType::Vless, 8443);
        pnode_real.tls_mode = TlsMode::Tls;
        pnode_real.host = "panel-rot.example.com".to_owned();
        pnode_real.cert_mode_override = Some("file".to_owned());
        pnode_real.cert_file_override = Some(rot_crt.to_string_lossy().into_owned());
        pnode_real.key_file_override = Some(rot_key.to_string_lossy().into_owned());

        let loaded_real = mgr
            .resolve_for_node_with_mode(spec_real, &pnode_real, false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded_real.fingerprint_sha256, real_pair.fingerprint_sha256);
        let real_bound_key = mgr.node_bindings.get(&spec_real).unwrap().clone();

        // Simulate transient missing file mid-rotation while node is running
        tokio::fs::remove_file(&rot_crt).await.unwrap();
        let live_res = mgr.resolve_for_node_with_mode(spec_real, &pnode_real, true).await;
        assert!(
            live_res.is_err(),
            "running node on real panel cert must return Err instead of swapping to self-signed fallback (R4)"
        );
        assert_eq!(
            mgr.node_bindings.get(&spec_real).as_deref().map(String::as_str),
            Some(real_bound_key.as_str()),
            "failed resolution must not overwrite node_bindings or prune active certificate entry (S1)"
        );
        assert!(mgr.managed.contains_key(&real_bound_key));

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
