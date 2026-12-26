use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::Result;
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};
use soga_common::http::{EtagCache, fetch_with_etag, try_default_client};
use soga_config::{Conf, RulePathsConf};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

/// Local rule/config file stat polling interval (`5s`).
pub const LOCAL_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Remote HTTP(S) subscription polling interval (`60s` = `12 * 5s`).
pub const REMOTE_POLL_INTERVAL: Duration = Duration::from_secs(60);

/// Identifier for the 4 hot-reloadable configuration / rule slots.
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WatchSlot {
    DnsConfig = 0,
    BlockList = 1,
    WhiteList = 2,
    Routes = 3,
}

impl WatchSlot {
    pub const ALL: [Self; 4] = [
        Self::DnsConfig,
        Self::BlockList,
        Self::WhiteList,
        Self::Routes,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DnsConfig => "dns_config",
            Self::BlockList => "block_list",
            Self::WhiteList => "white_list",
            Self::Routes => "routes",
        }
    }
}

/// Active data source for a [`WatchSlot`]. When a remote URL is configured, it takes precedence over the local file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchSource {
    LocalFile(PathBuf),
    RemoteUrl(String),
}

impl WatchSource {
    pub fn from_rule_paths(paths: &RulePathsConf, slot: WatchSlot) -> Self {
        let (file, url) = match slot {
            WatchSlot::DnsConfig => (&paths.dns_config_file, &paths.dns_config_url),
            WatchSlot::BlockList => (&paths.block_list_file, &paths.block_list_url),
            WatchSlot::WhiteList => (&paths.white_list_file, &paths.white_list_url),
            WatchSlot::Routes => (&paths.routes_file, &paths.routes_url),
        };
        if !url.trim().is_empty() {
            Self::RemoteUrl(url.trim().to_string())
        } else {
            Self::LocalFile(PathBuf::from(file.trim()))
        }
    }

    pub const fn is_remote(&self) -> bool {
        matches!(self, Self::RemoteUrl(_))
    }

    pub fn display_target(&self) -> String {
        match self {
            Self::LocalFile(p) => p.display().to_string(),
            Self::RemoteUrl(u) => u.clone(),
        }
    }
}

pub type ReloadCallback = Arc<dyn Fn(Arc<[u8]>) -> Result<()> + Send + Sync>;

#[derive(Clone, Debug)]
struct SlotCacheState {
    source: WatchSource,
    initialized: bool,
    file_missing: bool,
    clear_on_missing: bool,
    last_mtime_size: Option<(Option<SystemTime>, u64)>,
    last_sha256: [u8; 32],
    last_content: Arc<[u8]>,
}

impl SlotCacheState {
    fn new(source: WatchSource) -> Self {
        Self {
            source,
            initialized: false,
            file_missing: false,
            clear_on_missing: false,
            last_mtime_size: None,
            last_sha256: [0u8; 32],
            last_content: Arc::from(&b""[..]),
        }
    }
}

#[inline]
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Unified local-file (`5s(mtime, size)` stat + SHA-256/byte-diff) and remote-URL
/// (`60s` HTTP/HTTPS `Cache-Control: no-cache` + ETag + byte-diff) hot reloader.
pub struct ConfigWatcher {
    slots: [Mutex<SlotCacheState>; 4],
    callbacks: [RwLock<Vec<ReloadCallback>>; 4],
    etag_cache: EtagCache,
    http_client: Option<reqwest::Client>,
    local_interval: Duration,
    remote_every_n_ticks: u64,
}

impl std::fmt::Debug for ConfigWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigWatcher")
            .field("local_interval", &self.local_interval)
            .field("remote_every_n_ticks", &self.remote_every_n_ticks)
            .finish()
    }
}

impl ConfigWatcher {
    pub fn new(conf: &Conf) -> Arc<Self> {
        Self::with_intervals(conf, LOCAL_POLL_INTERVAL, REMOTE_POLL_INTERVAL)
    }

    pub fn with_intervals(
        conf: &Conf,
        local_interval: Duration,
        remote_interval: Duration,
    ) -> Arc<Self> {
        let local_iv = local_interval.max(Duration::from_millis(20));
        let ratio = (remote_interval.as_millis() / local_iv.as_millis()).max(1) as u64;

        let paths = &conf.rule_paths;
        let slots = [
            Mutex::new(SlotCacheState::new(WatchSource::from_rule_paths(
                paths,
                WatchSlot::DnsConfig,
            ))),
            Mutex::new(SlotCacheState::new(WatchSource::from_rule_paths(
                paths,
                WatchSlot::BlockList,
            ))),
            Mutex::new(SlotCacheState::new(WatchSource::from_rule_paths(
                paths,
                WatchSlot::WhiteList,
            ))),
            Mutex::new(SlotCacheState::new(WatchSource::from_rule_paths(
                paths,
                WatchSlot::Routes,
            ))),
        ];

        Arc::new(Self {
            slots,
            callbacks: [
                RwLock::new(Vec::new()),
                RwLock::new(Vec::new()),
                RwLock::new(Vec::new()),
                RwLock::new(Vec::new()),
            ],
            etag_cache: EtagCache::new(),
            http_client: try_default_client().ok(),
            local_interval: local_iv,
            remote_every_n_ticks: ratio,
        })
    }

    /// Registers a reload callback for `slot`.
    pub fn register_callback(&self, slot: WatchSlot, callback: ReloadCallback) {
        self.callbacks[slot as usize].write().push(callback);
    }

    /// Returns the most recently loaded content bytes for `slot`.
    pub fn latest_content(&self, slot: WatchSlot) -> Arc<[u8]> {
        Arc::clone(&self.slots[slot as usize].lock().last_content)
    }

    /// Updates watched file paths / remote URLs when `Conf` is reloaded (`SIGUSR1`),
    /// immediately refreshing any slot whose target source changed or was newly modified.
    pub async fn update_conf(&self, conf: &Conf) {
        let paths = &conf.rule_paths;
        for slot in WatchSlot::ALL {
            let next_src = WatchSource::from_rule_paths(paths, slot);
            {
                let mut guard = self.slots[slot as usize].lock();
                if guard.source != next_src {
                    let prev_had_non_empty = guard.initialized && !guard.last_content.is_empty();
                    let mut reset = SlotCacheState::new(next_src);
                    reset.clear_on_missing = prev_had_non_empty;
                    *guard = reset;
                }
            }
            if let Err(err) = self.poll_slot(slot, true).await {
                warn!(
                    slot = slot.as_str(),
                    error = %err,
                    "config watcher reload poll encountered an error"
                );
            }
        }
    }

    /// Performs the initial startup load across all 4 watched slots (`dns.yml`, `blockList`, `whiteList`, `routes.toml`).
    pub async fn load_initial(&self) {
        for slot in WatchSlot::ALL {
            if let Err(err) = self.poll_slot(slot, true).await {
                warn!(
                    slot = slot.as_str(),
                    error = %err,
                    "initial config/rule load encountered an error"
                );
            }
        }
    }

    /// Polls a single `slot` once, invoking registered callbacks ONLY if the actual bytes changed
    /// (or on first initialization when non-empty content exists).
    pub async fn poll_slot(&self, slot: WatchSlot, is_initial_or_forced: bool) -> Result<bool> {
        let snapshot = self.slots[slot as usize].lock().clone();
        match &snapshot.source {
            WatchSource::LocalFile(path) => {
                match tokio::fs::metadata(path).await {
                    Ok(meta) => {
                        let mtime_size = (meta.modified().ok(), meta.len());
                        if snapshot.initialized
                            && !snapshot.file_missing
                            && snapshot.last_mtime_size == Some(mtime_size)
                        {
                            return Ok(false);
                        }

                        let bytes = tokio::fs::read(path).await?;
                        let digest = sha256_bytes(&bytes);
                        let content_changed = !snapshot.initialized
                            || snapshot.file_missing
                            || digest != snapshot.last_sha256
                            || bytes.as_slice() != snapshot.last_content.as_ref();

                        let arc_bytes: Arc<[u8]> = Arc::from(bytes);
                        {
                            let mut guard = self.slots[slot as usize].lock();
                            if guard.source == snapshot.source {
                                guard.initialized = true;
                                guard.file_missing = false;
                                guard.clear_on_missing = false;
                                guard.last_mtime_size = Some(mtime_size);
                                guard.last_sha256 = digest;
                                guard.last_content = Arc::clone(&arc_bytes);
                            }
                        }

                        if content_changed {
                            self.fire_callbacks(
                                slot,
                                &snapshot.source,
                                arc_bytes,
                                !snapshot.initialized && is_initial_or_forced,
                            )?;
                            return Ok(true);
                        }
                        Ok(false)
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        // Missing optional rule files (`dns.yml`, `blockList`, `whiteList`, `routes.toml`) are valid empty defaults,
                        // except when `update_conf` switched from a previously loaded non-empty source to a missing file,
                        // in which case we must warn and clear the stale rules from the old source.
                        if snapshot.clear_on_missing {
                            warn!(
                                slot = slot.as_str(),
                                path = %path.display(),
                                "configured rule/config file not found after reload; clearing previous rules"
                            );
                        }
                        let was_non_empty = (snapshot.initialized
                            && !snapshot.last_content.is_empty())
                            || snapshot.clear_on_missing;
                        let empty_arc: Arc<[u8]> = Arc::from(&b""[..]);
                        let empty_digest = sha256_bytes(&[]);
                        {
                            let mut guard = self.slots[slot as usize].lock();
                            if guard.source == snapshot.source {
                                guard.initialized = true;
                                guard.file_missing = true;
                                guard.clear_on_missing = false;
                                guard.last_mtime_size = None;
                                guard.last_sha256 = empty_digest;
                                guard.last_content = Arc::clone(&empty_arc);
                            }
                        }
                        if was_non_empty {
                            self.fire_callbacks(slot, &snapshot.source, empty_arc, false)?;
                            return Ok(true);
                        }
                        Ok(false)
                    }
                    Err(err) => Err(err.into()),
                }
            }
            WatchSource::RemoteUrl(url) => {
                // `try_default_client()` always attaches `Cache-Control: no-cache`, and `fetch_with_etag`
                // handles `If-None-Match` / `304 Not Modified`.
                let client = match &self.http_client {
                    Some(c) => c.clone(),
                    None => try_default_client()?,
                };
                let (body, http_modified) =
                    fetch_with_etag(&client, url, None, &self.etag_cache).await?;

                if snapshot.initialized && !http_modified {
                    return Ok(false);
                }

                let digest = sha256_bytes(&body);
                let content_changed = !snapshot.initialized
                    || digest != snapshot.last_sha256
                    || body.as_ref() != snapshot.last_content.as_ref();

                {
                    let mut guard = self.slots[slot as usize].lock();
                    if guard.source == snapshot.source {
                        guard.initialized = true;
                        guard.file_missing = false;
                        guard.clear_on_missing = false;
                        guard.last_sha256 = digest;
                        guard.last_content = Arc::clone(&body);
                    }
                }

                if content_changed {
                    self.fire_callbacks(
                        slot,
                        &snapshot.source,
                        body,
                        !snapshot.initialized && is_initial_or_forced,
                    )?;
                    return Ok(true);
                }
                Ok(false)
            }
        }
    }

    fn fire_callbacks(
        &self,
        slot: WatchSlot,
        source: &WatchSource,
        content: Arc<[u8]>,
        is_initial: bool,
    ) -> Result<()> {
        let cbs = self.callbacks[slot as usize].read().clone();
        if cbs.is_empty() {
            return Ok(());
        }

        let mut first_err: Option<anyhow::Error> = None;
        for cb in cbs {
            if let Err(err) = cb(Arc::clone(&content)) {
                warn!(
                    slot = slot.as_str(),
                    source = %source.display_target(),
                    error = %err,
                    "failed to apply hot-reloaded configuration"
                );
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }

        if let Some(err) = first_err {
            return Err(err);
        }

        if is_initial {
            debug!(
                slot = slot.as_str(),
                source = %source.display_target(),
                bytes = content.len(),
                "loaded configuration slot"
            );
        } else {
            info!(
                slot = slot.as_str(),
                source = %source.display_target(),
                bytes = content.len(),
                "hot-reloaded updated configuration slot"
            );
        }
        Ok(())
    }

    /// Spawns the background dual-cadence watcher loop (`5s` local file stat, `60s` remote HTTP(S) GET).
    pub fn spawn(self: &Arc<Self>, cancel: CancellationToken) -> JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(this.local_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip immediate tick 0 (handled synchronously by `load_initial`).
            ticker.tick().await;

            let mut tick_count: u64 = 0;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        tick_count = tick_count.wrapping_add(1);
                        let poll_remote = (tick_count % this.remote_every_n_ticks) == 0;

                        for slot in WatchSlot::ALL {
                            let is_remote = this.slots[slot as usize].lock().source.is_remote();
                            if is_remote && !poll_remote {
                                continue;
                            }
                            if let Err(err) = this.poll_slot(slot, false).await {
                                warn!(
                                    slot = slot.as_str(),
                                    error = %err,
                                    "periodic config watcher poll failed"
                                );
                            }
                        }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use soga_config::{CliArgs, load_with_env};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn test_config_watcher_local_atomic_rename_and_remote_no_cache_polling() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "soga_watcher_test_{}",
            uuid::Uuid::new_v4()
        ));
        tokio::fs::create_dir_all(&tmp_dir).await.unwrap();
        let block_file = tmp_dir.join("blockList");
        tokio::fs::write(&block_file, b"domain:bad-v1.example\n")
            .await
            .unwrap();

        // Spin up a local mock HTTP server for `white_list_url` verifying `Cache-Control: no-cache`
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let remote_payload = Arc::new(Mutex::new(b"domain:good-v1.example\n".to_vec()));
        let remote_payload_srv = Arc::clone(&remote_payload);
        let saw_no_cache = Arc::new(AtomicUsize::new(0));
        let saw_no_cache_srv = Arc::clone(&saw_no_cache);

        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 2048];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]).to_ascii_lowercase();
                if req_str.contains("cache-control: no-cache") {
                    saw_no_cache_srv.fetch_add(1, Ordering::SeqCst);
                }
                let body = remote_payload_srv.lock().clone();
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(hdr.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.shutdown().await;
            }
        });

        let mut cli = CliArgs::default();
        cli.block_list_file = Some(block_file.to_string_lossy().into_owned());
        let conf_text = format!(
            "nodes=vless:1\nwhite_list_url=http://{srv_addr}/whitelist\n"
        );
        let conf = load_with_env(&cli, Some(&conf_text), &[]).unwrap();

        let watcher = ConfigWatcher::with_intervals(
            &conf,
            Duration::from_millis(40),
            Duration::from_millis(80),
        );

        let block_reloads = Arc::new(AtomicUsize::new(0));
        let white_reloads = Arc::new(AtomicUsize::new(0));
        let last_block = Arc::new(Mutex::new(Vec::<u8>::new()));
        let last_white = Arc::new(Mutex::new(Vec::<u8>::new()));

        {
            let br = Arc::clone(&block_reloads);
            let lb = Arc::clone(&last_block);
            watcher.register_callback(
                WatchSlot::BlockList,
                Arc::new(move |bytes| {
                    br.fetch_add(1, Ordering::SeqCst);
                    *lb.lock() = bytes.to_vec();
                    Ok(())
                }),
            );
        }
        {
            let wr = Arc::clone(&white_reloads);
            let lw = Arc::clone(&last_white);
            watcher.register_callback(
                WatchSlot::WhiteList,
                Arc::new(move |bytes| {
                    wr.fetch_add(1, Ordering::SeqCst);
                    *lw.lock() = bytes.to_vec();
                    Ok(())
                }),
            );
        }

        watcher.load_initial().await;
        assert_eq!(block_reloads.load(Ordering::SeqCst), 1);
        assert_eq!(white_reloads.load(Ordering::SeqCst), 1);
        assert_eq!(last_block.lock().as_slice(), b"domain:bad-v1.example\n");
        assert_eq!(last_white.lock().as_slice(), b"domain:good-v1.example\n");
        assert!(saw_no_cache.load(Ordering::SeqCst) >= 1);

        let cancel = CancellationToken::new();
        let bg = watcher.spawn(cancel.clone());

        // Wait across two remote ticks with UNCHANGED content -> callbacks must NOT fire redundantly!
        tokio::time::sleep(Duration::from_millis(180)).await;
        assert_eq!(block_reloads.load(Ordering::SeqCst), 1);
        assert_eq!(white_reloads.load(Ordering::SeqCst), 1);

        // Atomically replace local file via `.tmp` + `rename` AND mutate remote body
        let tmp_block = tmp_dir.join("blockList.tmp");
        tokio::fs::write(&tmp_block, b"domain:bad-v2-updated.example\n")
            .await
            .unwrap();
        tokio::fs::rename(&tmp_block, &block_file).await.unwrap();
        *remote_payload.lock() = b"domain:good-v2-updated.example\n".to_vec();

        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(block_reloads.load(Ordering::SeqCst), 2);
        assert_eq!(white_reloads.load(Ordering::SeqCst), 2);
        assert_eq!(
            last_block.lock().as_slice(),
            b"domain:bad-v2-updated.example\n"
        );
        assert_eq!(
            last_white.lock().as_slice(),
            b"domain:good-v2-updated.example\n"
        );

        cancel.cancel();
        let _ = bg.await;
        srv_task.abort();
        let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
    }

    #[tokio::test]
    async fn test_update_conf_switching_to_missing_file_clears_old_rules() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "soga_watcher_missing_reload_{}",
            uuid::Uuid::new_v4()
        ));
        tokio::fs::create_dir_all(&tmp_dir).await.unwrap();
        let existing_file = tmp_dir.join("blockList_v1");
        let missing_file = tmp_dir.join("blockList_nonexistent_v2");
        tokio::fs::write(&existing_file, b"domain:old-blocked.example\n")
            .await
            .unwrap();

        let mut cli1 = CliArgs::default();
        cli1.block_list_file = Some(existing_file.to_string_lossy().into_owned());
        let conf1 = load_with_env(&cli1, Some("nodes=vless:1\n"), &[]).unwrap();

        let watcher = ConfigWatcher::new(&conf1);
        let applied = Arc::new(Mutex::new(Vec::<u8>::new()));
        let applied_cb = Arc::clone(&applied);
        watcher.register_callback(
            WatchSlot::BlockList,
            Arc::new(move |bytes| {
                *applied_cb.lock() = bytes.to_vec();
                Ok(())
            }),
        );

        watcher.load_initial().await;
        assert_eq!(applied.lock().as_slice(), b"domain:old-blocked.example\n");

        // Reload `soga.conf` pointing `block_list_file` to a non-existent path -> must clear old rules!
        let mut cli2 = CliArgs::default();
        cli2.block_list_file = Some(missing_file.to_string_lossy().into_owned());
        let conf2 = load_with_env(&cli2, Some("nodes=vless:1\n"), &[]).unwrap();
        watcher.update_conf(&conf2).await;

        assert!(
            applied.lock().is_empty(),
            "switching to a non-existent rule file on reload must fire empty callback to clear old rules"
        );

        let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
    }
}
