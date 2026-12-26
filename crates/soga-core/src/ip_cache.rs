use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use smallvec::SmallVec;
use soga_config::{Conf, NodeSpec};
use soga_proxy::ip_cache::IpUserCache;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

/// Periodic disk flush interval (`300s` = `5 minutes`) for `ip-user-cache-{panel}-{server}-{node}`.
pub const IP_CACHE_SAVE_INTERVAL: Duration = Duration::from_secs(300);

/// Node-scoped `IP -> MRU User ID` cache manager.
///
/// Wraps [`soga_proxy::ip_cache::IpUserCache`] with startup disk loading, dynamic TTL/path hot updates,
/// a 300-second periodic atomic `.tmp` + `rename` persistence task, and clean shutdown flushing.
pub struct IpCacheManager {
    spec: NodeSpec,
    cache: Arc<IpUserCache>,
    save_enable: AtomicBool,
    file_path: ArcSwap<PathBuf>,
    cancel: CancellationToken,
    bg_task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for IpCacheManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpCacheManager")
            .field("spec", &self.spec)
            .field("ip_count", &self.cache.ip_count())
            .field("save_enable", &self.save_enable.load(Ordering::Relaxed))
            .field("file_path", &self.file_path.load())
            .finish()
    }
}

impl IpCacheManager {
    /// Resolves `{save_dir}/ip-user-cache-{panel_type}-{server_type}-{node_id}`.
    pub fn resolve_path(conf: &Conf, spec: NodeSpec) -> PathBuf {
        IpUserCache::cache_file_path(
            &conf.ip_user_cache.save_dir,
            conf.panel.panel_type.as_str(),
            spec.server_type.as_str(),
            spec.node_id,
        )
    }

    #[inline]
    fn compute_ttl(conf: &Conf) -> Duration {
        let hours = conf.ip_user_cache.time.unsigned_abs();
        Duration::from_secs(hours.saturating_mul(3600))
    }

    /// Loads persisted IP-user hints from disk (if `ip_user_cache_save_enable = true` and the file exists)
    /// and spawns the 300-second periodic persistence task.
    pub async fn load_and_spawn(
        conf: &Conf,
        spec: NodeSpec,
        parent_cancel: CancellationToken,
    ) -> Arc<Self> {
        Self::load_and_spawn_with_interval(conf, spec, parent_cancel, IP_CACHE_SAVE_INTERVAL).await
    }

    pub async fn load_and_spawn_with_interval(
        conf: &Conf,
        spec: NodeSpec,
        parent_cancel: CancellationToken,
        save_interval: Duration,
    ) -> Arc<Self> {
        let ttl = Self::compute_ttl(conf);
        let cache = Arc::new(IpUserCache::new(ttl));
        let path = Self::resolve_path(conf, spec);
        let save_enable = conf.ip_user_cache.save_enable;

        if save_enable {
            match tokio::fs::read(&path).await {
                Ok(bytes) => match cache.decode_binary(&bytes) {
                    Ok(loaded) if loaded > 0 => {
                        debug!(
                            node = %spec,
                            path = %path.display(),
                            loaded_ips = loaded,
                            "loaded persisted ip_user_cache"
                        );
                    }
                    Ok(_) => {}
                    Err(_) => {
                        // @:
                        info!("ip user cache file <{}> is corrupted", path.display());
                    }
                },
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    // @:
                    info!("read ip user cache file <{}> failed: {}", path.display(), err);
                }
            }
        }

        let child_cancel = parent_cancel.child_token();
        let manager = Arc::new(Self {
            spec,
            cache,
            save_enable: AtomicBool::new(save_enable),
            file_path: ArcSwap::from_pointee(path),
            cancel: child_cancel.clone(),
            bg_task: Mutex::new(None),
        });

        let weak_mgr = Arc::downgrade(&manager);
        let interval = save_interval.max(Duration::from_millis(50));
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip immediate first tick since we just loaded from disk.
            ticker.tick().await;

            loop {
                tokio::select! {
                    _ = child_cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let Some(mgr) = weak_mgr.upgrade() else {
                            break;
                        };
                        mgr.cache.purge_expired();
                        if mgr.save_enable.load(Ordering::Relaxed)
                            && let Err(err) = mgr.flush().await
                        {
                            let p = mgr.file_path();
                            // @:
                            info!("save ip user cache file <{}> failed: {}", p.display(), err);
                        }
                    }
                }
            }
        });

        *manager.bg_task.lock() = Some(handle);
        manager
    }

    #[inline]
    pub fn cache(&self) -> &Arc<IpUserCache> {
        &self.cache
    }

    #[inline]
    pub fn file_path(&self) -> Arc<PathBuf> {
        self.file_path.load_full()
    }

    /// Hot-updates cache TTL, persistence enable flag, and target save directory on `SIGUSR1` reload.
    pub fn update_conf(&self, conf: &Conf) {
        self.cache.set_ttl(Self::compute_ttl(conf));
        self.save_enable
            .store(conf.ip_user_cache.save_enable, Ordering::Relaxed);
        let next_path = Self::resolve_path(conf, self.spec);
        self.file_path.store(Arc::new(next_path));
    }

    #[inline]
    pub fn record(&self, ip: IpAddr, uid: u32) {
        self.cache.record(ip, uid);
    }

    #[inline]
    pub fn get_hints(&self, ip: IpAddr) -> SmallVec<[u32; 4]> {
        self.cache.get_hints(ip)
    }

    /// Atomically flushes non-expired IP-user hints to `{path}.tmp` and renames into `{path}`.
    pub async fn flush(&self) -> Result<usize> {
        if !self.save_enable.load(Ordering::Relaxed) {
            return Ok(0);
        }
        let path = self.file_path.load_full();
        self.flush_to(path.as_path()).await
    }

    pub async fn flush_to(&self, path: &Path) -> Result<usize> {
        self.cache.purge_expired();
        self.cache.save_atomic(path).await
    }

    /// Cancels the background saver and performs a final atomic flush to disk.
    pub async fn shutdown(&self) {
        self.cancel.cancel();
        let handle = self.bg_task.lock().take();
        if let Some(h) = handle {
            let _ = h.await;
        }
        if self.save_enable.load(Ordering::Relaxed)
            && let Err(err) = self.flush().await
        {
            let p = self.file_path();
            info!("save ip user cache file <{}> failed: {}", p.display(), err);
        }
    }
}

#[cfg(test)]
mod tests {
    use soga_config::{CliArgs, ServerType, load_with_env};

    use super::*;

    #[tokio::test]
    async fn test_ip_cache_manager_startup_load_periodic_and_shutdown_flush() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "soga_core_ip_cache_mgr_{}",
            uuid::Uuid::new_v4()
        ));
        let conf_str = format!(
            "nodes=ss:7\nip_user_cache_time=12\nip_user_cache_save_enable=true\nip_user_cache_save_dir={}\n",
            tmp_dir.display()
        );
        let conf = load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap();
        let spec = NodeSpec::new(7, ServerType::Ss);

        let expected_path = IpCacheManager::resolve_path(&conf, spec);
        assert!(
            expected_path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .eq("ip-user-cache-sspanel-uim-ss-7")
        );

        let cancel1 = CancellationToken::new();
        let mgr1 = IpCacheManager::load_and_spawn_with_interval(
            &conf,
            spec,
            cancel1.clone(),
            Duration::from_millis(60),
        )
        .await;

        let client_ip: IpAddr = "198.51.100.77".parse().unwrap();
        mgr1.record(client_ip, 1001);
        mgr1.record(client_ip, 2002);

        // Wait for periodic tick to atomically persist file
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(expected_path.exists());

        // Record another user and flush via shutdown
        mgr1.record(client_ip, 3003);
        mgr1.shutdown().await;

        // Second generation loads all 3 MRU entries from disk on startup
        let cancel2 = CancellationToken::new();
        let mgr2 = IpCacheManager::load_and_spawn(&conf, spec, cancel2.clone()).await;
        assert_eq!(mgr2.get_hints(client_ip).as_slice(), &[3003, 2002, 1001]);
        mgr2.shutdown().await;

        let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
    }
}
