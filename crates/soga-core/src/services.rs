use std::sync::Arc;

use anyhow::Result;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use soga_config::Conf;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::access_log::AccessLogHub;
use crate::cert::CertManager;
use crate::dns::DnsResolver;
use crate::limit::LimiterHub;
use crate::route::Router;
use crate::rules::geo::GeoStore;
use crate::rules::{BareRuleMode, RuleIndex};
use crate::soga_panel::SogaPanelService;
use crate::watch::{ConfigWatcher, WatchSlot};

/// Global shared background services & hot-reloadable policy hubs.
pub struct Services {
    pub conf: ArcSwap<Conf>,
    pub dns: Arc<DnsResolver>,
    pub router: Arc<Router>,
    pub geo: Arc<GeoStore>,
    pub cert: Arc<CertManager>,
    pub limiters: Arc<LimiterHub>,
    pub soga_panel: Option<Arc<SogaPanelService>>,
    pub access_log: Arc<AccessLogHub>,
    pub watcher: Arc<ConfigWatcher>,
    pub cancel: CancellationToken,
    pub(crate) global_block_list: Arc<RuleIndex>,
    pub(crate) global_white_list: Arc<RuleIndex>,
    bg_tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl std::fmt::Debug for Services {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Services")
            .field("dns", &self.dns)
            .field("router", &self.router)
            .field("geo", &self.geo)
            .field("has_soga_panel", &self.soga_panel.is_some())
            .finish()
    }
}

impl Services {
    /// Initializes all global subsystems, loads initial `dns.yml`, `blockList`, `whiteList`, and `routes.toml`,
    /// and spawns background daemon tasks (file/URL watcher, Geo auto-updater, DNS dual-stack prober,
    /// route health checkers, ACME renewal loop, and SogaPanel telemetry loops).
    pub async fn new(conf: Arc<Conf>) -> Result<Arc<Self>> {
        let cancel = CancellationToken::new();
        let geo = GeoStore::from_conf(&conf);
        let dns = DnsResolver::new(&conf, Arc::clone(&geo));
        let router = Router::new(
            &conf,
            Arc::clone(&geo),
            Arc::clone(&dns),
            cancel.clone(),
        )?;

        let global_block_list = Arc::new(RuleIndex::with_mode(
            Some(Arc::clone(&geo)),
            BareRuleMode::DomainSuffix,
        ));
        let global_white_list = Arc::new(RuleIndex::with_mode(
            Some(Arc::clone(&geo)),
            BareRuleMode::DomainSuffix,
        ));

        let cert = CertManager::new(Arc::clone(&conf));
        let limiters = Self::init_limiters(&conf).await?;
        let soga_panel = SogaPanelService::new(Arc::clone(&conf));
        let access_log = AccessLogHub::new(Arc::clone(&conf), soga_panel.clone()).await?;
        let watcher = ConfigWatcher::new(&conf);

        // Wire `ConfigWatcher` hot-reload callbacks for all 4 watched slots (`dns.yml`, `blockList`, `whiteList`, `routes.toml`)
        {
            let dns_cb = Arc::clone(&dns);
            watcher.register_callback(
                WatchSlot::DnsConfig,
                Arc::new(move |bytes| dns_cb.reload_dns_yaml_bytes(&bytes)),
            );
        }
        {
            let blk_cb = Arc::clone(&global_block_list);
            watcher.register_callback(
                WatchSlot::BlockList,
                Arc::new(move |bytes| blk_cb.reload_from_bytes(&bytes)),
            );
        }
        {
            let wht_cb = Arc::clone(&global_white_list);
            watcher.register_callback(
                WatchSlot::WhiteList,
                Arc::new(move |bytes| wht_cb.reload_from_bytes(&bytes)),
            );
        }
        {
            let rt_cb = Arc::clone(&router);
            watcher.register_callback(
                WatchSlot::Routes,
                Arc::new(move |bytes| rt_cb.reload_routes_toml_bytes(&bytes)),
            );
        }

        // Wire `GeoStore` auto-update callback to recompile dependent `geosite:` / `geoip:` indexes
        {
            let dns_g = Arc::clone(&dns);
            let router_g = Arc::clone(&router);
            let blk_g = Arc::clone(&global_block_list);
            let wht_g = Arc::clone(&global_white_list);
            geo.on_update(Arc::new(move || {
                dns_g.recompile_geo();
                router_g.recompile_geo();
                let _ = blk_g.recompile();
                let _ = wht_g.recompile();
            }));
        }

        // Perform synchronous initial load of `dns.yml`, `blockList`, `whiteList`, and `routes.toml`
        watcher.load_initial().await;

        // Spawn background maintenance tasks
        let mut tasks = Vec::new();
        tasks.push(watcher.spawn(cancel.clone()));
        tasks.push(geo.spawn_auto_updater(cancel.clone()));
        tasks.extend(dns.spawn_background_tasks(cancel.clone()));
        tasks.push(cert.spawn_renewal_loop(cancel.clone()));
        if let Some(ref sp) = soga_panel {
            tasks.extend(sp.spawn_background_loops(cancel.clone()));
        }

        Ok(Arc::new(Self {
            conf: ArcSwap::from(conf),
            dns,
            router,
            geo,
            cert,
            limiters,
            soga_panel,
            access_log,
            watcher,
            cancel,
            global_block_list,
            global_white_list,
            bg_tasks: Mutex::new(tasks),
        }))
    }

    /// Initializes `LimiterHub`; if `redis_speed_limit` fails validation/creation, logs
    /// `"global speed limit disabled: {err}"` (, xref, `services.rs:97`)
    /// and continues with global speed limiting disabled instead of aborting startup.
    async fn init_limiters(conf: &Arc<Conf>) -> Result<Arc<LimiterHub>> {
        if conf.redis_speed_limit.enable
            && let Err(err) = crate::limit::redis_speed::RedisSpeedLimiter::new(&conf.redis_speed_limit)
        {
            tracing::error!("global speed limit disabled: {err}");
            let mut fallback = (**conf).clone();
            fallback.redis_speed_limit.enable = false;
            return LimiterHub::new(Arc::new(fallback)).await;
        }
        LimiterHub::new(Arc::clone(conf)).await
    }

    /// Transactional hot-reload invoked on `SIGUSR1`. Validates and applies `new_conf` across all
    /// subsystems without dropping existing listeners if validation fails.
    pub async fn reload(&self, new_conf: Arc<Conf>) -> Result<()> {
        self.router.update_global_conf(&new_conf)?;
        let limiter_conf = if new_conf.redis_speed_limit.enable
            && let Err(err) =
                crate::limit::redis_speed::RedisSpeedLimiter::new(&new_conf.redis_speed_limit)
        {
            tracing::error!("global speed limit disabled: {err}");
            let mut fallback = (*new_conf).clone();
            fallback.redis_speed_limit.enable = false;
            Arc::new(fallback)
        } else {
            Arc::clone(&new_conf)
        };
        self.limiters.update_conf(limiter_conf).await?;
        self.access_log.update_conf(Arc::clone(&new_conf)).await?;

        self.geo.update_conf(&new_conf);
        self.dns.update_global_conf(&new_conf);
        self.cert.update_conf(Arc::clone(&new_conf));
        if let Some(ref sp) = self.soga_panel {
            sp.update_conf(Arc::clone(&new_conf));
        }
        self.watcher.update_conf(&new_conf).await;
        self.conf.store(new_conf);
        Ok(())
    }

    #[inline]
    pub fn current_conf(&self) -> Arc<Conf> {
        self.conf.load_full()
    }

    /// Cancels all background loops, flushes pending access logs, and shuts down Redis/limiter pools.
    pub async fn shutdown(&self) {
        self.cancel.cancel();
        let handles: Vec<JoinHandle<()>> = std::mem::take(&mut *self.bg_tasks.lock());
        for h in handles {
            h.abort();
            let _ = h.await;
        }
        self.access_log.flush().await;
        self.limiters.shutdown();
    }
}
