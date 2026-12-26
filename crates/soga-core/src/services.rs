use std::sync::Arc;

use anyhow::Result;
use arc_swap::{ArcSwap, ArcSwapOption};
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
    pub soga_panel: ArcSwapOption<SogaPanelService>,
    pub access_log: Arc<AccessLogHub>,
    pub watcher: Arc<ConfigWatcher>,
    pub cancel: CancellationToken,
    pub(crate) global_block_list: Arc<RuleIndex>,
    pub(crate) global_white_list: Arc<RuleIndex>,
    bg_tasks: Mutex<Vec<JoinHandle<()>>>,
    soga_panel_tasks: Mutex<Option<(CancellationToken, Vec<JoinHandle<()>>)>>,
}

impl std::fmt::Debug for Services {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Services")
            .field("dns", &self.dns)
            .field("router", &self.router)
            .field("geo", &self.geo)
            .field("has_soga_panel", &self.soga_panel.load().is_some())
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

        let panel_tasks = if let Some(ref sp) = soga_panel {
            let sp_cancel = cancel.child_token();
            let handles = sp.spawn_background_loops(sp_cancel.clone());
            Some((sp_cancel, handles))
        } else {
            None
        };

        Ok(Arc::new(Self {
            conf: ArcSwap::from(conf),
            dns,
            router,
            geo,
            cert,
            limiters,
            soga_panel: ArcSwapOption::from(soga_panel),
            access_log,
            watcher,
            cancel,
            global_block_list,
            global_white_list,
            bg_tasks: Mutex::new(tasks),
            soga_panel_tasks: Mutex::new(panel_tasks),
        }))
    }

    /// Returns the currently active [`SogaPanelService`] instance, if enabled.
    #[inline]
    pub fn soga_panel_service(&self) -> Option<Arc<SogaPanelService>> {
        self.soga_panel.load_full()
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

    fn stop_soga_panel_tasks(&self) {
        if let Some((sp_cancel, handles)) = self.soga_panel_tasks.lock().take() {
            sp_cancel.cancel();
            for h in handles {
                h.abort();
            }
        }
    }

    /// Transactional hot-reload invoked on `SIGUSR1`. Pre-validates `router`, `limiters`,
    /// `access_log`, and `soga_panel` before mutating active state so failed reloads preserve
    /// the previous working configuration across all subsystems.
    pub async fn reload(&self, new_conf: Arc<Conf>) -> Result<()> {
        // Phase 1: Pure pre-validation (zero mutations on `self`!)
        let next_route_table = self.router.prepare_global_conf(&new_conf)?;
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
        LimiterHub::validate_conf(&limiter_conf)?;
        self.access_log.validate_reload_conf(&new_conf)?;
        if new_conf.soga_panel.is_enabled() {
            let _ = crate::soga_panel::build_soga_key_headers(&new_conf.soga_panel.key)?;
        }

        // Phase 2: Fallible subsystem updates (already pre-validated above)
        self.limiters.update_conf(limiter_conf).await?;
        self.access_log.update_conf(Arc::clone(&new_conf)).await?;

        // Phase 3: Atomic commit across router, geo, dns, cert, dynamic soga_panel, watcher, and conf
        let prev_conf = self.conf.load_full();
        self.router.commit_global_conf(&new_conf, next_route_table);
        self.geo.update_conf(&new_conf);
        self.dns.update_global_conf(&new_conf);
        self.cert.update_conf(Arc::clone(&new_conf));

        if new_conf.soga_panel.is_enabled() {
            if let Some(existing_sp) = self.soga_panel.load_full() {
                existing_sp.update_conf(Arc::clone(&new_conf));
                if prev_conf.soga_panel != new_conf.soga_panel
                    || prev_conf.panel.webapi_url != new_conf.panel.webapi_url
                {
                    let sp_poll = Arc::clone(&existing_sp);
                    tokio::spawn(async move {
                        let _ = sp_poll.poll_config_once().await;
                    });
                }
            } else if let Some(new_sp) = SogaPanelService::new(Arc::clone(&new_conf)) {
                self.stop_soga_panel_tasks();
                self.soga_panel.store(Some(Arc::clone(&new_sp)));
                self.access_log
                    .set_soga_panel_service(Some(Arc::clone(&new_sp)))
                    .await;
                if !self.cancel.is_cancelled() {
                    let sp_cancel = self.cancel.child_token();
                    let handles = new_sp.spawn_background_loops(sp_cancel.clone());
                    *self.soga_panel_tasks.lock() = Some((sp_cancel, handles));
                }
            }
        } else if let Some(old_sp) = self.soga_panel.swap(None) {
            old_sp.update_conf(Arc::clone(&new_conf));
            self.stop_soga_panel_tasks();
            self.access_log.set_soga_panel_service(None).await;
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
        self.stop_soga_panel_tasks();
        let handles: Vec<JoinHandle<()>> = std::mem::take(&mut *self.bg_tasks.lock());
        for h in handles {
            h.abort();
            let _ = h.await;
        }
        self.access_log.shutdown().await;
        self.limiters.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use soga_config::{CliArgs, DnsStrategy, load_with_env};
    use soga_proxy::TargetAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::soga_panel::access_log::{DecodedAccessLogBatch, decode_access_log_protobuf};

    #[tokio::test]
    async fn test_sigusr1_reload_dynamically_activates_and_deactivates_soga_panel() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let panel_addr = listener.local_addr().unwrap();
        let batches = Arc::new(Mutex::new(Vec::<DecodedAccessLogBatch>::new()));
        let batches_srv = Arc::clone(&batches);

        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let b_ref = Arc::clone(&batches_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(2048);
                    let mut chunk = [0u8; 512];
                    let mut hpos_opt = None;
                    let mut total_opt = None;
                    loop {
                        let Ok(n) = sock.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if total_opt.is_none()
                            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            hpos_opt = Some(pos);
                            let hdrs = String::from_utf8_lossy(&buf[..pos]);
                            let clen = hdrs
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            total_opt = Some(pos + 4 + clen);
                        }
                        if let Some(exp) = total_opt
                            && buf.len() >= exp
                        {
                            break;
                        }
                    }
                    let Some(hpos) = hpos_opt else {
                        return;
                    };
                    let head = String::from_utf8_lossy(&buf[..hpos]);
                    let body = if head.starts_with("GET /soga/getConfig") {
                        r#"{"success":true,"data":{"access_log_enable":true}}"#
                    } else {
                        let total = total_opt.unwrap();
                        if let Ok(decoded) = decode_access_log_protobuf(&buf[hpos + 4..total]) {
                            b_ref.lock().push(decoded);
                        }
                        r#"{"success":true}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        // 1. Startup WITHOUT soga_panel_url
        let conf_init = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=vless:1\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(conf_init).await.unwrap();
        assert!(services.soga_panel_service().is_none());
        assert!(!services.access_log.is_remote_enabled());

        // 2. SIGUSR1 reload ADDING soga_panel_url + soga_panel_key -> must hot-activate!
        let conf_active = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(&format!(
                    "nodes=vless:1\nip_user_cache_save_enable=false\nwebapi_url=https://hot.panel.test/\nsoga_panel_url=http://{panel_addr}\nsoga_panel_key=hot-secret"
                )),
                &[],
            )
            .unwrap(),
        );
        services.reload(conf_active).await.unwrap();
        assert!(services.soga_panel_service().is_some());

        for _ in 0..50 {
            if services.access_log.is_remote_enabled() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            services.access_log.is_remote_enabled(),
            "hot-activated SogaPanelService must poll /soga/getConfig and enable remote access log"
        );

        let guard = services
            .access_log
            .open_tcp_session(
                1,
                42,
                "198.51.100.42".parse().unwrap(),
                "hot-reload.example.com",
                None,
                443,
            )
            .expect("remote access log session opened after SIGUSR1 activation");
        guard.add_upload(512);
        drop(guard);
        services.access_log.flush().await;

        assert_eq!(batches.lock().len(), 1);
        assert_eq!(batches.lock()[0].entries[0].host, "hot-reload.example.com");

        // 3. SIGUSR1 reload REMOVING soga_panel_url -> must cleanly deactivate!
        let conf_off = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=vless:1\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        services.reload(conf_off).await.unwrap();
        assert!(services.soga_panel_service().is_none());
        assert!(!services.access_log.is_remote_enabled());

        services.shutdown().await;
        srv_task.abort();
    }

    #[tokio::test]
    async fn test_sigusr1_reload_failure_rolls_back_without_mutating_router_or_conf() {
        let conf_ok = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=vless:1\ndns_strategy=ipv4_first\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(conf_ok).await.unwrap();
        let target = TargetAddr::new("example.com", 443);
        assert_eq!(
            services
                .router
                .select_outbound(&target, None, None, None, None, None, false)
                .dns_strategy(),
            DnsStrategy::Ipv4First
        );

        // Attempt reload changing `dns_strategy=ipv6_only` alongside an invalid ClickHouse table identifier
        let conf_bad_ch = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(
                    "nodes=vless:1\ndns_strategy=ipv6_only\nip_user_cache_save_enable=false\naccess_log_enable=true\naccess_log_mode=clickhouse\naccess_log_clickhouse_addr=127.0.0.1:8123\naccess_log_clickhouse_table=bad-table;drop",
                ),
                &[],
            )
            .unwrap(),
        );
        assert!(services.reload(conf_bad_ch).await.is_err());

        // Verify `router` and `services.conf` were NOT partially mutated!
        assert_eq!(
            services.current_conf().dns.dns_strategy,
            DnsStrategy::Ipv4First
        );
        assert_eq!(
            services
                .router
                .select_outbound(&target, None, None, None, None, None, false)
                .dns_strategy(),
            DnsStrategy::Ipv4First
        );

        // Also verify invalid Redis limiter config fails preflight without mutating `router`
        let conf_bad_redis = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(
                    "nodes=vless:1\ndns_strategy=ipv6_only\nip_user_cache_save_enable=false\nredis_tcp_limit_enable=true\nredis_tcp_limit_addr=127.0.0.1:99999",
                ),
                &[],
            )
            .unwrap(),
        );
        assert!(services.reload(conf_bad_redis).await.is_err());
        assert_eq!(
            services
                .router
                .select_outbound(&target, None, None, None, None, None, false)
                .dns_strategy(),
            DnsStrategy::Ipv4First
        );

        services.shutdown().await;
    }
}
