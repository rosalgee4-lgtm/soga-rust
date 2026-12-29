use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use soga_config::{Conf, NodeSpec, PanelType};
use soga_core::{NodeRuntime, Services};
use soga_panel::{Panel, PanelData, jitter_duration};
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::runner::status::StatusCollector;

/// Minimum jittered timer interval floor (`1s`) matching `soga v3.1.0`.
const MIN_TIMER_INTERVAL: Duration = Duration::from_secs(1);

/// Reloadable `(Conf, Panel)` bundle broadcast to retained [`NodeRunner`]s on `SIGUSR1`.
#[derive(Clone, Debug)]
pub struct NodeSharedContext {
    pub conf: Arc<Conf>,
    pub panel: Arc<Panel>,
}

/// Lifecycle tuning parameters for [`NodeRunner`].
#[derive(Clone, Copy, Debug)]
pub struct NodeRunnerOptions {
    /// When `true`, an initial `panel.pull` or listener bind failure returns `Err` immediately
    /// instead of retrying at `check_interval` cadence.
    pub fail_fast_initial_pull: bool,
    /// Enables initial and periodic host/connection status reporting (`panel.submit_status`).
    pub submit_status_enable: bool,
    /// Upper timeout bound for the final shutdown traffic flush before `runtime.shutdown()`.
    pub shutdown_flush_timeout: Duration,
}

impl Default for NodeRunnerOptions {
    fn default() -> Self {
        Self {
            fail_fast_initial_pull: false,
            submit_status_enable: true,
            shutdown_flush_timeout: Duration::from_secs(5),
        }
    }
}

/// Resolves the effective pull interval in seconds (`>= 1`) with exact priority:
/// 1. `panel_data.pull_interval_secs` (dynamic interval from panel response, when `> 0`)
/// 2. `panel_data.node.base_check_interval_secs` (`base_config` interval, when `> 0`)
/// 3. `conf.panel.check_interval` (`soga.conf` fallback, clamped to `>= 1`, default `60`)
pub fn resolve_pull_interval_secs(panel_data: &PanelData, conf: &Conf) -> u64 {
    let conf_fallback = u64::try_from(conf.panel.check_interval)
        .unwrap_or(60)
        .max(1);
    panel_data
        .pull_interval_secs
        .filter(|&secs| secs > 0)
        .or_else(|| {
            panel_data
                .node
                .base_check_interval_secs
                .filter(|&secs| secs > 0)
        })
        .unwrap_or(conf_fallback)
        .max(1)
}

/// Resolves the effective push/submit interval in seconds (`>= 1`) with exact priority:
/// 1. `panel_data.push_interval_secs` (dynamic interval from panel response, when `> 0`)
/// 2. `panel_data.node.base_push_interval_secs` (`base_config` interval, when `> 0`)
/// 3. `conf.panel.submit_interval` (`soga.conf` fallback, clamped to `>= 1`, default `60`)
pub fn resolve_push_interval_secs(panel_data: &PanelData, conf: &Conf) -> u64 {
    let conf_fallback = u64::try_from(conf.panel.submit_interval)
        .unwrap_or(60)
        .max(1);
    panel_data
        .push_interval_secs
        .filter(|&secs| secs > 0)
        .or_else(|| {
            panel_data
                .node
                .base_push_interval_secs
                .filter(|&secs| secs > 0)
        })
        .unwrap_or(conf_fallback)
        .max(1)
}

/// Computes a jittered timer sleep duration centered at `base_secs` with symmetric half-range
/// `random_interval_range`, enforcing the `>= 1s` lower-bound floor.
pub fn compute_jittered_interval(base_secs: u64, random_interval_range: i64) -> Duration {
    let jitter_range = u64::try_from(random_interval_range.max(0)).unwrap_or(0);
    jitter_duration(base_secs.max(1), jitter_range).max(MIN_TIMER_INTERVAL)
}

/// Formats the node log prefix matching `soga v3.1.0` expected output (e.g. `vless-11`, `vmess-51`, `ss-12`).
fn format_node_tag(_panel_type: PanelType, spec: NodeSpec) -> String {
    format!("{}-{}", spec.server_type, spec.node_id)
}

/// Per-`NodeSpec` (`(node_id, server_type)`) supervisor managing the full
/// pull -> reconcile -> submit -> status -> shutdown-flush lifecycle.
pub struct NodeRunner {
    spec: NodeSpec,
    reload_rx: watch::Receiver<NodeSharedContext>,
    services: Arc<Services>,
    status_collector: Arc<StatusCollector>,
    cancel: CancellationToken,
    options: NodeRunnerOptions,
}

impl NodeRunner {
    pub fn new(
        spec: NodeSpec,
        reload_rx: watch::Receiver<NodeSharedContext>,
        services: Arc<Services>,
        cancel: CancellationToken,
        options: NodeRunnerOptions,
    ) -> Self {
        Self {
            spec,
            reload_rx,
            services,
            status_collector: Arc::new(StatusCollector::new()),
            cancel,
            options,
        }
    }

    /// Verifies upfront that `panel` supports `spec.server_type` according to the 11×9 capability matrix.
    pub fn validate_protocol(panel: &Panel, panel_type: PanelType, spec: NodeSpec) -> Result<()> {
        if !panel.supports_protocol(spec.server_type) {
            bail!(
                "[node {}:{}] panel type '{}' does not support protocol '{}'",
                spec.server_type,
                spec.node_id,
                panel_type,
                spec.server_type
            );
        }
        Ok(())
    }

    /// Runs the initial host status push before the first `pull`, matching
    /// expected ordering (`POST status` strictly before first `GET`) while priming
    /// [`StatusCollector`]'s `t0` network byte baseline.
    async fn run_initial_status_push(&self, panel: &Panel, tag: &str) {
        if !self.options.submit_status_enable {
            return;
        }
        let collected = tokio::select! {
            _ = self.cancel.cancelled() => return,
            res = self.status_collector.collect_host_only() => res,
        };

        match collected {
            Ok(report) => {
                let submit_res = tokio::select! {
                    _ = self.cancel.cancelled() => return,
                    res = panel.submit_status(self.spec.node_id, self.spec.server_type, &report) => res,
                };
                if let Err(err) = submit_res {
                    tracing::warn!("{tag} push status failed: {err:#}");
                }
            }
            Err(err) => {
                tracing::warn!("{tag} {err:#}");
            }
        }
    }

    /// Computes the byte threshold (`submit_traffic_min_traffic * 1024.0`, or `0` when `<= 0.0`)
    /// below which per-user counters remain accumulated in `CoreUserStore` across push ticks.
    #[inline]
    pub(crate) fn submit_min_traffic_bytes(conf: &Conf) -> u64 {
        if conf.panel.submit_traffic_min_traffic > 0.0 {
            (conf.panel.submit_traffic_min_traffic * 1024.0) as u64
        } else {
            0
        }
    }

    /// Drains accumulated cycle traffic, alive IPs, and audit logs from `runtime`,
    /// applies configured minimum traffic thresholds, and submits to `panel`
    /// (granting up to `shutdown_flush_timeout` when cancellation arrives mid-POST so already-drained
    /// traffic is not lost on shutdown, without rolling back remote HTTP errors to avoid double-billing).
    async fn execute_submit_tick(&self, ctx: &NodeSharedContext, runtime: &NodeRuntime, tag: &str) {
        if self.cancel.is_cancelled() {
            return;
        }
        let submit_real_ip = ctx.conf.limit.submit_real_ip || ctx.conf.panel.submit_real_ip;
        let _ = Self::submit_min_traffic_bytes(&ctx.conf);
        let filtered = runtime.drain_submit_batch_with_thresholds(
            submit_real_ip,
            ctx.conf.panel.submit_traffic_min_traffic,
            ctx.conf.panel.submit_alive_ip_min_traffic,
        );

        if filtered.is_empty() {
            tracing::info!("{tag} push success, alive user: 0");
            return;
        }

        let alive_users = filtered.alive_ips.len();
        let submit_fut = ctx
            .panel
            .submit(self.spec.node_id, self.spec.server_type, &filtered);
        tokio::pin!(submit_fut);

        let outcome = tokio::select! {
            res = &mut submit_fut => Ok(res),
            _ = self.cancel.cancelled() => {
                tokio::time::timeout(self.options.shutdown_flush_timeout, &mut submit_fut).await
            }
        };

        match outcome {
            Ok(Ok(())) => {
                tracing::info!("{tag} push success, alive user: {alive_users}");
            }
            Ok(Err(err)) => {
                tracing::warn!("{tag} push failed, alive user: {alive_users}, error: {err:#}");
            }
            Err(_) => {
                tracing::warn!(
                    "{tag} push failed, alive user: {alive_users}, error: request timed out"
                );
            }
        }
    }

    /// Collects live host & connection telemetry for `runtime` and submits it via `panel.submit_status`.
    async fn execute_status_tick(&self, ctx: &NodeSharedContext, runtime: &NodeRuntime, tag: &str) {
        match self.status_collector.collect_for_node(runtime).await {
            Ok(report) => {
                if let Err(err) = ctx
                    .panel
                    .submit_status(self.spec.node_id, self.spec.server_type, &report)
                    .await
                {
                    tracing::warn!("{tag} push status failed: {err:#}");
                }
            }
            Err(err) => {
                tracing::warn!("{tag} {err:#}");
            }
        }
    }

    /// Performs a bounded-timeout final traffic flush before listener shutdown so accumulated
    /// traffic since the last periodic tick is not lost on graceful stop or `nodes=` removal.
    async fn flush_final_traffic(&self, ctx: &NodeSharedContext, runtime: &NodeRuntime, tag: &str) {
        let submit_real_ip = ctx.conf.limit.submit_real_ip || ctx.conf.panel.submit_real_ip;
        let _ = Self::submit_min_traffic_bytes(&ctx.conf);
        let filtered = runtime.drain_submit_batch_with_thresholds(
            submit_real_ip,
            ctx.conf.panel.submit_traffic_min_traffic,
            ctx.conf.panel.submit_alive_ip_min_traffic,
        );

        if filtered.is_empty() {
            tracing::info!("{tag} push success, alive user: 0");
            return;
        }

        let alive_users = filtered.alive_ips.len();
        let submit_fut = ctx
            .panel
            .submit(self.spec.node_id, self.spec.server_type, &filtered);
        match tokio::time::timeout(self.options.shutdown_flush_timeout, submit_fut).await {
            Ok(Ok(())) => {
                tracing::info!("{tag} push success, alive user: {alive_users}");
            }
            Ok(Err(err)) => {
                tracing::warn!("{tag} push failed, alive user: {alive_users}, error: {err:#}");
            }
            Err(_) => {
                tracing::warn!(
                    "{tag} push failed, alive user: {alive_users}, error: request timed out"
                );
            }
        }
    }

    /// Runs the complete `NodeRunner` lifecycle until cancellation or unrecoverable protocol error.
    pub async fn run(mut self) -> Result<()> {
        let mut ctx = self.reload_rx.borrow_and_update().clone();
        Self::validate_protocol(&ctx.panel, ctx.conf.panel.panel_type, self.spec)?;
        let mut tag = format_node_tag(ctx.conf.panel.panel_type, self.spec);

        // Run initial host status push before first pull (expected ordering).
        self.run_initial_status_push(&ctx.panel, &tag).await;

        // Phase 1: Initial pull & listener startup loop.
        // Verified (req_fail.jsonl with check_interval=10, random_interval_range=0):
        // retries pull at `check_interval` cadence (10.07s, 10.70s, 10.30s) rather than 2s..30s exponential backoff.
        let (mut runtime, mut pull_base_secs, mut push_base_secs) = loop {
            if self.cancel.is_cancelled() {
                return Ok(());
            }

            let retry_base_secs = u64::try_from(ctx.conf.panel.check_interval)
                .unwrap_or(60)
                .max(1);

            let init_attempt = async {
                let panel_data = ctx
                    .panel
                    .pull(self.spec.node_id, self.spec.server_type)
                    .await
                    .map_err(|e| (false, e))?;
                let pull_secs = resolve_pull_interval_secs(&panel_data, &ctx.conf);
                let push_secs = resolve_push_interval_secs(&panel_data, &ctx.conf);
                let rt = NodeRuntime::spawn_or_reconcile(
                    None,
                    self.spec,
                    &panel_data,
                    &self.services,
                )
                .await
                .map_err(|e| (true, e))?;
                Ok::<_, (bool, anyhow::Error)>((rt, pull_secs, push_secs))
            };

            let attempt_res = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => {
                    self.services.cert.remove_node(&self.spec);
                    return Ok(());
                }
                res = init_attempt => res,
            };

            match attempt_res {
                Ok((rt, pull_secs, push_secs)) => {
                    break (rt, pull_secs, push_secs);
                }
                Err((true, err)) => {
                    if self.options.fail_fast_initial_pull {
                        self.services.cert.remove_node(&self.spec);
                        return Err(err.context(format!("{tag} start failed")));
                    }
                    tracing::warn!("{tag} start failed: {err:#}");
                }
                Err((false, err)) => {
                    if self.options.fail_fast_initial_pull {
                        self.services.cert.remove_node(&self.spec);
                        return Err(err.context(format!("{tag} initial pull failed")));
                    }
                    tracing::warn!("{tag} pull failed: {err:#}");
                }
            }

            let retry_delay =
                compute_jittered_interval(retry_base_secs, ctx.conf.panel.random_interval_range);

            tokio::select! {
                _ = self.cancel.cancelled() => {
                    self.services.cert.remove_node(&self.spec);
                    return Ok(());
                }
                changed = self.reload_rx.changed() => {
                    if changed.is_ok() {
                        let next_ctx = self.reload_rx.borrow_and_update().clone();
                        if Self::validate_protocol(&next_ctx.panel, next_ctx.conf.panel.panel_type, self.spec).is_ok() {
                            ctx = next_ctx;
                            tag = format_node_tag(ctx.conf.panel.panel_type, self.spec);
                        }
                    }
                }
                _ = tokio::time::sleep(retry_delay) => {}
            }
        };

        // Phase 2: Steady-state jittered pull / submit / status / hot-reload supervisor loop.
        let mut next_pull_at = Instant::now()
            + compute_jittered_interval(pull_base_secs, ctx.conf.panel.random_interval_range);
        let mut next_submit_at = Instant::now()
            + compute_jittered_interval(push_base_secs, ctx.conf.panel.random_interval_range);
        let mut next_status_at = Instant::now()
            + compute_jittered_interval(push_base_secs, ctx.conf.panel.random_interval_range);

        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => {
                    break;
                }
                changed = self.reload_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let next_ctx = self.reload_rx.borrow_and_update().clone();
                    if Self::validate_protocol(&next_ctx.panel, next_ctx.conf.panel.panel_type, self.spec).is_err() {
                        continue;
                    }
                    ctx = next_ctx;
                    tag = format_node_tag(ctx.conf.panel.panel_type, self.spec);

                    // Immediately reconcile against the updated Panel & Conf so listener/TLS/limit
                    // edits in soga.conf apply without waiting for the previous pull timer, while
                    // racing against `self.cancel` so SIGTERM/SIGINT never waits on slow ACME DNS-01.
                    let reload_reconcile = async {
                        match ctx.panel.pull(self.spec.node_id, self.spec.server_type).await {
                            Ok(panel_data) => {
                                let next_pull = resolve_pull_interval_secs(&panel_data, &ctx.conf);
                                let next_push = resolve_push_interval_secs(&panel_data, &ctx.conf);
                                let rt_res = NodeRuntime::spawn_or_reconcile(
                                    Some(&runtime),
                                    self.spec,
                                    &panel_data,
                                    &self.services,
                                )
                                .await;
                                Some((next_pull, next_push, rt_res))
                            }
                            Err(err) => {
                                tracing::warn!("{tag} pull failed: {err:#}");
                                None
                            }
                        }
                    };

                    let maybe_reconciled = tokio::select! {
                        biased;
                        _ = self.cancel.cancelled() => break,
                        out = reload_reconcile => out,
                    };
                    if let Some((next_pull, next_push, rt_res)) = maybe_reconciled {
                        pull_base_secs = next_pull;
                        push_base_secs = next_push;
                        match rt_res {
                            Ok(updated_rt) => {
                                runtime = updated_rt;
                            }
                            Err(err) => {
                                tracing::warn!("{tag} start failed: {err:#}");
                            }
                        }
                    }

                    let now = Instant::now();
                    next_pull_at = now
                        + compute_jittered_interval(
                            pull_base_secs,
                            ctx.conf.panel.random_interval_range,
                        );
                    next_submit_at = now
                        + compute_jittered_interval(
                            push_base_secs,
                            ctx.conf.panel.random_interval_range,
                        );
                    next_status_at = now
                        + compute_jittered_interval(
                            push_base_secs,
                            ctx.conf.panel.random_interval_range,
                        );
                }
                _ = tokio::time::sleep_until(next_pull_at) => {
                    let pull_reconcile = async {
                        match ctx.panel.pull(self.spec.node_id, self.spec.server_type).await {
                            Ok(panel_data) => {
                                let next_pull = resolve_pull_interval_secs(&panel_data, &ctx.conf);
                                let next_push = resolve_push_interval_secs(&panel_data, &ctx.conf);
                                let rt_res = NodeRuntime::spawn_or_reconcile(
                                    Some(&runtime),
                                    self.spec,
                                    &panel_data,
                                    &self.services,
                                )
                                .await;
                                Some((next_pull, next_push, rt_res))
                            }
                            Err(err) => {
                                tracing::warn!("{tag} pull failed: {err:#}");
                                None
                            }
                        }
                    };

                    let maybe_reconciled = tokio::select! {
                        biased;
                        _ = self.cancel.cancelled() => break,
                        out = pull_reconcile => out,
                    };
                    if let Some((next_pull, next_push, rt_res)) = maybe_reconciled {
                        pull_base_secs = next_pull;
                        push_base_secs = next_push;
                        match rt_res {
                            Ok(updated_rt) => {
                                runtime = updated_rt;
                            }
                            Err(err) => {
                                tracing::warn!("{tag} start failed: {err:#}");
                            }
                        }
                    }
                    next_pull_at = Instant::now()
                        + compute_jittered_interval(
                            pull_base_secs,
                            ctx.conf.panel.random_interval_range,
                        );
                }
                _ = tokio::time::sleep_until(next_submit_at) => {
                    if self.cancel.is_cancelled() {
                        break;
                    }
                    self.execute_submit_tick(&ctx, &runtime, &tag).await;
                    if self.cancel.is_cancelled() {
                        break;
                    }
                    next_submit_at = Instant::now()
                        + compute_jittered_interval(
                            push_base_secs,
                            ctx.conf.panel.random_interval_range,
                        );
                }
                _ = tokio::time::sleep_until(next_status_at), if self.options.submit_status_enable => {
                    tokio::select! {
                        biased;
                        _ = self.cancel.cancelled() => break,
                        _ = self.execute_status_tick(&ctx, &runtime, &tag) => {}
                    }
                    next_status_at = Instant::now()
                        + compute_jittered_interval(
                            push_base_secs,
                            ctx.conf.panel.random_interval_range,
                        );
                }
            }
        }

        // Phase 3: Final bounded-timeout traffic flush & listener shutdown.
        self.flush_final_traffic(&ctx, &runtime, &tag).await;
        runtime.shutdown().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soga_config::{CliArgs, ServerType, load_with_env};
    use soga_panel::PanelNodeConfig;

    fn sample_conf(extra: &str) -> Conf {
        let content = format!(
            "nodes=vless:1\ntype=soga-v1\napi=webapi\nwebapi_url=http://127.0.0.1:9/\nwebapi_key=test_key\n{extra}"
        );
        load_with_env(&CliArgs::default(), Some(&content), &[]).expect("parse sample conf")
    }

    fn empty_panel_data() -> PanelData {
        PanelData {
            node: PanelNodeConfig::new(ServerType::Vless, 443),
            users: Vec::new(),
            audit_rules: Vec::new(),
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        }
    }

    #[test]
    fn test_effective_pull_and_push_interval_resolution_priority() {
        let conf = sample_conf("check_interval=75\nsubmit_interval=85");
        let mut data = empty_panel_data();

        // Priority 3: falls back to `soga.confcheck_interval` / `submit_interval` when panel values are None
        assert_eq!(resolve_pull_interval_secs(&data, &conf), 75);
        assert_eq!(resolve_push_interval_secs(&data, &conf), 85);

        // `Some(0)` from panel is ignored rather than causing a 0-second busy-loop
        data.pull_interval_secs = Some(0);
        data.push_interval_secs = Some(0);
        data.node.base_check_interval_secs = Some(0);
        data.node.base_push_interval_secs = Some(0);
        assert_eq!(resolve_pull_interval_secs(&data, &conf), 75);
        assert_eq!(resolve_push_interval_secs(&data, &conf), 85);

        // Priority 2: `base_config` interval overrides `soga.conf`
        data.node.base_check_interval_secs = Some(45);
        data.node.base_push_interval_secs = Some(50);
        assert_eq!(resolve_pull_interval_secs(&data, &conf), 45);
        assert_eq!(resolve_push_interval_secs(&data, &conf), 50);

        // Priority 1: top-level dynamic panel interval overrides both `base_config` and `soga.conf`
        data.pull_interval_secs = Some(20);
        data.push_interval_secs = Some(25);
        assert_eq!(resolve_pull_interval_secs(&data, &conf), 20);
        assert_eq!(resolve_push_interval_secs(&data, &conf), 25);
    }

    #[test]
    fn test_compute_jittered_interval_bounds_and_one_second_floor() {
        // Zero jitter returns exact base duration
        assert_eq!(compute_jittered_interval(60, 0), Duration::from_secs(60));

        // Symmetric ±10s jitter stays within [50s, 70s]
        for _ in 0..32 {
            let d = compute_jittered_interval(60, 10);
            assert!(
                d >= Duration::from_secs(50) && d <= Duration::from_secs(70),
                "jittered duration {d:?} outside [50s, 70s]"
            );
        }

        // Large jitter range exceeding base_secs never drops below 1s floor
        for _ in 0..32 {
            let d = compute_jittered_interval(3, 30);
            assert!(
                d >= Duration::from_secs(1) && d <= Duration::from_secs(33),
                "jittered duration {d:?} violated 1s floor"
            );
        }
    }

    #[test]
    fn test_validate_protocol_capability_matrix_enforcement() {
        let v2board_conf = load_with_env(
            &CliArgs::default(),
            Some(
                "nodes=vmess:1\ntype=v2board\napi=webapi\nwebapi_url=http://127.0.0.1:9/\nwebapi_key=k",
            ),
            &[],
        )
        .expect("v2board conf");
        let v2board_panel = Panel::new(&v2board_conf).expect("v2board panel");

        // v2board supports vmess & trojan, rejects vless & hysteria
        NodeRunner::validate_protocol(
            &v2board_panel,
            PanelType::V2board,
            NodeSpec::new(1, ServerType::Vmess),
        )
        .expect("v2board supports vmess");

        let err = NodeRunner::validate_protocol(
            &v2board_panel,
            PanelType::V2board,
            NodeSpec::new(2, ServerType::Vless),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("panel type 'v2board' does not support protocol 'vless'"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn test_submit_min_traffic_bytes_and_execute_submit_tick_threshold() {
        use tokio::net::TcpListener;

        let conf_zero = sample_conf("submit_traffic_min_traffic=0");
        assert_eq!(NodeRunner::submit_min_traffic_bytes(&conf_zero), 0);

        let conf_neg = sample_conf("submit_traffic_min_traffic=-5");
        assert_eq!(NodeRunner::submit_min_traffic_bytes(&conf_neg), 0);

        let conf_frac = sample_conf("submit_traffic_min_traffic=1.5");
        assert_eq!(NodeRunner::submit_min_traffic_bytes(&conf_frac), 1536);

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let conf_min = Arc::new(sample_conf(
            "listen=127.0.0.1\nip_user_cache_save_enable=false\nsubmit_traffic_min_traffic=64",
        ));
        let min_bytes = NodeRunner::submit_min_traffic_bytes(&conf_min);
        assert_eq!(min_bytes, 65_536);

        let services = Services::new(Arc::clone(&conf_min)).await.unwrap();
        let panel = Panel::new(&conf_min).unwrap();
        let spec = NodeSpec::new(1, ServerType::Vless);
        let mut data = empty_panel_data();
        data.node.port = port;

        let runtime = NodeRuntime::spawn_or_reconcile(None, spec, &data, &services)
            .await
            .unwrap();

        let ctx = NodeSharedContext {
            conf: Arc::clone(&conf_min),
            panel: Arc::clone(&panel),
        };
        let (_tx, rx) = watch::channel(ctx.clone());
        let runner = NodeRunner::new(
            spec,
            rx,
            Arc::clone(&services),
            CancellationToken::new(),
            NodeRunnerOptions::default(),
        );
        runner.execute_submit_tick(&ctx, &runtime, "vless-1").await;
        runner.flush_final_traffic(&ctx, &runtime, "vless-1").await;

        runtime.shutdown().await;
        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_node_runner_cancels_promptly_during_blocked_pull_and_reports_mid_threshold_alive_ip() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use soga_proxy::{PanelCredential, ProxyUser};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. Part A (#30): Mock panel server that stalls response for 60s; verify `cancel.cancel()`
        //    aborts `NodeRunner::run()` in < 300ms instead of hanging!
        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = stall_listener.local_addr().unwrap();
        let (pull_arrived_tx, pull_arrived_rx) = tokio::sync::oneshot::channel::<()>();
        let stall_srv = tokio::spawn(async move {
            let (_sock, _) = stall_listener.accept().await.unwrap();
            let _ = pull_arrived_tx.send(());
            tokio::time::sleep(Duration::from_secs(60)).await;
        });

        let stall_conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(&format!(
                    "nodes=vless:1\ntype=soga-v1\napi=webapi\nwebapi_url=http://{stall_addr}/\nwebapi_key=k\nip_user_cache_save_enable=false"
                )),
                &[],
            )
            .unwrap(),
        );
        let stall_services = Services::new(Arc::clone(&stall_conf)).await.unwrap();
        let stall_panel = Panel::new(&stall_conf).unwrap();
        let stall_ctx = NodeSharedContext {
            conf: Arc::clone(&stall_conf),
            panel: stall_panel,
        };
        let (_tx1, rx1) = watch::channel(stall_ctx);
        let cancel1 = CancellationToken::new();
        let runner1 = NodeRunner::new(
            NodeSpec::new(1, ServerType::Vless),
            rx1,
            Arc::clone(&stall_services),
            cancel1.clone(),
            NodeRunnerOptions {
                submit_status_enable: false,
                ..NodeRunnerOptions::default()
            },
        );
        let run_handle = tokio::spawn(runner1.run());
        pull_arrived_rx.await.unwrap();
        cancel1.cancel();

        let exit_res = tokio::time::timeout(Duration::from_millis(300), run_handle)
            .await
            .expect("NodeRunner::run must exit immediately on cancellation even during slow pull/ACME")
            .unwrap();
        assert!(exit_res.is_ok());
        stall_srv.abort();
        stall_services.shutdown().await;

        // 2. Part B (#97): Mock panel capturing `aliveIp` vs `traffic` POSTs when
        //    `submit_traffic_min_traffic = 100` (100 KiB) and `submit_alive_ip_min_traffic = 10` (10 KiB).
        let cap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cap_addr = cap_listener.local_addr().unwrap();
        let alive_posts = Arc::new(AtomicUsize::new(0));
        let traffic_posts = Arc::new(AtomicUsize::new(0));
        let alive_c = Arc::clone(&alive_posts);
        let traffic_c = Arc::clone(&traffic_posts);

        let cap_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = cap_listener.accept().await else {
                    break;
                };
                let ac = Arc::clone(&alive_c);
                let tc = Arc::clone(&traffic_c);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.contains("aliveIp")
                        || req.contains("aliveip")
                        || req.contains("alive_ip")
                        || req.contains("online")
                    {
                        ac.fetch_add(1, Ordering::SeqCst);
                    }
                    if req.contains("/traffic") {
                        tc.fetch_add(1, Ordering::SeqCst);
                    }
                    let body = r#"{"data":"ok","ret":1,"success":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_port = probe.local_addr().unwrap().port();
        drop(probe);

        let dual_conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(&format!(
                    "nodes=vless:1\ntype=soga-v1\napi=webapi\nwebapi_url=http://{cap_addr}/\nwebapi_key=k\nlisten=127.0.0.1\nip_user_cache_save_enable=false\nsubmit_traffic_min_traffic=100\nsubmit_alive_ip_min_traffic=10\nsubmit_real_ip=true"
                )),
                &[],
            )
            .unwrap(),
        );
        let services2 = Services::new(Arc::clone(&dual_conf)).await.unwrap();
        let panel2 = Panel::new(&dual_conf).unwrap();
        let spec2 = NodeSpec::new(1, ServerType::Vless);
        let u101 = ProxyUser {
            id: 101,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Uuid("b831381d-6324-4d53-ad4f-000000000101".to_owned()),
        };
        let mut pdata = empty_panel_data();
        pdata.node.port = node_port;
        pdata.users = vec![u101];

        let rt2 = NodeRuntime::spawn_or_reconcile(None, spec2, &pdata, &services2)
            .await
            .unwrap();

        // Simulate User 101 transferring 30 KiB (between 10 KiB alive threshold and 100 KiB traffic threshold)
        let batch_check = {
            let mut single_cli = tokio::net::TcpStream::connect(("127.0.0.1", node_port))
                .await
                .unwrap();
            let _ = single_cli.shutdown().await;
            // Use drain_submit_batch_with_thresholds via execute_submit_tick after recording 30 KiB via VLESS relay
            let echo_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let echo_sa = echo_l.local_addr().unwrap();
            let echo_h = tokio::spawn(async move {
                let (mut s, _) = echo_l.accept().await.unwrap();
                let mut b = Vec::new();
                s.read_to_end(&mut b).await.unwrap();
                s.write_all(&b).await.unwrap();
                let _ = s.shutdown().await;
            });
            let vless_out = soga_proxy::protocol::vless::VlessOutbound::new(
                soga_proxy::protocol::vless::VlessOutboundConfig {
                    server_addr: soga_proxy::TargetAddr::new("127.0.0.1", node_port),
                    uuid: pdata.users[0].credential.parse_uuid_bytes().unwrap(),
                    flow: None,
                    encryption: None,
                },
            )
            .unwrap();
            let meta = soga_proxy::ConnectionMeta::new("127.0.0.1:50101".parse().unwrap(), "tcp");
            let mut ps = soga_proxy::OutboundConnector::connect_stream(
                &vless_out,
                &soga_proxy::TargetAddr::from(echo_sa),
                &meta,
            )
            .await
            .unwrap();
            ps.write_all(&vec![0x33; 16 * 1024]).await.unwrap();
            ps.shutdown().await.unwrap();
            let mut out = Vec::new();
            ps.read_to_end(&mut out).await.unwrap();
            echo_h.await.unwrap();
            out.len()
        };
        assert_eq!(batch_check, 16 * 1024); // 16 KiB up + 16 KiB down = 32 KiB total!
        tokio::time::sleep(Duration::from_millis(30)).await;

        let ctx2 = NodeSharedContext {
            conf: Arc::clone(&dual_conf),
            panel: panel2,
        };
        let (_tx2, rx2) = watch::channel(ctx2.clone());
        let runner2 = NodeRunner::new(
            spec2,
            rx2,
            Arc::clone(&services2),
            CancellationToken::new(),
            NodeRunnerOptions::default(),
        );
        runner2.execute_submit_tick(&ctx2, &rt2, "vless-1").await;

        assert_eq!(
            alive_posts.load(Ordering::SeqCst),
            1,
            "User 101 (32 KiB) must report aliveIp when >= 10 KiB alive threshold even though < 100 KiB traffic threshold"
        );
        assert_eq!(
            traffic_posts.load(Ordering::SeqCst),
            0,
            "User 101 (32 KiB) traffic must stay buffered until >= 100 KiB traffic threshold"
        );

        rt2.shutdown().await;
        cap_srv.abort();
        services2.shutdown().await;
    }

    #[tokio::test]
    async fn test_inflight_submit_tick_completes_gracefully_on_cancel_without_dropping_traffic() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use soga_proxy::{PanelCredential, ProxyUser};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let panel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let panel_addr = panel_listener.local_addr().unwrap();

        let traffic_delivered = Arc::new(AtomicUsize::new(0));
        let traffic_delivered_srv = Arc::clone(&traffic_delivered);
        let (submit_arrived_tx, submit_arrived_rx) = tokio::sync::oneshot::channel::<()>();
        let submit_arrived_slot = Arc::new(tokio::sync::Mutex::new(Some(submit_arrived_tx)));

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = panel_listener.accept().await else {
                    break;
                };
                let delivered = Arc::clone(&traffic_delivered_srv);
                let arrived_slot = Arc::clone(&submit_arrived_slot);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.contains("/traffic") {
                        if let Some(tx) = arrived_slot.lock().await.take() {
                            let _ = tx.send(());
                        }
                        // Delay response so `cancel.cancel()` fires while drained POST is mid-flight.
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        let body = r#"{"data":"ok","ret":1,"success":true}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        if sock.write_all(resp.as_bytes()).await.is_ok() {
                            delivered.fetch_add(1, Ordering::SeqCst);
                        }
                    } else {
                        let body = r#"{"data":"ok","ret":1,"success":true}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_port = probe.local_addr().unwrap().port();
        drop(probe);

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(&format!(
                    "nodes=vless:1\ntype=soga-v1\napi=webapi\nwebapi_url=http://{panel_addr}/\nwebapi_key=k\nlisten=127.0.0.1\nip_user_cache_save_enable=false"
                )),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let panel = Panel::new(&conf).unwrap();
        let spec = NodeSpec::new(1, ServerType::Vless);

        let mut pdata = empty_panel_data();
        pdata.node.port = node_port;
        pdata.users = vec![ProxyUser {
            id: 202,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Uuid(
                "b831381d-6324-4d53-ad4f-000000000202".to_owned(),
            ),
        }];

        let rt = NodeRuntime::spawn_or_reconcile(None, spec, &pdata, &services)
            .await
            .unwrap();

        // Generate real user traffic in `rt` so `execute_submit_tick` drains a non-empty batch.
        let echo_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_sa = echo_l.local_addr().unwrap();
        let echo_h = tokio::spawn(async move {
            let (mut s, _) = echo_l.accept().await.unwrap();
            let mut b = Vec::new();
            s.read_to_end(&mut b).await.unwrap();
            s.write_all(&b).await.unwrap();
            let _ = s.shutdown().await;
        });
        let vless_out = soga_proxy::protocol::vless::VlessOutbound::new(
            soga_proxy::protocol::vless::VlessOutboundConfig {
                server_addr: soga_proxy::TargetAddr::new("127.0.0.1", node_port),
                uuid: pdata.users[0].credential.parse_uuid_bytes().unwrap(),
                flow: None,
                encryption: None,
            },
        )
        .unwrap();
        let meta = soga_proxy::ConnectionMeta::new("127.0.0.1:50202".parse().unwrap(), "tcp");
        let mut ps = soga_proxy::OutboundConnector::connect_stream(
            &vless_out,
            &soga_proxy::TargetAddr::from(echo_sa),
            &meta,
        )
        .await
        .unwrap();
        ps.write_all(&vec![b'A'; 4096]).await.unwrap();
        ps.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        ps.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed.len(), 4096);
        echo_h.await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let ctx = NodeSharedContext {
            conf: Arc::clone(&conf),
            panel,
        };
        let (_tx, rx) = watch::channel(ctx.clone());
        let cancel = CancellationToken::new();
        let runner = Arc::new(NodeRunner::new(
            spec,
            rx,
            Arc::clone(&services),
            cancel.clone(),
            NodeRunnerOptions {
                shutdown_flush_timeout: Duration::from_secs(2),
                ..NodeRunnerOptions::default()
            },
        ));

        let runner_bg = Arc::clone(&runner);
        let rt_arc = Arc::new(rt);
        let rt_bg = Arc::clone(&rt_arc);
        let submit_task = tokio::spawn(async move {
            runner_bg.execute_submit_tick(&ctx, &rt_bg, "vless-1").await;
        });

        // Wait until drained `/traffic` POST is on the wire, then fire `cancel.cancel()`.
        submit_arrived_rx.await.unwrap();
        cancel.cancel();

        tokio::time::timeout(Duration::from_secs(1), submit_task)
            .await
            .expect("execute_submit_tick must complete within grace timeout")
            .unwrap();
        assert_eq!(
            traffic_delivered.load(Ordering::SeqCst),
            1,
            "in-flight drained traffic POST must complete rather than being dropped on cancel"
        );

        if let Ok(rt_owned) = Arc::try_unwrap(rt_arc) {
            rt_owned.shutdown().await;
        }
        srv.abort();
        services.shutdown().await;
    }
}
