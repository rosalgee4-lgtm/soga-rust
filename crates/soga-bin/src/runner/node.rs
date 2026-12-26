use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use soga_config::{Conf, NodeSpec, PanelType};
use soga_core::{NodeRuntime, Services};
use soga_panel::{Panel, PanelData, filter_submit_batch, jitter_duration};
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
    /// (`..`, logging warnings without restoring drained traffic on failure to avoid quadratic double-billing).
    async fn execute_submit_tick(&self, ctx: &NodeSharedContext, runtime: &NodeRuntime, tag: &str) {
        let submit_real_ip = ctx.conf.limit.submit_real_ip || ctx.conf.panel.submit_real_ip;
        let min_traffic_bytes = Self::submit_min_traffic_bytes(&ctx.conf);
        let raw_batch =
            runtime.drain_submit_batch_with_min_traffic(submit_real_ip, min_traffic_bytes);

        let filtered = filter_submit_batch(
            &raw_batch,
            ctx.conf.panel.submit_traffic_min_traffic,
            ctx.conf.panel.submit_alive_ip_min_traffic,
        );

        if filtered.is_empty() {
            tracing::info!("{tag} push success, alive user: 0");
            return;
        }

        let alive_users = filtered.alive_ips.len();
        match ctx
            .panel
            .submit(self.spec.node_id, self.spec.server_type, &filtered)
            .await
        {
            Ok(()) => {
                tracing::info!("{tag} push success, alive user: {alive_users}");
            }
            Err(err) => {
                tracing::warn!("{tag} push failed, alive user: {alive_users}, error: {err:#}");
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
        let min_traffic_bytes = Self::submit_min_traffic_bytes(&ctx.conf);
        let raw_batch =
            runtime.drain_submit_batch_with_min_traffic(submit_real_ip, min_traffic_bytes);
        let filtered = filter_submit_batch(
            &raw_batch,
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

            match ctx.panel.pull(self.spec.node_id, self.spec.server_type).await {
                Ok(panel_data) => {
                    let pull_secs = resolve_pull_interval_secs(&panel_data, &ctx.conf);
                    let push_secs = resolve_push_interval_secs(&panel_data, &ctx.conf);
                    match NodeRuntime::spawn_or_reconcile(
                        None,
                        self.spec,
                        &panel_data,
                        &self.services,
                    )
                    .await
                    {
                        Ok(rt) => {
                            break (rt, pull_secs, push_secs);
                        }
                        Err(err) => {
                            if self.options.fail_fast_initial_pull {
                                return Err(err.context(format!("{tag} start failed")));
                            }
                            tracing::warn!("{tag} start failed: {err:#}");
                        }
                    }
                }
                Err(err) => {
                    if self.options.fail_fast_initial_pull {
                        return Err(err.context(format!("{tag} initial pull failed")));
                    }
                    tracing::warn!("{tag} pull failed: {err:#}");
                }
            }

            let retry_delay =
                compute_jittered_interval(retry_base_secs, ctx.conf.panel.random_interval_range);

            tokio::select! {
                _ = self.cancel.cancelled() => {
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
                    // edits in soga.conf apply without waiting for the previous pull timer.
                    match ctx.panel.pull(self.spec.node_id, self.spec.server_type).await {
                        Ok(panel_data) => {
                            pull_base_secs = resolve_pull_interval_secs(&panel_data, &ctx.conf);
                            push_base_secs = resolve_push_interval_secs(&panel_data, &ctx.conf);
                            match NodeRuntime::spawn_or_reconcile(
                                Some(&runtime),
                                self.spec,
                                &panel_data,
                                &self.services,
                            )
                            .await
                            {
                                Ok(updated_rt) => {
                                    runtime = updated_rt;
                                }
                                Err(err) => {
                                    tracing::warn!("{tag} start failed: {err:#}");
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!("{tag} pull failed: {err:#}");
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
                    match ctx.panel.pull(self.spec.node_id, self.spec.server_type).await {
                        Ok(panel_data) => {
                            pull_base_secs = resolve_pull_interval_secs(&panel_data, &ctx.conf);
                            push_base_secs = resolve_push_interval_secs(&panel_data, &ctx.conf);
                            match NodeRuntime::spawn_or_reconcile(
                                Some(&runtime),
                                self.spec,
                                &panel_data,
                                &self.services,
                            )
                            .await
                            {
                                Ok(updated_rt) => {
                                    runtime = updated_rt;
                                }
                                Err(err) => {
                                    tracing::warn!("{tag} start failed: {err:#}");
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!("{tag} pull failed: {err:#}");
                        }
                    }
                    next_pull_at = Instant::now()
                        + compute_jittered_interval(
                            pull_base_secs,
                            ctx.conf.panel.random_interval_range,
                        );
                }
                _ = tokio::time::sleep_until(next_submit_at) => {
                    self.execute_submit_tick(&ctx, &runtime, &tag).await;
                    next_submit_at = Instant::now()
                        + compute_jittered_interval(
                            push_base_secs,
                            ctx.conf.panel.random_interval_range,
                        );
                }
                _ = tokio::time::sleep_until(next_status_at), if self.options.submit_status_enable => {
                    self.execute_status_tick(&ctx, &runtime, &tag).await;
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
}
