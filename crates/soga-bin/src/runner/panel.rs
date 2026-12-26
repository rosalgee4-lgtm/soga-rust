use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use anyhow::Result;
use soga_config::{Conf, NodeSpec};
use soga_core::Services;
use soga_panel::Panel;
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

use crate::runner::node::{NodeRunner, NodeRunnerOptions, NodeSharedContext};

/// Handle to an active [`NodeRunner`] task owned by [`PanelRunner`].
pub struct NodeRunnerHandle {
    pub spec: NodeSpec,
    reload_tx: watch::Sender<NodeSharedContext>,
    cancel: CancellationToken,
    join_handle: JoinHandle<Result<()>>,
}

impl NodeRunnerHandle {
    /// Broadcasts updated `(Arc<Conf>, Arc<Panel>)` context to a retained [`NodeRunner`].
    pub fn notify_reload(&self, ctx: NodeSharedContext) {
        let _ = self.reload_tx.send(ctx);
    }

    /// Returns `true` if the underlying [`NodeRunner`] task has already terminated.
    pub fn is_finished(&self) -> bool {
        self.join_handle.is_finished()
    }

    /// Signals cancellation and awaits graceful final traffic flush and listener teardown.
    pub async fn shutdown(self) {
        self.cancel.cancel();
        match self.join_handle.await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::warn!(
                    "[node {}:{}] exited with error during shutdown: {err:#}",
                    self.spec.server_type,
                    self.spec.node_id
                );
            }
            Err(join_err) => {
                tracing::error!(
                    "[node {}:{}] task panicked during shutdown: {join_err}",
                    self.spec.server_type,
                    self.spec.node_id
                );
            }
        }
    }
}

/// Computes the `(to_remove, retained, to_spawn)` diff between `active_specs` and `desired_nodes`,
/// preserving the exact declaration order of `desired_nodes` for newly spawned nodes.
pub(crate) fn diff_node_specs(
    active_specs: &HashSet<NodeSpec>,
    desired_nodes: &[NodeSpec],
) -> (Vec<NodeSpec>, Vec<NodeSpec>, Vec<NodeSpec>) {
    let desired_set: HashSet<NodeSpec> = desired_nodes.iter().copied().collect();

    let mut to_remove: Vec<NodeSpec> = active_specs
        .iter()
        .copied()
        .filter(|spec| !desired_set.contains(spec))
        .collect();
    to_remove.sort_by_key(|s| (s.server_type as u8, s.node_id));

    let mut retained = Vec::new();
    let mut to_spawn = Vec::new();
    for &spec in desired_nodes {
        if active_specs.contains(&spec) {
            retained.push(spec);
        } else {
            to_spawn.push(spec);
        }
    }

    (to_remove, retained, to_spawn)
}

/// Panel-level multi-protocol node supervisor.
///
/// Owns the shared `Arc<Panel>` client (connection pool + per-node ETag cache) and the
/// active `HashMap<NodeSpec, NodeRunnerHandle>` table across all `conf.nodes`.
pub struct PanelRunner {
    conf: Arc<Conf>,
    services: Arc<Services>,
    panel: Arc<Panel>,
    runners: HashMap<NodeSpec, NodeRunnerHandle>,
    cancel: CancellationToken,
    options: NodeRunnerOptions,
}

impl PanelRunner {
    /// Builds `Arc<Panel>` from `conf` and verifies upfront that every `NodeSpec` in
    /// `conf.nodes` is supported by the configured panel family (`11 × 9` capability matrix).
    pub fn prepare_panel(conf: &Conf) -> Result<Arc<Panel>> {
        let panel = Panel::new(conf)?;
        if conf.nodes.is_empty() {
            anyhow::bail!("no node configured, please set node_id or nodes");
        }
        for &spec in &conf.nodes {
            NodeRunner::validate_protocol(&panel, conf.panel.panel_type, spec)?;
        }
        Ok(panel)
    }

    /// Initializes `Panel` and spawns one [`NodeRunner`] per `NodeSpec` in `conf.nodes`.
    pub async fn start(conf: Arc<Conf>, services: Arc<Services>) -> Result<Self> {
        Self::start_with_options(conf, services, NodeRunnerOptions::default()).await
    }

    /// Initializes `PanelRunner` with explicit [`NodeRunnerOptions`].
    pub async fn start_with_options(
        conf: Arc<Conf>,
        services: Arc<Services>,
        options: NodeRunnerOptions,
    ) -> Result<Self> {
        let panel = Self::prepare_panel(&conf)?;
        let cancel = CancellationToken::new();

        let mut runner = Self {
            conf,
            services,
            panel,
            runners: HashMap::new(),
            cancel,
            options,
        };

        let initial_nodes = runner.conf.nodes.clone();
        for spec in initial_nodes {
            runner.spawn_node_runner(spec);
        }

        Ok(runner)
    }

    fn spawn_node_runner(&mut self, spec: NodeSpec) {
        let ctx = NodeSharedContext {
            conf: self.conf.clone(),
            panel: self.panel.clone(),
        };
        let (reload_tx, reload_rx) = watch::channel(ctx);
        let node_cancel = self.cancel.child_token();

        let node_runner = NodeRunner::new(
            spec,
            reload_rx,
            self.services.clone(),
            node_cancel.clone(),
            self.options,
        );

        let join_handle = tokio::spawn(async move {
            let res = node_runner.run().await;
            if let Err(ref err) = res {
                tracing::error!(
                    "[node {}:{}] terminated with fatal error: {err:#}",
                    spec.server_type,
                    spec.node_id
                );
            }
            res
        });

        self.runners.insert(
            spec,
            NodeRunnerHandle {
                spec,
                reload_tx,
                cancel: node_cancel,
                join_handle,
            },
        );
    }

    /// Commits an already-validated `(new_conf, new_panel)` pair across active, removed, and added nodes.
    pub async fn reload_with_panel(&mut self, new_conf: Arc<Conf>, new_panel: Arc<Panel>) {
        // Reap any runner whose task previously exited so it will be cleanly respawned if still desired.
        let exited_specs: Vec<NodeSpec> = self
            .runners
            .iter()
            .filter_map(|(&spec, handle)| handle.is_finished().then_some(spec))
            .collect();
        for spec in exited_specs {
            if let Some(handle) = self.runners.remove(&spec) {
                handle.shutdown().await;
            }
        }

        let active_specs: HashSet<NodeSpec> = self.runners.keys().copied().collect();
        let (to_remove, retained, to_spawn) = diff_node_specs(&active_specs, &new_conf.nodes);

        // 1. Concurrently shut down removed nodes so each performs its final flush & socket close.
        if !to_remove.is_empty() {
            let mut shutdown_set = JoinSet::new();
            for spec in &to_remove {
                if let Some(handle) = self.runners.remove(spec) {
                    shutdown_set.spawn(handle.shutdown());
                }
            }
            while shutdown_set.join_next().await.is_some() {}
        }

        // 2. Update panel-level state.
        self.conf = new_conf;
        self.panel = new_panel;

        // 3. Broadcast updated `(Conf, Panel)` to all retained NodeRunners.
        let updated_ctx = NodeSharedContext {
            conf: self.conf.clone(),
            panel: self.panel.clone(),
        };
        for spec in &retained {
            if let Some(handle) = self.runners.get(spec) {
                handle.notify_reload(updated_ctx.clone());
            }
        }

        // 4. Spawn newly added NodeRunners in config declaration order.
        for spec in &to_spawn {
            self.spawn_node_runner(*spec);
        }
    }

    /// Gracefully shuts down all active [`NodeRunner`]s concurrently (flushing final unsubmitted
    /// traffic).
    pub async fn shutdown(&mut self) {
        self.cancel.cancel();

        let mut shutdown_set = JoinSet::new();
        for (_, handle) in self.runners.drain() {
            shutdown_set.spawn(handle.shutdown());
        }
        while shutdown_set.join_next().await.is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soga_config::{CliArgs, ServerType, load_with_env};

    #[test]
    fn test_diff_node_specs_reconciles_added_removed_and_retained_multi_protocol_nodes() {
        let vless_1 = NodeSpec::new(1, ServerType::Vless);
        let trojan_1 = NodeSpec::new(1, ServerType::Trojan);
        let ss_5 = NodeSpec::new(5, ServerType::Ss);
        let hysteria_8 = NodeSpec::new(8, ServerType::Hysteria);
        let mieru_9 = NodeSpec::new(9, ServerType::Mieru);

        let active: HashSet<NodeSpec> = [vless_1, trojan_1, ss_5].into_iter().collect();
        let desired = vec![trojan_1, hysteria_8, vless_1, mieru_9];

        let (removed, retained, added) = diff_node_specs(&active, &desired);
        assert_eq!(removed, vec![ss_5]);
        assert_eq!(retained, vec![trojan_1, vless_1]);
        assert_eq!(added, vec![hysteria_8, mieru_9]);
    }

    #[test]
    fn test_prepare_panel_rejects_unsupported_node_protocol_transactionally() {
        // `v2board` does not support `hysteria` -> `prepare_panel` fails upfront before mutating state
        let invalid_conf = load_with_env(
            &CliArgs::default(),
            Some(
                "nodes=vmess:1;hysteria:2\ntype=v2board\napi=webapi\nwebapi_url=http://127.0.0.1:9/\nwebapi_key=secret",
            ),
            &[],
        )
        .expect("parse conf");
        let err = PanelRunner::prepare_panel(&invalid_conf).unwrap_err();
        assert!(
            err.to_string()
                .contains("panel type 'v2board' does not support protocol 'hysteria'"),
            "unexpected error: {err}"
        );

        // `soga-v1` supports all 9 protocols
        let valid_conf = load_with_env(
            &CliArgs::default(),
            Some(
                "nodes=vmess:1;vless:2;trojan:3;ss:4;ssr:5;hysteria:6;anytls:7;mieru:8;socks:9\ntype=soga-v1\napi=webapi\nwebapi_url=http://127.0.0.1:9/\nwebapi_key=secret",
            ),
            &[],
        )
        .expect("parse soga-v1 conf");
        PanelRunner::prepare_panel(&valid_conf).expect("soga-v1 supports all 9 protocols");
    }
}
