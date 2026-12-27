use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::sync::{Arc, Weak};

use anyhow::Result;
use parking_lot::Mutex;
use soga_config::{Conf, NodeSpec};
use soga_panel::{PanelData, PanelNodeConfig, SubmitBatch, filter_submit_batch};
use soga_proxy::{InboundProtocolHandler, ProxyUser, TlsMode, canonical_ip};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::audit::AuditEngine;
use crate::cert::{CertManager, ResolvedTlsMaterial};
use crate::dispatch::Dispatcher;
use crate::dns::CompiledPanelDnsRoutes;
use crate::inbound::{
    RunningInbound, inbound_requires_tls_material, prevalidate_node_inbound_config,
    start_node_inbound,
};
use crate::ip_cache::IpCacheManager;
use crate::limit::NodeLimiters;
use crate::services::Services;
use crate::user::CoreUserStore;

/// Fingerprint of every socket-level, TLS-level, and protocol-framing parameter on a node.
///
/// - If `NodeTopologyKey` is **unchanged** across panel polls, `NodeRuntime::spawn_or_reconcile`
///   performs a 100% lock-free in-place update of users, speed/device limits, audit rules,
///   whitelists, and `PanelDnsRoute`s without dropping a single active TCP or UDP connection!
/// - If `NodeTopologyKey` **changes** (e.g. port, transport, TLS mode, certificate SHA-256, cipher,
///   REALITY keys, or `listen` NIC set), listeners are cleanly rebound and swapped.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NodeTopologyKey {
    spec: NodeSpec,
    listen_ips: Vec<IpAddr>,
    tfo: bool,
    mptcp: bool,
    proxy_protocol: bool,
    udp_proxy_protocol: bool,
    force_proxy_protocol: bool,
    udp_timeout: i64,
    tls_alpn: Vec<String>,
    tls_min_version: String,
    tls_max_version: String,
    tls_prefer_server_cipher_suites: bool,
    tls_cipher_suites: String,
    force_close_ssl: bool,
    tunnel_enable: bool,
    tunnel_type: String,
    tunnel_password: String,
    tunnel_method: String,
    tunnel_mux: bool,
    tunnel_mux_version: String,
    tunnel_ws_path: String,
    vmess_auth_mode: String,
    vmess_reduce_memory: bool,
    vmess_fallback: soga_config::FallbackAddr,
    vmess_invalid_access: soga_config::InvalidAccessConf,
    trojan_remote: soga_config::FallbackAddr,
    anytls_fallback: soga_config::FallbackAddr,
    ss_invalid_access: soga_config::InvalidAccessConf,
    ss_obfs_mode: String,
    ss_obfs_udp: bool,
    ssr_cid_limit: bool,
    mu_suffix: String,
    mu_regex: String,
    single_port_mode: bool,
    port: u16,
    port_range: Option<(u16, u16)>,
    transport: soga_proxy::TransportKind,
    tls_mode: TlsMode,
    cert_sha256: Option<[u8; 32]>,
    alter_id: u16,
    host: String,
    path: String,
    service_name: String,
    cipher: String,
    password: String,
    method: String,
    protocol: String,
    obfs: String,
    obfs_password: String,
    ss_simple_obfs: soga_panel::SimpleObfsMode,
    flow: String,
    decryption: String,
    server_names: Vec<String>,
    private_key: String,
    short_ids: Vec<String>,
    dest: String,
    ech_key: String,
    xhttp: Option<soga_proxy::XhttpConfig>,
    up_bps: u64,
    down_bps: u64,
    padding_scheme: Vec<String>,
    mieru_transport: soga_panel::MieruTransport,
    traffic_pattern: String,
    force_user_hint: bool,
}

impl NodeTopologyKey {
    fn compute(
        spec: NodeSpec,
        conf: &Conf,
        panel_node: &PanelNodeConfig,
        listen_ips: &[IpAddr],
        tls_material: Option<&Arc<ResolvedTlsMaterial>>,
    ) -> Self {
        Self {
            spec,
            listen_ips: listen_ips.to_vec(),
            tfo: conf.listen.tfo,
            mptcp: conf.listen.mptcp,
            proxy_protocol: conf.listen.proxy_protocol,
            udp_proxy_protocol: conf.listen.udp_proxy_protocol,
            force_proxy_protocol: conf.listen.force_proxy_protocol,
            udp_timeout: conf.listen.udp_timeout,
            tls_alpn: conf.tls.tls_alpn.clone(),
            tls_min_version: conf.tls.tls_min_version.clone(),
            tls_max_version: conf.tls.tls_max_version.clone(),
            tls_prefer_server_cipher_suites: conf.tls.tls_prefer_server_cipher_suites,
            tls_cipher_suites: conf.tls.tls_cipher_suites.clone(),
            force_close_ssl: conf.tls.force_close_ssl,
            tunnel_enable: conf.tunnel.enable,
            tunnel_type: conf.tunnel.tunnel_type.clone(),
            tunnel_password: conf.tunnel.password.clone(),
            tunnel_method: conf.tunnel.method.clone(),
            tunnel_mux: conf.tunnel.mux,
            tunnel_mux_version: conf.tunnel.mux_version.clone(),
            tunnel_ws_path: conf.tunnel.ws_path.clone(),
            vmess_auth_mode: conf.vmess.auth_mode.clone(),
            vmess_reduce_memory: conf.vmess.reduce_memory,
            vmess_fallback: conf.vmess.fallback.clone(),
            vmess_invalid_access: conf.vmess.aead_invalid_access,
            trojan_remote: conf.fallback.trojan_remote.clone(),
            anytls_fallback: conf.fallback.anytls_fallback.clone(),
            ss_invalid_access: conf.ss_ssr.ss_invalid_access,
            ss_obfs_mode: conf.ss_ssr.ss_obfs_mode.clone(),
            ss_obfs_udp: conf.ss_ssr.ss_obfs_udp,
            ssr_cid_limit: conf.ss_ssr.ssr_cid_limit,
            mu_suffix: conf.ss_ssr.mu_suffix.clone(),
            mu_regex: conf.ss_ssr.mu_regex.clone(),
            single_port_mode: panel_node.single_port_mode,
            port: panel_node.port,
            port_range: panel_node.port_range,
            transport: panel_node.transport,
            tls_mode: panel_node.tls_mode,
            cert_sha256: tls_material.map(|m| m.fingerprint_sha256),
            alter_id: panel_node.alter_id,
            host: panel_node.host.clone(),
            path: panel_node.path.clone(),
            service_name: panel_node.service_name.clone(),
            cipher: panel_node.cipher.clone(),
            password: panel_node.password.clone(),
            method: panel_node.method.clone(),
            protocol: panel_node.protocol.clone(),
            obfs: panel_node.obfs.clone(),
            obfs_password: panel_node.obfs_password.clone(),
            ss_simple_obfs: panel_node.ss_simple_obfs,
            flow: panel_node.flow.clone(),
            decryption: panel_node.decryption.clone(),
            server_names: panel_node.server_names.clone(),
            private_key: panel_node.private_key.clone(),
            short_ids: panel_node.short_ids.clone(),
            dest: panel_node.dest.clone(),
            ech_key: panel_node.ech_key.clone(),
            xhttp: panel_node.xhttp.clone(),
            up_bps: panel_node.up_bps,
            down_bps: panel_node.down_bps,
            padding_scheme: panel_node.padding_scheme.clone(),
            mieru_transport: panel_node.mieru_transport,
            traffic_pattern: panel_node.traffic_pattern.clone(),
            force_user_hint: panel_node.force_user_hint || conf.fallback.mieru_force_user_hint,
        }
    }

    /// Returns `true` if ONLY `cert_sha256` changed while all socket/protocol parameters remained identical
    /// (allowing zero-downtime `TlsInbound::reload_server_config` without rebinding TCP sockets!).
    fn differs_only_in_tls_cert(&self, other: &Self) -> bool {
        if self.cert_sha256.is_none()
            || other.cert_sha256.is_none()
            || self.cert_sha256 == other.cert_sha256
        {
            return false;
        }
        let mut clone_self = self.clone();
        clone_self.cert_sha256 = other.cert_sha256;
        &clone_self == other
    }
}

/// Resolves `conf.listen.listen` into concrete bind [`IpAddr`]s,
/// supporting empty/wildcard (`0.0.0.0`, dual-stack expanded by `TcpInboundListener::bind_dual_stack`),
/// explicit IP lists, and `listen=all` host NIC enumeration via `libc::getifaddrs`.
pub fn resolve_listen_ips(listen_conf: &[String]) -> Vec<IpAddr> {
    if listen_conf.is_empty() {
        return vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)];
    }

    let mut out = Vec::new();
    for item in listen_conf {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.eq_ignore_ascii_case("all") {
            let nic_ips = enumerate_host_non_loopback_ips();
            if nic_ips.is_empty() {
                warn!("listen=all: no local ip found, listen on all addresses");
                push_unique_ip(&mut out, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            } else {
                for ip in nic_ips {
                    push_unique_ip(&mut out, ip);
                }
            }
            continue;
        }

        let clean = trimmed.trim_start_matches('[').trim_end_matches(']');
        match IpAddr::from_str(clean) {
            Ok(ip) => push_unique_ip(&mut out, ip),
            Err(_) => {
                warn!("invalid listen address '{}', fallback to 0.0.0.0", trimmed);
                push_unique_ip(&mut out, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            }
        }
    }

    if out.is_empty() {
        out.push(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }
    out
}

fn push_unique_ip(out: &mut Vec<IpAddr>, ip: IpAddr) {
    let c = if ip.is_unspecified() {
        ip
    } else {
        canonical_ip(ip)
    };
    if !out.contains(&c) {
        out.push(c);
    }
}

/// Enumerates all `IFF_UP`, non-loopback, non-link-local IPv4 and IPv6 addresses across host NICs via POSIX `getifaddrs`.
#[cfg(unix)]
pub fn enumerate_host_non_loopback_ips() -> Vec<IpAddr> {
    use std::net::Ipv6Addr;

    let mut addrs_ptr: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` writes a valid linked list pointer on return code 0 and requires `freeifaddrs`.
    let rc = unsafe { libc::getifaddrs(&mut addrs_ptr) };
    if rc != 0 || addrs_ptr.is_null() {
        return Vec::new();
    }

    let mut ips = Vec::new();
    let mut cur = addrs_ptr;
    // SAFETY: We walk the null-terminated `ifaddrs` linked list before calling `freeifaddrs(addrs_ptr)`.
    unsafe {
        while !cur.is_null() {
            let ifa = &*cur;
            let flags = ifa.ifa_flags as i32;
            let is_up = (flags & libc::IFF_UP) != 0;
            let is_loopback = (flags & libc::IFF_LOOPBACK) != 0;

            if is_up && !is_loopback && !ifa.ifa_addr.is_null() {
                let family = (*ifa.ifa_addr).sa_family as i32;
                if family == libc::AF_INET {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    let ip4 = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    if !ip4.is_loopback() && !ip4.is_unspecified() && !ip4.is_link_local() {
                        push_unique_ip(&mut ips, IpAddr::V4(ip4));
                    }
                } else if family == libc::AF_INET6 {
                    let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                    let ip6 = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    let seg0 = ip6.segments()[0];
                    let is_v6_link_local = (seg0 & 0xffc0) == 0xfe80;
                    if !ip6.is_loopback() && !ip6.is_unspecified() && !is_v6_link_local {
                        push_unique_ip(&mut ips, IpAddr::V6(ip6));
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(addrs_ptr);
    }

    ips
}

#[cfg(not(unix))]
pub fn enumerate_host_non_loopback_ips() -> Vec<IpAddr> {
    Vec::new()
}

/// Live runtime supervisor for a single `(node_id, server_type)` instance (`.. `).
pub struct NodeRuntime {
    spec: NodeSpec,
    topology: Mutex<NodeTopologyKey>,
    user_store: Arc<CoreUserStore>,
    ip_cache: Arc<IpCacheManager>,
    limiters: Arc<NodeLimiters>,
    audit: Arc<AuditEngine>,
    cert: Arc<CertManager>,
    dispatcher: Arc<Dispatcher>,
    inbound: AsyncMutex<Option<RunningInbound>>,
    retired_handlers: Arc<Mutex<Vec<Weak<dyn InboundProtocolHandler>>>>,
    listener_cancel: CancellationToken,
    conn_cancel: CancellationToken,
}

impl std::fmt::Debug for NodeRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeRuntime")
            .field("spec", &self.spec)
            .field("connection_stats", &self.connection_stats())
            .finish()
    }
}

impl NodeRuntime {
    fn propagate_users_to_retired_handlers(
        retired: &Mutex<Vec<Weak<dyn InboundProtocolHandler>>>,
        users: &[ProxyUser],
    ) {
        let mut guard = retired.lock();
        guard.retain(|w| {
            if let Some(handler) = w.upgrade() {
                handler.update_users(users);
                true
            } else {
                false
            }
        });
    }

    fn apply_hot_policy_and_users(
        &self,
        conf: &Conf,
        panel_data: &PanelData,
        users: &[ProxyUser],
        compiled_panel_dns: CompiledPanelDnsRoutes,
    ) {
        let diff = self.user_store.update_users(users);
        if diff.has_changes() {
            info!(
                "{} users: total {}, added {}, changed {}, removed {}",
                self.spec, diff.total, diff.added, diff.changed, diff.removed
            );
        }
        self.ip_cache.update_conf(conf);
        self.limiters.update_node_limits(
            panel_data.node.speed_limit_bps,
            panel_data.node.client_limit,
        );
        self.limiters.update_users(users);
        self.limiters.update_whitelist(&panel_data.white_list);
        self.audit.update_global_conf(conf);
        self.audit.update_panel_policy(
            &panel_data.audit_rules,
            &panel_data.node.block_rules,
            &panel_data.white_list,
            panel_data.node.forbidden_bit_torrent,
            compiled_panel_dns,
        );
        self.dispatcher
            .update_policy(conf, panel_data.node.forbidden_bit_torrent);
        Self::propagate_users_to_retired_handlers(&self.retired_handlers, users);
    }

    /// Creates a new [`NodeRuntime`] or reconciles an existing one:
    /// - If `existing` has identical listener/TLS/protocol topology (or only a renewed TLS certificate),
    ///   performs lock-free in-place hot update of users, audit rules, whitelist, panel DNS routes, and limits!
    /// - Otherwise binds new TCP/UDP/QUIC listeners across resolved listen addresses (`listen=all` multi-NIC
    ///   enumeration or explicit IP), preserves unsubmitted user traffic, IP cache state, and surviving
    ///   multiplexed connections (`conn_cancel` + `Dispatcher`), and shuts down only old listener sockets.
    pub async fn spawn_or_reconcile(
        existing: Option<&Arc<Self>>,
        spec: NodeSpec,
        panel_data: &PanelData,
        services: &Arc<Services>,
    ) -> Result<Arc<Self>> {
        let conf = services.current_conf();

        // 1. Clone the panel-provided user list.
        let users = panel_data.users.clone();

        let prev_active_state = if let Some(prev) = existing {
            let guard = prev.inbound.lock().await;
            let has_active = guard.is_some();
            let has_reloadable_tls = guard
                .as_ref()
                .is_some_and(|r| r.has_reloadable_tls_layer());
            let prev_cert_sha = prev.topology.lock().cert_sha256;
            Some((has_active, has_reloadable_tls, prev_cert_sha))
        } else {
            None
        };
        let has_active_inbound = prev_active_state.is_some_and(|(has_active, _, _)| has_active);

        // 2. Resolve TLS certificate material if required by `(spec, panel_data.node)`.
        //    When `existing` already has active listeners, `resolve_for_node_with_mode(..., true)`
        //    never blocks on missing/expired certificates and retains existing TLS listeners across
        //    user/limiter/audit/DNS hot updates!
        let mut cert_resolve_failed = None;
        let tls_material = match services
            .cert
            .resolve_for_node_with_mode(spec, &panel_data.node, has_active_inbound)
            .await
        {
            Ok(Some(mat)) => Some(mat),
            Ok(None)
                if has_active_inbound
                    && prev_active_state.is_some_and(|(_, _, sha)| sha.is_some())
                    && inbound_requires_tls_material(spec, &conf, &panel_data.node) =>
            {
                warn!(
                    "{spec} certificate renewal pending in background; retaining existing TLS listeners if non-certificate topology is unchanged"
                );
                cert_resolve_failed = Some(anyhow::anyhow!(
                    "{spec} certificate renewal pending in background"
                ));
                None
            }
            Ok(None) => None,
            Err(err) => {
                if has_active_inbound {
                    warn!(
                        "{spec} certificate resolution failed ({err:#}); retaining existing TLS listeners if non-certificate topology is unchanged"
                    );
                    cert_resolve_failed = Some(err);
                    None
                } else {
                    return Err(err);
                }
            }
        };

        // 3. Resolve target listen IP addresses (`listen=all` or explicit/wildcard) and compute topology key.
        let listen_ips = resolve_listen_ips(&conf.listen.listen);
        let mut next_topology = NodeTopologyKey::compute(
            spec,
            &conf,
            &panel_data.node,
            &listen_ips,
            tls_material.as_ref(),
        );
        if cert_resolve_failed.is_some()
            && let Some((true, _, Some(prev_sha))) = prev_active_state
        {
            next_topology.cert_sha256 = Some(prev_sha);
        }

        let compiled_panel_dns =
            CompiledPanelDnsRoutes::compile(&panel_data.node.dns_routes, Some(&services.geo));

        // 4. Fast Path: In-place zero-downtime hot update when topology is unchanged AND listeners are active!
        if let Some(prev) = existing {
            let (has_active_inbound, has_reloadable_tls, _) =
                prev_active_state.unwrap_or((false, false, None));
            let (same_topo, cert_only_diff) = {
                let prev_topo = prev.topology.lock();
                (
                    *prev_topo == next_topology,
                    prev_topo.differs_only_in_tls_cert(&next_topology),
                )
            };

            if has_active_inbound && (same_topo || (cert_only_diff && has_reloadable_tls)) {
                if cert_only_diff
                    && let Some(ref mat) = tls_material
                    && let Some(ref running) = *prev.inbound.lock().await
                {
                    running.reload_tls_material(&conf, &panel_data.node, mat)?;
                }

                *prev.topology.lock() = next_topology;
                prev.apply_hot_policy_and_users(&conf, panel_data, &users, compiled_panel_dns);

                if let Some(ref running) = *prev.inbound.lock().await {
                    running.update_users(&users);
                }

                return Ok(Arc::clone(prev));
            }

            if let Some(cert_err) = cert_resolve_failed {
                // Non-certificate topology changed while cert resolution failed: still refresh users,
                // limiters, and audit rules on the running instance without tearing down working listeners.
                prev.apply_hot_policy_and_users(&conf, panel_data, &users, compiled_panel_dns);
                if let Some(ref running) = *prev.inbound.lock().await {
                    running.update_users(&users);
                }
                return Err(cert_err);
            }
        } else if let Some(cert_err) = cert_resolve_failed {
            return Err(cert_err);
        }

        // 5. Rebind Path: Pre-validate all protocol/transport parameters in memory BEFORE tearing
        //    down active listeners, then carry over user store, IP cache, limiters, audit engine,
        //    uncancelled `conn_cancel`, and `Dispatcher` so surviving multiplexed H2 / gRPC /
        //    XHTTP / Tunnel connections continue opening and relaying new streams seamlessly!
        let (
            user_store,
            ip_cache,
            limiters,
            audit,
            dispatcher,
            retired_handlers,
            conn_cancel,
            deferred_prev_for_disjoint_rebind,
        ) = if let Some(prev) = existing {
            if let Err(err) = prevalidate_node_inbound_config(
                spec,
                &conf,
                &panel_data.node,
                &users,
                tls_material.as_ref(),
            ) {
                prev.apply_hot_policy_and_users(&conf, panel_data, &users, compiled_panel_dns);
                if let Some(ref running) = *prev.inbound.lock().await {
                    running.update_users(&users);
                }
                return Err(err);
            }
            let target_ports = crate::inbound::expand_target_ports(&panel_data.node).unwrap_or_default();
            let old_ports = prev
                .inbound
                .lock()
                .await
                .as_ref()
                .map_or_else(Vec::new, |r| r.claimed_ports());
            let ports_disjoint =
                !old_ports.is_empty() && !target_ports.iter().any(|p| old_ports.contains(p));
            if !ports_disjoint {
                prev.shutdown_listeners_only().await;
            } else if let Some(ref running) = *prev.inbound.lock().await {
                running.update_users(&users);
            }
            prev.apply_hot_policy_and_users(&conf, panel_data, &users, compiled_panel_dns);

            let (reused_conn_cancel, reused_dispatcher) = if prev.conn_cancel.is_cancelled() {
                let fresh_conn_cancel = services.cancel.child_token();
                let fresh_disp = Dispatcher::new(
                    spec,
                    &conf,
                    panel_data.node.forbidden_bit_torrent,
                    Arc::clone(&prev.user_store),
                    Arc::clone(&prev.ip_cache),
                    Arc::clone(&prev.limiters),
                    Arc::clone(&prev.audit),
                    Arc::clone(&services.router),
                    Arc::clone(&services.access_log),
                    fresh_conn_cancel.clone(),
                );
                (fresh_conn_cancel, fresh_disp)
            } else {
                (prev.conn_cancel.clone(), Arc::clone(&prev.dispatcher))
            };

            (
                Arc::clone(&prev.user_store),
                Arc::clone(&prev.ip_cache),
                Arc::clone(&prev.limiters),
                Arc::clone(&prev.audit),
                reused_dispatcher,
                Arc::clone(&prev.retired_handlers),
                reused_conn_cancel,
                ports_disjoint.then_some(prev),
            )
        } else {
            let fresh_conn_cancel = services.cancel.child_token();
            let store = Arc::new(CoreUserStore::new());
            let diff = store.update_users(&users);
            if diff.has_changes() {
                info!(
                    "{spec} users: total {}, added {}, changed {}, removed {}",
                    diff.total, diff.added, diff.changed, diff.removed
                );
            }
            let cache =
                IpCacheManager::load_and_spawn(&conf, spec, fresh_conn_cancel.clone()).await;
            let lim = services.limiters.for_node(
                spec,
                panel_data.node.speed_limit_bps,
                panel_data.node.client_limit,
            );
            lim.update_users(&users);
            lim.update_whitelist(&panel_data.white_list);

            let aud = AuditEngine::new(
                &conf,
                Some(Arc::clone(&services.geo)),
                Arc::clone(&services.dns),
                Arc::clone(&services.global_block_list),
                Arc::clone(&services.global_white_list),
            );
            aud.update_panel_policy(
                &panel_data.audit_rules,
                &panel_data.node.block_rules,
                &panel_data.white_list,
                panel_data.node.forbidden_bit_torrent,
                compiled_panel_dns,
            );

            let weak_audit = Arc::downgrade(&aud);
            services.geo.on_update(Arc::new(move || {
                if let Some(a) = weak_audit.upgrade() {
                    a.recompile_geo();
                }
            }));

            let disp = Dispatcher::new(
                spec,
                &conf,
                panel_data.node.forbidden_bit_torrent,
                Arc::clone(&store),
                Arc::clone(&cache),
                Arc::clone(&lim),
                Arc::clone(&aud),
                Arc::clone(&services.router),
                Arc::clone(&services.access_log),
                fresh_conn_cancel.clone(),
            );

            (
                store,
                cache,
                lim,
                aud,
                disp,
                Arc::new(Mutex::new(Vec::new())),
                fresh_conn_cancel,
                None,
            )
        };

        let listener_cancel = conn_cancel.child_token();
        let running_inbound = match start_node_inbound(
            spec,
            &conf,
            &panel_data.node,
            &users,
            tls_material.as_ref(),
            &listen_ips,
            Arc::clone(ip_cache.cache()),
            Arc::clone(&dispatcher),
            listener_cancel.clone(),
        )
        .await
        {
            Ok(inbound) => {
                if let Some(prev) = deferred_prev_for_disjoint_rebind {
                    prev.shutdown_listeners_only().await;
                }
                inbound
            }
            Err(err) => {
                if let Some(prev) = deferred_prev_for_disjoint_rebind
                    && let Some(ref running) = *prev.inbound.lock().await
                {
                    running.update_users(&users);
                }
                return Err(err);
            }
        };

        Ok(Arc::new(Self {
            spec,
            topology: Mutex::new(next_topology),
            user_store,
            ip_cache,
            limiters,
            audit,
            cert: Arc::clone(&services.cert),
            dispatcher,
            inbound: AsyncMutex::new(Some(running_inbound)),
            retired_handlers,
            listener_cancel,
            conn_cancel,
        }))
    }

    #[inline]
    pub fn spec(&self) -> NodeSpec {
        self.spec
    }

    /// Atomically drains raw accumulated traffic, alive IPs, and audit logs for `panel.submit(...)`.
    pub fn drain_submit_batch(&self, submit_real_ip: bool) -> SubmitBatch {
        let traffic = self.user_store.drain_traffic();
        let alive_ips = self.limiters.drain_alive_ips(submit_real_ip);
        let audit_logs = self.audit.drain_audit_logs();
        SubmitBatch {
            traffic,
            alive_ips,
            audit_logs,
        }
    }

    /// Atomically drains accumulated traffic only for users whose total bytes meet `min_traffic_bytes`
    /// (preserving sub-threshold users' bytes in `CoreUserStore` across intervals), alongside alive IPs
    /// and audit logs for `panel.submit(...)`.
    pub fn drain_submit_batch_with_min_traffic(
        &self,
        submit_real_ip: bool,
        min_traffic_bytes: u64,
    ) -> SubmitBatch {
        let traffic = self.user_store.drain_traffic_above_min(min_traffic_bytes);
        let alive_ips = self.limiters.drain_alive_ips(submit_real_ip);
        let audit_logs = self.audit.drain_audit_logs();
        SubmitBatch {
            traffic,
            alive_ips,
            audit_logs,
        }
    }

    /// Drains a [`SubmitBatch`] evaluating `submit_alive_ip_min_kib` against the unfiltered
    /// current-cycle per-user byte snapshot BEFORE filtering `traffic` by `submit_traffic_min_kib`,
    /// so users whose traffic lies between the two thresholds still report online IPs accurately.
    pub fn drain_submit_batch_with_thresholds(
        &self,
        submit_real_ip: bool,
        submit_traffic_min_kib: f64,
        submit_alive_ip_min_kib: f64,
    ) -> SubmitBatch {
        let min_traffic_bytes = if submit_traffic_min_kib > 0.0 {
            (submit_traffic_min_kib * 1024.0) as u64
        } else {
            0
        };
        let (drained_traffic, cycle_traffic) = self
            .user_store
            .drain_traffic_with_cycle_snapshot(min_traffic_bytes);
        let raw_alive_ips = self.limiters.drain_alive_ips(submit_real_ip);
        let audit_logs = self.audit.drain_audit_logs();

        let alive_eval = SubmitBatch {
            traffic: cycle_traffic,
            alive_ips: raw_alive_ips,
            audit_logs,
        };
        let alive_filtered = filter_submit_batch(&alive_eval, 0.0, submit_alive_ip_min_kib);

        let traffic_eval = SubmitBatch {
            traffic: drained_traffic,
            alive_ips: Vec::new(),
            audit_logs: Vec::new(),
        };
        let traffic_filtered = filter_submit_batch(&traffic_eval, submit_traffic_min_kib, 0.0);

        SubmitBatch {
            traffic: traffic_filtered.traffic,
            alive_ips: alive_filtered.alive_ips,
            audit_logs: alive_filtered.audit_logs,
        }
    }

    /// Returns `(active_tcp_conns, active_udp_conns, online_users)`.
    pub fn connection_stats(&self) -> (u32, u32, usize) {
        (
            self.limiters.active_tcp_conns(),
            self.limiters.active_udp_conns(),
            self.limiters.online_user_count(),
        )
    }

    async fn shutdown_listeners_only(&self) {
        if let Some(mut running) = self.inbound.lock().await.take() {
            if let Some(proto) = running.protocol_handler() {
                let mut guard = self.retired_handlers.lock();
                guard.retain(|w| w.strong_count() > 0);
                guard.push(Arc::downgrade(&proto));
            }
            running.shutdown().await;
            info!("{} stopped", self.spec);
        }
        self.listener_cancel.cancel();
    }

    /// Gracefully stops all node listeners, cancels active sessions, unregisters managed certificates,
    /// and flushes `ip_user_cache` to disk.
    pub async fn shutdown(&self) {
        self.shutdown_listeners_only().await;
        self.conn_cancel.cancel();
        self.retired_handlers.lock().clear();
        self.cert.remove_node(&self.spec);
        self.ip_cache.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_listen_ips_explicit_wildcard_and_all_nic_enumeration() {
        assert_eq!(
            resolve_listen_ips(&[]),
            vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]
        );
        assert_eq!(
            resolve_listen_ips(&["127.0.0.1".to_string(), "[::1]".to_string()]),
            vec![
                "127.0.0.1".parse::<IpAddr>().unwrap(),
                "::1".parse::<IpAddr>().unwrap(),
            ]
        );

        let all_ips = resolve_listen_ips(&["all".to_string()]);
        assert!(!all_ips.is_empty());
        // None of the enumerated IPs from `listen=all` should ever be loopback (`127.0.0.1` / `::1`)!
        for ip in &all_ips {
            assert!(!ip.is_loopback(), "listen=all must exclude loopback IPs: {ip}");
        }
    }

    #[tokio::test]
    async fn test_node_runtime_spawn_reconcile_vless_relay_and_traffic_accounting() {
        use soga_config::{CliArgs, ServerType, load_with_env};
        use soga_proxy::protocol::vless::{VlessOutbound, VlessOutboundConfig};
        use soga_proxy::{ConnectionMeta, OutboundConnector, PanelCredential, ProxyUser, TargetAddr};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. Local target echo server
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            let (mut sock, _) = target_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        // 2. Pick a free local port for VLESS inbound node
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_port = probe.local_addr().unwrap().port();
        drop(probe);

        let tmp_dir = std::env::temp_dir().join(format!(
            "soga_node_e2e_{}",
            uuid::Uuid::new_v4()
        ));
        let conf_str = format!(
            "nodes=vless:1\nlisten=127.0.0.1\nip_user_cache_save_enable=false\nip_user_cache_save_dir={}\n",
            tmp_dir.display()
        );
        let conf = Arc::new(load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap());
        let services = Services::new(Arc::clone(&conf)).await.unwrap();

        let spec = NodeSpec::new(1, ServerType::Vless);
        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let user1 = ProxyUser {
            id: 501,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Uuid(uuid_str.to_string()),
        };

        let mut panel_data = PanelData {
            node: PanelNodeConfig::new(ServerType::Vless, node_port),
            users: vec![user1.clone()],
            audit_rules: Vec::new(),
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        };

        let runtime1 = NodeRuntime::spawn_or_reconcile(None, spec, &panel_data, &services)
            .await
            .unwrap();

        // 3. Reconcile with unchanged topology + added user -> must hot-update in place (same Arc)!
        panel_data.users.push(ProxyUser {
            id: 502,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Uuid("a1111111-2222-3333-4444-555555555555".to_string()),
        });
        let runtime2 =
            NodeRuntime::spawn_or_reconcile(Some(&runtime1), spec, &panel_data, &services)
                .await
                .unwrap();
        assert!(
            Arc::ptr_eq(&runtime1, &runtime2),
            "unchanged topology must hot-reconcile in place without rebinding listeners"
        );

        // 4. Connect through VlessOutbound -> NodeRuntime -> Dispatcher -> DirectOutbound -> target_listener!
        let uuid_bytes = user1.credential.parse_uuid_bytes().unwrap();
        let client_out = VlessOutbound::new(VlessOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", node_port),
            uuid: uuid_bytes,
            flow: None,
            encryption: None,
        })
        .unwrap();

        let dummy_meta = ConnectionMeta::new("127.0.0.1:55555".parse().unwrap(), "tcp");
        let mut proxy_stream = client_out
            .connect_stream(&TargetAddr::from(target_addr), &dummy_meta)
            .await
            .unwrap();
        proxy_stream.write_all(b"e2e-vless-payload").await.unwrap();
        proxy_stream.shutdown().await.unwrap();

        let mut echoed = Vec::new();
        proxy_stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"e2e-vless-payload");
        drop(proxy_stream);

        target_task.await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        // 5. Verify traffic accounting & failure rollback!
        let batch = runtime2.drain_submit_batch(false);
        assert_eq!(batch.traffic.len(), 1);
        assert_eq!(batch.traffic[0].user_id, 501);
        assert_eq!(batch.traffic[0].up, 17);
        assert_eq!(batch.traffic[0].down, 17);

        runtime2.user_store.restore_traffic(&batch.traffic);
        let restored_batch = runtime2.drain_submit_batch(false);
        assert_eq!(restored_batch.traffic, batch.traffic);

        runtime2.shutdown().await;
        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_node_runtime_recovers_listeners_after_failed_hot_rebind_and_cancels_deleted_user() {
        use std::time::Duration;
        use soga_config::{CliArgs, ServerType, load_with_env};
        use soga_proxy::protocol::vless::{VlessOutbound, VlessOutboundConfig};
        use soga_proxy::{ConnectionMeta, OutboundConnector, PanelCredential, ProxyUser, TargetAddr};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_port = probe.local_addr().unwrap().port();
        drop(probe);

        let conf_str = "nodes=vless:1\nlisten=127.0.0.1\nip_user_cache_save_enable=false\n";
        let conf = Arc::new(load_with_env(&CliArgs::default(), Some(conf_str), &[]).unwrap());
        let services = Services::new(Arc::clone(&conf)).await.unwrap();

        let spec = NodeSpec::new(1, ServerType::Vless);
        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let user1 = ProxyUser {
            id: 501,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Uuid(uuid_str.to_string()),
        };

        let valid_panel = PanelData {
            node: PanelNodeConfig::new(ServerType::Vless, node_port),
            users: vec![user1.clone()],
            audit_rules: Vec::new(),
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        };

        let runtime1 = NodeRuntime::spawn_or_reconcile(None, spec, &valid_panel, &services)
            .await
            .unwrap();
        assert!(runtime1.inbound.lock().await.is_some());

        // 1. #49: Bad in-memory panel config (TlsMode::Reality with invalid private_key)
        //    MUST fail pre-validation BEFORE shutting down `runtime1`'s active listeners!
        let mut bad_panel = valid_panel.clone();
        bad_panel.node.tls_mode = TlsMode::Reality;
        bad_panel.node.private_key = "invalid_reality_key".to_string();

        let pre_rejected =
            NodeRuntime::spawn_or_reconcile(Some(&runtime1), spec, &bad_panel, &services).await;
        assert!(pre_rejected.is_err());
        assert!(
            runtime1.inbound.lock().await.is_some(),
            "prevalidation failure must keep existing listeners online"
        );

        // 2a. `#49`: Disjoint target port occupied by another OS process MUST fail `bind`
        //     BEFORE shutting down `runtime1`'s active listeners on `node_port`!
        let occupied_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_port = occupied_listener.local_addr().unwrap().port();
        let mut occupied_panel = valid_panel.clone();
        occupied_panel.node.port = occupied_port;

        let failed =
            NodeRuntime::spawn_or_reconcile(Some(&runtime1), spec, &occupied_panel, &services)
                .await;
        assert!(failed.is_err());
        drop(occupied_listener);
        assert!(
            runtime1.inbound.lock().await.is_some(),
            "disjoint port OS bind failure must keep existing listeners online (#49)"
        );

        // 2b. Simulate post-shutdown listener loss (`inbound == None`, e.g. failed same-port rebind),
        //     and verify reverting back to `valid_panel` (`next_topology == prev.topology`)
        //     does NOT return the listener-less `runtime1`, but rebinds and restores listeners!
        runtime1.shutdown_listeners_only().await;
        assert!(runtime1.inbound.lock().await.is_none());

        let recovered =
            NodeRuntime::spawn_or_reconcile(Some(&runtime1), spec, &valid_panel, &services)
                .await
                .expect("rebind recovery must succeed when reverted to original config");
        assert!(!Arc::ptr_eq(&runtime1, &recovered));
        assert!(recovered.inbound.lock().await.is_some());

        // 3. H4a: Open an active long-lived TCP relay stream for uid=501, then delete uid=501 via hot reconcile
        //    and verify the active stream is cancelled immediately!
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let (established_tx, established_rx) = tokio::sync::oneshot::channel::<()>();
        let target_task = tokio::spawn(async move {
            let (mut sock, _) = target_listener.accept().await.unwrap();
            let mut first = [0u8; 4];
            sock.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"ping");
            sock.write_all(b"pong").await.unwrap();
            let _ = established_tx.send(());
            // Hold connection open waiting for server-side cancellation EOF
            let mut rest = [0u8; 32];
            let n = sock.read(&mut rest).await.unwrap_or(0);
            assert_eq!(n, 0);
        });

        let uuid_bytes = user1.credential.parse_uuid_bytes().unwrap();
        let client_out = VlessOutbound::new(VlessOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", node_port),
            uuid: uuid_bytes,
            flow: None,
            encryption: None,
        })
        .unwrap();
        let dummy_meta = ConnectionMeta::new("127.0.0.1:55556".parse().unwrap(), "tcp");
        let mut live_stream = client_out
            .connect_stream(&TargetAddr::from(target_addr), &dummy_meta)
            .await
            .unwrap();
        live_stream.write_all(b"ping").await.unwrap();
        live_stream.flush().await.unwrap();
        let mut pong = [0u8; 4];
        live_stream.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
        established_rx.await.unwrap();

        // Hot-remove uid=501 -> must cancel uid=501's active TCP session immediately!
        let mut empty_users_panel = valid_panel.clone();
        empty_users_panel.users.clear();
        let reconciled =
            NodeRuntime::spawn_or_reconcile(Some(&recovered), spec, &empty_users_panel, &services)
                .await
                .unwrap();
        assert!(Arc::ptr_eq(&recovered, &reconciled));

        tokio::time::timeout(Duration::from_secs(2), target_task)
            .await
            .expect("deleted user's active TCP stream must terminate promptly")
            .unwrap();

        drop(live_stream);
        reconciled.shutdown().await;
        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_node_runtime_wires_persistent_ip_cache_into_ss_inbound() {
        use soga_config::{CliArgs, ServerType, load_with_env};
        use soga_proxy::protocol::shadowsocks::{
            ShadowsocksMethod, ShadowsocksOutbound, ShadowsocksOutboundConfig,
        };
        use soga_proxy::{ConnectionMeta, OutboundConnector, PanelCredential, ProxyUser, TargetAddr};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            let (mut sock, _) = target_listener.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_port = probe.local_addr().unwrap().port();
        drop(probe);

        let cache_dir = std::env::temp_dir().join(format!(
            "soga_o02_ip_cache_{}",
            uuid::Uuid::new_v4()
        ));
        tokio::fs::create_dir_all(&cache_dir).await.unwrap();

        let conf_str = format!(
            "nodes=ss:12\nlisten=127.0.0.1\nban_private_ip=false\nip_user_cache_save_enable=true\nip_user_cache_save_dir={}\n",
            cache_dir.display()
        );
        let conf = Arc::new(load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap());
        let spec = NodeSpec::new(12, ServerType::Ss);

        // Pre-seed disk persistent `ip-user-cache-*` with `198.51.100.77 -> 901`
        let cache_file = IpCacheManager::resolve_path(&conf, spec);
        let seed = soga_proxy::ip_cache::IpUserCache::default();
        seed.record("198.51.100.77".parse().unwrap(), 901);
        seed.save_atomic(&cache_file).await.unwrap();

        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let users = vec![
            ProxyUser {
                id: 901,
                speed_limit_bps: 0,
                device_limit: 0,
                tcp_limit: 0,
                credential: PanelCredential::Password("user-901-secret".to_string()),
            },
            ProxyUser {
                id: 902,
                speed_limit_bps: 0,
                device_limit: 0,
                tcp_limit: 0,
                credential: PanelCredential::Password("user-902-secret".to_string()),
            },
        ];
        let mut ss_node = PanelNodeConfig::new(ServerType::Ss, node_port);
        ss_node.cipher = "aes-256-gcm".to_string();
        let panel_data = PanelData {
            node: ss_node,
            users,
            audit_rules: Vec::new(),
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        };

        let runtime = NodeRuntime::spawn_or_reconcile(None, spec, &panel_data, &services)
            .await
            .unwrap();

        // Pre-seeded disk cache entry is immediately visible in `runtime.ip_cache`
        assert_eq!(
            runtime
                .ip_cache
                .get_hints("198.51.100.77".parse().unwrap())
                .as_slice(),
            &[901]
        );

        // Connect as uid=902 over Shadowsocks AEAD -> trial decryption & Dispatcher share the exact same Arc<IpUserCache>
        let ss_out = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", node_port),
            method: ShadowsocksMethod::from_name("aes-256-gcm").unwrap(),
            password: "user-902-secret".to_string(),
        })
        .unwrap();
        let dummy_meta = ConnectionMeta::new("127.0.0.1:56012".parse().unwrap(), "tcp");
        let mut stream = ss_out
            .connect_stream(&TargetAddr::from(target_addr), &dummy_meta)
            .await
            .unwrap();
        stream.write_all(b"ss-o02-ok").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"ss-o02-ok");
        target_task.await.unwrap();

        assert_eq!(
            runtime
                .ip_cache
                .get_hints("127.0.0.1".parse().unwrap())
                .as_slice(),
            &[902]
        );

        // Shutdown flushes updated IP cache back to `ip-user-cache-*` on disk
        runtime.shutdown().await;
        services.shutdown().await;

        let reloaded =
            IpCacheManager::load_and_spawn(&conf, spec, CancellationToken::new()).await;
        assert_eq!(
            reloaded
                .get_hints("127.0.0.1".parse().unwrap())
                .as_slice(),
            &[902]
        );
        assert_eq!(
            reloaded
                .get_hints("198.51.100.77".parse().unwrap())
                .as_slice(),
            &[901]
        );
        reloaded.shutdown().await;
        let _ = tokio::fs::remove_dir_all(&cache_dir).await;
    }

    #[tokio::test]
    async fn test_node_rebind_preserves_limiters_audit_and_sub_threshold_traffic() {
        use soga_config::{CliArgs, ServerType, load_with_env};
        use soga_proxy::{PanelCredential, ProxyUser};
        use tokio::net::TcpListener;

        let p1_sock = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port1 = p1_sock.local_addr().unwrap().port();
        drop(p1_sock);
        let p2_sock = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = p2_sock.local_addr().unwrap().port();
        drop(p2_sock);

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=vless:71\nlisten=127.0.0.1\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let spec = NodeSpec::new(71, ServerType::Vless);

        let user = ProxyUser {
            id: 701,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Uuid("b831381d-6324-4d53-ad4f-8cda48b30811".to_string()),
        };

        let mut panel_data = PanelData {
            node: PanelNodeConfig::new(ServerType::Vless, port1),
            users: vec![user],
            audit_rules: Vec::new(),
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        };

        // Check expanded NodeTopologyKey fields participate in equality
        let ips = resolve_listen_ips(&conf.listen.listen);
        let topo_a = NodeTopologyKey::compute(spec, &conf, &panel_data.node, &ips, None);
        let mut modified_conf = (*conf).clone();
        modified_conf.tls.tls_min_version = "1.3".to_string();
        let topo_b = NodeTopologyKey::compute(spec, &modified_conf, &panel_data.node, &ips, None);
        assert_ne!(topo_a, topo_b);

        let mut modified_conf2 = (*conf).clone();
        modified_conf2.ss_ssr.ssr_cid_limit = !conf.ss_ssr.ssr_cid_limit;
        assert_ne!(
            topo_a,
            NodeTopologyKey::compute(spec, &modified_conf2, &panel_data.node, &ips, None)
        );

        let rt1 = NodeRuntime::spawn_or_reconcile(None, spec, &panel_data, &services)
            .await
            .unwrap();

        // Accumulate 500 bytes (below 1024-byte min threshold) & record online traffic on limiters
        rt1.user_store.record_both(701, 300, 200);
        rt1.limiters.record_user_traffic(
            701,
            "198.51.100.55".parse().unwrap(),
            "198.51.100.55".parse().unwrap(),
            500,
        );

        // Drain with min_traffic_bytes = 1024 -> 500 bytes MUST stay in CoreUserStore!
        let sub_batch = rt1.drain_submit_batch_with_min_traffic(false, 1024);
        assert!(sub_batch.traffic.is_empty());

        // Record another alive IP before port change triggers Rebind Path
        rt1.limiters.record_user_traffic(
            701,
            "198.51.100.66".parse().unwrap(),
            "198.51.100.66".parse().unwrap(),
            500,
        );

        // Change port -> triggers Rebind Path
        panel_data.node.port = port2;
        let rt2 = NodeRuntime::spawn_or_reconcile(Some(&rt1), spec, &panel_data, &services)
            .await
            .unwrap();
        assert!(!Arc::ptr_eq(&rt1, &rt2));

        // user_store, ip_cache, limiters, and audit MUST all be preserved across rebind!
        assert!(Arc::ptr_eq(&rt1.user_store, &rt2.user_store));
        assert!(Arc::ptr_eq(&rt1.ip_cache, &rt2.ip_cache));
        assert!(Arc::ptr_eq(&rt1.limiters, &rt2.limiters));
        assert!(Arc::ptr_eq(&rt1.audit, &rt2.audit));

        // Add 600 more bytes (total 1100 >= 1024) -> now both traffic AND pre-rebind alive_ip drain intact!
        rt2.user_store.record_both(701, 300, 300);
        let full_batch = rt2.drain_submit_batch_with_min_traffic(false, 1024);
        assert_eq!(full_batch.traffic.len(), 1);
        assert_eq!(full_batch.traffic[0].user_id, 701);
        assert_eq!(full_batch.traffic[0].up, 600);
        assert_eq!(full_batch.traffic[0].down, 500);
        assert_eq!(full_batch.alive_ips.len(), 1);

        rt2.shutdown().await;
        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_node_runtime_loads_full_panel_user_list() {
        use soga_config::{CliArgs, ServerType, load_with_env};
        use soga_proxy::{PanelCredential, ProxyUser};
        use tokio::net::TcpListener;

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_port = probe.local_addr().unwrap().port();
        drop(probe);

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=vless:1\nlisten=127.0.0.1\nip_user_cache_save_enable=false\n"),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(Arc::clone(&conf)).await.unwrap();

        // A 200-user panel list must be loaded in full.
        let users: Vec<ProxyUser> = (1..=200)
            .map(|id| ProxyUser {
                id,
                speed_limit_bps: 0,
                device_limit: 0,
                tcp_limit: 0,
                credential: PanelCredential::Uuid(format!("b831381d-6324-4d53-ad4f-{id:012x}")),
            })
            .collect();

        let panel_data = PanelData {
            node: PanelNodeConfig::new(ServerType::Vless, node_port),
            users,
            audit_rules: Vec::new(),
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        };

        let runtime = NodeRuntime::spawn_or_reconcile(
            None,
            NodeSpec::new(1, ServerType::Vless),
            &panel_data,
            &services,
        )
        .await
        .unwrap();
        assert_eq!(runtime.user_store.len(), 200);
        runtime.shutdown().await;
        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_cert_failure_on_running_tls_node_preserves_listeners_and_updates_users_and_rules() {
        use crate::cert::self_signed::generate_self_signed;
        use soga_config::{CliArgs, ServerType, load_with_env};
        use soga_panel::PanelAuditRule;
        use soga_proxy::{PanelCredential, ProxyUser};
        use tokio::net::TcpListener;

        let dir = std::env::temp_dir().join(format!(
            "soga_node_cert_fail_hot_{}",
            uuid::Uuid::new_v4()
        ));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let crt_path = dir.join("manual.crt");
        let key_path = dir.join("manual.key");

        let mat = generate_self_signed(&["manual.example.com".to_owned()], "ec-256").unwrap();
        tokio::fs::write(&crt_path, &mat.cert_pem).await.unwrap();
        tokio::fs::write(&key_path, &mat.key_pem).await.unwrap();

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let conf_str = format!(
            "nodes=vless:81\nlisten=127.0.0.1\nip_user_cache_save_enable=false\ncert_mode=file\ncert_file={}\nkey_file={}\n",
            crt_path.display(),
            key_path.display()
        );
        let conf = Arc::new(load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap());
        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let spec = NodeSpec::new(81, ServerType::Vless);

        let mut panel_node = PanelNodeConfig::new(ServerType::Vless, port);
        panel_node.tls_mode = TlsMode::Tls;
        panel_node.host = "manual.example.com".to_owned();

        let u1 = ProxyUser {
            id: 1,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Uuid("b831381d-6324-4d53-ad4f-000000000001".to_owned()),
        };
        let mut panel_data = PanelData {
            node: panel_node,
            users: vec![u1.clone()],
            audit_rules: Vec::new(),
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        };

        let rt1 = NodeRuntime::spawn_or_reconcile(None, spec, &panel_data, &services)
            .await
            .unwrap();
        assert_eq!(rt1.user_store.len(), 1);

        // Delete manual certificate file from disk so `services.cert.resolve_for_node` fails with Err!
        tokio::fs::remove_file(&crt_path).await.unwrap();
        assert!(
            services
                .cert
                .resolve_for_node(spec, &panel_data.node)
                .await
                .is_err()
        );

        // Push User 2 and an audit rule while cert resolution is broken:
        // Running node MUST keep its existing TLS listener alive and apply user + audit updates in-place!
        panel_data.users.push(ProxyUser {
            id: 2,
            speed_limit_bps: 500_000,
            device_limit: 3,
            tcp_limit: 5,
            credential: PanelCredential::Uuid("b831381d-6324-4d53-ad4f-000000000002".to_owned()),
        });
        panel_data.audit_rules.push(PanelAuditRule {
            id: 10,
            rule: "domain:blocked-during-cert-outage.test".to_owned(),
        });

        let rt2 = NodeRuntime::spawn_or_reconcile(Some(&rt1), spec, &panel_data, &services)
            .await
            .expect("cert error must not block user & rule updates on running node");
        assert!(Arc::ptr_eq(&rt1, &rt2));
        assert_eq!(rt2.user_store.len(), 2);
        assert_eq!(
            rt2.limiters.effective_user_limits(2),
            Some((500_000, 3, 5))
        );

        rt2.shutdown().await;
        services.shutdown().await;
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn test_listener_rebind_keeps_existing_h2_multiplexed_connection_capable_of_new_streams() {
        use crate::cert::acme::BytesReplyBody;
        use hyper::body::Body;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use soga_config::{CliArgs, ServerType, load_with_env};
        use soga_proxy::{PanelCredential, ProxyUser, TransportKind};
        use std::pin::Pin;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        // Target TCP echo server accepting 2 consecutive connections (Stream #1 before rebind, Stream #2 after rebind)
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        let target_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = target_listener.accept().await.unwrap();
                let mut buf = [0u8; 64];
                let n = sock.read(&mut buf).await.unwrap();
                sock.write_all(&buf[..n]).await.unwrap();
                sock.shutdown().await.unwrap();
            }
        });

        let p1_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port1 = p1_probe.local_addr().unwrap().port();
        drop(p1_probe);
        let p2_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = p2_probe.local_addr().unwrap().port();
        drop(p2_probe);

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=vless:82\nlisten=127.0.0.1\nban_private_ip=false\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let spec = NodeSpec::new(82, ServerType::Vless);

        let u1 = ProxyUser {
            id: 801,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Uuid("b831381d-6324-4d53-ad4f-000000000801".to_owned()),
        };
        let u2 = ProxyUser {
            id: 802,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Uuid("b831381d-6324-4d53-ad4f-000000000802".to_owned()),
        };
        let uuid1_bytes = u1.credential.parse_uuid_bytes().unwrap();
        let uuid2_bytes = u2.credential.parse_uuid_bytes().unwrap();

        let mut panel_node = PanelNodeConfig::new(ServerType::Vless, port1);
        panel_node.transport = TransportKind::H2;
        panel_node.path = "/h2-mux".to_owned();

        let mut panel_data = PanelData {
            node: panel_node,
            users: vec![u1],
            audit_rules: Vec::new(),
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        };

        let rt1 = NodeRuntime::spawn_or_reconcile(None, spec, &panel_data, &services)
            .await
            .unwrap();

        // Dial ONE persistent HTTP/2 connection to `port1`
        let tcp = TcpStream::connect(("127.0.0.1", port1)).await.unwrap();
        let (mut h2_sender, h2_conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                .await
                .unwrap();
        let h2_conn_task = tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        let build_vless_frame = |uuid: [u8; 16], body: &[u8]| -> Vec<u8> {
            let mut f = Vec::with_capacity(26 + body.len());
            f.push(0x00); // VLESS v0
            f.extend_from_slice(&uuid);
            f.push(0x00); // addons len = 0
            f.push(0x01); // CMD_TCP
            f.extend_from_slice(&target_port.to_be_bytes());
            f.push(0x01); // ATYP_IPV4
            f.extend_from_slice(&[127, 0, 0, 1]);
            f.extend_from_slice(body);
            f
        };

        let read_h2_body = |mut resp: hyper::Response<hyper::body::Incoming>| async move {
            let mut all = Vec::new();
            while let Some(frame_res) =
                futures_util::future::poll_fn(|cx| Pin::new(resp.body_mut()).poll_frame(cx)).await
            {
                let frame = frame_res.unwrap();
                if let Ok(data) = frame.into_data() {
                    all.extend_from_slice(&data);
                }
            }
            all
        };

        // 1. Stream #1 BEFORE rebind
        let req1 = http::Request::builder()
            .method("POST")
            .uri("http://localhost/h2-mux")
            .body(BytesReplyBody::from_bytes(build_vless_frame(
                uuid1_bytes,
                b"stream-1-before-rebind",
            )))
            .unwrap();
        let resp1 = h2_sender.send_request(req1).await.unwrap();
        let body1 = read_h2_body(resp1).await;
        assert_eq!(&body1[2..], b"stream-1-before-rebind");

        // 2. Trigger Listener Rebind (`port1 -> port2`) AND add User 2 (`u2`)!
        panel_data.node.port = port2;
        panel_data.users.push(u2);
        let rt2 = NodeRuntime::spawn_or_reconcile(Some(&rt1), spec, &panel_data, &services)
            .await
            .unwrap();
        assert!(!Arc::ptr_eq(&rt1, &rt2));
        drop(rt1);

        // Old listener on `port1` is closed, so new TCP connects to `port1` fail:
        assert!(TcpStream::connect(("127.0.0.1", port1)).await.is_err());

        // 3. Stream #2 AFTER rebind on the SURVIVING HTTP/2 connection (authenticating as newly added `u2`!)
        let req2 = http::Request::builder()
            .method("POST")
            .uri("http://localhost/h2-mux")
            .body(BytesReplyBody::from_bytes(build_vless_frame(
                uuid2_bytes,
                b"stream-2-after-rebind",
            )))
            .unwrap();
        let resp2 = h2_sender.send_request(req2).await.unwrap();
        let body2 = read_h2_body(resp2).await;
        assert_eq!(
            &body2[2..],
            b"stream-2-after-rebind",
            "new stream on surviving H2 multiplexed connection must relay cleanly after listener rebind"
        );

        target_task.await.unwrap();
        rt2.shutdown().await;
        h2_conn_task.abort();
        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_dual_min_traffic_thresholds_report_alive_ip_between_thresholds() {
        use soga_config::{CliArgs, ServerType, load_with_env};
        use soga_proxy::{PanelCredential, ProxyUser};
        use tokio::net::TcpListener;

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=vless:83\nlisten=127.0.0.1\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let spec = NodeSpec::new(83, ServerType::Vless);

        let users: Vec<ProxyUser> = [1u32, 2, 3]
            .into_iter()
            .map(|id| ProxyUser {
                id,
                speed_limit_bps: 0,
                device_limit: 0,
                tcp_limit: 0,
                credential: PanelCredential::Uuid(format!(
                    "b831381d-6324-4d53-ad4f-{id:012x}"
                )),
            })
            .collect();

        let panel_data = PanelData {
            node: PanelNodeConfig::new(ServerType::Vless, port),
            users,
            audit_rules: Vec::new(),
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        };
        let rt = NodeRuntime::spawn_or_reconcile(None, spec, &panel_data, &services)
            .await
            .unwrap();

        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        // User 1: 30 KiB (between submit_alive_ip_min_traffic=10 KiB and submit_traffic_min_traffic=100 KiB!)
        rt.user_store.record_both(1, 10 * 1024, 20 * 1024);
        rt.limiters
            .record_user_traffic(1, peer, "203.0.113.11".parse().unwrap(), 30 * 1024);

        // User 2: 2 KiB (below both thresholds -> neither traffic nor alive IP reported)
        rt.user_store.record_both(2, 1024, 1024);
        rt.limiters
            .record_user_traffic(2, peer, "203.0.113.22".parse().unwrap(), 2 * 1024);

        // User 3: 120 KiB (above both thresholds -> both traffic and alive IP reported)
        rt.user_store.record_both(3, 60 * 1024, 60 * 1024);
        rt.limiters
            .record_user_traffic(3, peer, "203.0.113.33".parse().unwrap(), 120 * 1024);

        let batch = rt.drain_submit_batch_with_thresholds(true, 100.0, 10.0);

        assert_eq!(batch.traffic.len(), 1);
        assert_eq!(batch.traffic[0].user_id, 3);
        assert_eq!(batch.traffic[0].up + batch.traffic[0].down, 120 * 1024);

        let reported_alive_uids: Vec<u32> = batch.alive_ips.iter().map(|a| a.user_id).collect();
        assert_eq!(
            reported_alive_uids,
            vec![1, 3],
            "User 1 (30 KiB >= 10 KiB alive threshold) must report online IP even though < 100 KiB traffic threshold"
        );

        // User 1's 30 KiB and User 2's 2 KiB remain safely buffered in `CoreUserStore`!
        let remaining = rt.user_store.drain_traffic();
        assert_eq!(remaining.len(), 2);
        assert_eq!(remaining[0].user_id, 1);
        assert_eq!(remaining[0].up + remaining[0].down, 30 * 1024);

        rt.shutdown().await;
        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_issue_20_node_runtime_registers_ech_tls_and_hy2_credentials_across_hot_reload() {
        use crate::cert::self_signed::generate_self_signed;
        use crate::route::out::{CompiledOutbound, PortField, RawOut};
        use crate::route::probe_outbound_once;
        use soga_config::{CliArgs, ServerType, load_with_env};
        use soga_proxy::transport::tls::inbound::ech::generate_ech_keypair;
        use soga_proxy::{ConnectionMeta, OutboundConnector, PanelCredential, ProxyUser, TargetAddr};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, UdpSocket};

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut sock, _) = target_listener.accept().await.unwrap();
                let mut buf = [0u8; 64];
                let n = sock.read(&mut buf).await.unwrap();
                sock.write_all(&buf[..n]).await.unwrap();
                sock.shutdown().await.unwrap();
            }
        });

        let dir = std::env::temp_dir().join(format!("soga_ech_node_{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let crt_path = dir.join("ech.crt");
        let key_path = dir.join("ech.key");

        let mat1 = generate_self_signed(&["ech-inner.example.com".to_owned()], "ec-256").unwrap();
        tokio::fs::write(&crt_path, &mat1.cert_pem).await.unwrap();
        tokio::fs::write(&key_path, &mat1.key_pem).await.unwrap();

        let probe_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let vless_port = probe_tcp.local_addr().unwrap().port();
        drop(probe_tcp);

        let probe_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let hy_port = probe_udp.local_addr().unwrap().port();
        drop(probe_udp);

        let conf_str = format!(
            "nodes=vless:210;hysteria:211\nlisten=127.0.0.1\nban_private_ip=false\nip_user_cache_save_enable=false\ncert_mode=file\ncert_file={}\nkey_file={}\n",
            crt_path.display(),
            key_path.display()
        );
        let conf = Arc::new(load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap());
        let services = Services::new(Arc::clone(&conf)).await.unwrap();

        let (_ech_entry, ech_pem) = generate_ech_keypair(9, "ech-public.example.com");
        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30210";

        let mut vless_node = PanelNodeConfig::new(ServerType::Vless, vless_port);
        vless_node.tls_mode = TlsMode::Tls;
        vless_node.host = "ech-inner.example.com".to_string();
        vless_node.ech_key = ech_pem.clone();
        let vless_panel = PanelData {
            node: vless_node,
            users: vec![ProxyUser {
                id: 210,
                speed_limit_bps: 0,
                device_limit: 0,
                tcp_limit: 0,
                credential: PanelCredential::Uuid(uuid_str.to_string()),
            }],
            audit_rules: Vec::new(),
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        };
        let vless_spec = NodeSpec::new(210, ServerType::Vless);
        let rt_vless1 =
            NodeRuntime::spawn_or_reconcile(None, vless_spec, &vless_panel, &services)
                .await
                .unwrap();

        let vless_client = CompiledOutbound::build(
            &RawOut {
                name: "vless-tls-ech-check".to_string(),
                out_type: "vless".to_string(),
                server: "127.0.0.1".to_string(),
                port: PortField::Single(vless_port),
                uuid: uuid_str.to_string(),
                tls: true,
                sni: "ech-inner.example.com".to_string(),
                skip_cert_verify: true,
                ..RawOut::default()
            },
            0,
            &conf,
        )
        .unwrap();

        let meta = ConnectionMeta::new("127.0.0.1:52100".parse().unwrap(), "tcp");
        let mut s1 = vless_client
            .connect_stream(&TargetAddr::from(target_addr), &meta)
            .await
            .unwrap();
        s1.write_all(b"ech-gen1-ok").await.unwrap();
        s1.shutdown().await.unwrap();
        let mut out1 = Vec::new();
        s1.read_to_end(&mut out1).await.unwrap();
        assert_eq!(out1, b"ech-gen1-ok");

        // Rotate TLS certificate on disk and hot-reload in-place (`reload_tls_material` -> `register_ech_server_credentials`)
        let mat2 = generate_self_signed(&["ech-inner.example.com".to_owned()], "ec-256").unwrap();
        tokio::fs::write(&crt_path, &mat2.cert_pem).await.unwrap();
        tokio::fs::write(&key_path, &mat2.key_pem).await.unwrap();
        services.cert.remove_node(&vless_spec);

        let rt_vless2 =
            NodeRuntime::spawn_or_reconcile(Some(&rt_vless1), vless_spec, &vless_panel, &services)
                .await
                .unwrap();
        assert!(Arc::ptr_eq(&rt_vless1, &rt_vless2));

        let mut s2 = vless_client
            .connect_stream(&TargetAddr::from(target_addr), &meta)
            .await
            .unwrap();
        s2.write_all(b"ech-gen2-ok").await.unwrap();
        s2.shutdown().await.unwrap();
        let mut out2 = Vec::new();
        s2.read_to_end(&mut out2).await.unwrap();
        assert_eq!(out2, b"ech-gen2-ok");

        // Hysteria2 QUIC + ECH via NodeRuntime + health probe + TCP relay
        let mut hy_node = PanelNodeConfig::new(ServerType::Hysteria, hy_port);
        hy_node.tls_mode = TlsMode::Tls;
        hy_node.host = "ech-inner.example.com".to_string();
        hy_node.ech_key = ech_pem;
        let hy_panel = PanelData {
            node: hy_node,
            users: vec![ProxyUser {
                id: 211,
                speed_limit_bps: 0,
                device_limit: 0,
                tcp_limit: 0,
                credential: PanelCredential::Password("hy2-ech-secret".to_string()),
            }],
            audit_rules: Vec::new(),
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        };
        let hy_spec = NodeSpec::new(211, ServerType::Hysteria);
        let rt_hy = NodeRuntime::spawn_or_reconcile(None, hy_spec, &hy_panel, &services)
            .await
            .unwrap();

        let hy_client = CompiledOutbound::build_with_dns(
            &RawOut {
                name: "hy2-ech-client".to_string(),
                out_type: "hysteria2".to_string(),
                server: "127.0.0.1".to_string(),
                port: PortField::Single(hy_port),
                password: "hy2-ech-secret".to_string(),
                sni: "ech-inner.example.com".to_string(),
                skip_cert_verify: true,
                ..RawOut::default()
            },
            1,
            &conf,
            Some(Arc::clone(&services.dns)),
        )
        .unwrap();
        assert!(probe_outbound_once(&hy_client, &services.dns).await);

        let mut s3 = hy_client
            .connect_stream(&TargetAddr::from(target_addr), &meta)
            .await
            .unwrap();
        s3.write_all(b"hy2-ech-ok").await.unwrap();
        s3.shutdown().await.unwrap();
        let mut out3 = Vec::new();
        s3.read_to_end(&mut out3).await.unwrap();
        assert_eq!(out3, b"hy2-ech-ok");

        target_task.await.unwrap();
        rt_vless2.shutdown().await;
        rt_hy.shutdown().await;
        services.shutdown().await;
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn test_n2_and_n21_same_port_rebind_cancels_old_native_udp_sessions_and_socks5_associations() {
        use std::time::Duration;
        use crate::route::out::{CompiledOutbound, PortField, RawOut};
        use soga_config::{CliArgs, ServerType, load_with_env};
        use soga_proxy::{ConnectionMeta, OutboundConnector, PanelCredential, ProxyUser, TargetAddr};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream, UdpSocket};

        // 1. N2: Native UDP echo target + same-port Shadowsocks listener rebind
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_echo_addr = udp_echo.local_addr().unwrap();
        let echo_cancel = CancellationToken::new();
        let echo_cancel_srv = echo_cancel.clone();
        let udp_echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            loop {
                let recv = tokio::select! {
                    _ = echo_cancel_srv.cancelled() => break,
                    r = udp_echo.recv_from(&mut buf) => r,
                };
                if let Ok((n, peer)) = recv {
                    let _ = udp_echo.send_to(&buf[..n], peer).await;
                }
            }
        });

        let ss_port = loop {
            let t = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p = t.local_addr().unwrap().port();
            if let Ok(u) = UdpSocket::bind(("127.0.0.1", p)).await {
                drop(u);
                drop(t);
                break p;
            }
        };

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=ss:212;socks:213\nlisten=127.0.0.1\nban_private_ip=false\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(Arc::clone(&conf)).await.unwrap();

        let ss_spec = NodeSpec::new(212, ServerType::Ss);
        let mut ss_node = PanelNodeConfig::new(ServerType::Ss, ss_port);
        ss_node.cipher = "aes-256-gcm".to_string();
        let mut ss_panel = PanelData {
            node: ss_node,
            users: vec![ProxyUser {
                id: 212,
                speed_limit_bps: 0,
                device_limit: 0,
                tcp_limit: 0,
                credential: PanelCredential::Password("ss-n2-pw".to_string()),
            }],
            audit_rules: Vec::new(),
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        };

        let rt_ss1 = NodeRuntime::spawn_or_reconcile(None, ss_spec, &ss_panel, &services)
            .await
            .unwrap();

        let ss_out = CompiledOutbound::build(
            &RawOut {
                name: "ss-n2-client".to_string(),
                out_type: "ss".to_string(),
                server: "127.0.0.1".to_string(),
                port: PortField::Single(ss_port),
                cipher: "aes-256-gcm".to_string(),
                password: "ss-n2-pw".to_string(),
                ..RawOut::default()
            },
            0,
            &conf,
        )
        .unwrap();

        // Spawn 4 active generation-1 server-side UDP NAT sessions holding the old ZeroIdleUdpListener
        let mut pre_rebind_dgrams = Vec::new();
        for i in 0..4u8 {
            let m = ConnectionMeta::new(
                format!("127.0.0.1:{}", 53000 + u16::from(i)).parse().unwrap(),
                "udp",
            );
            let dg = ss_out.connect_datagram(&m).await.unwrap();
            dg.send_to(&[b'G', b'1', i], &TargetAddr::from(udp_echo_addr))
                .await
                .unwrap();
            let (rep, _) = tokio::time::timeout(Duration::from_secs(2), dg.recv_from())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(rep.as_ref(), &[b'G', b'1', i]);
            pre_rebind_dgrams.push(dg);
        }

        // Trigger listener rebind on the EXACT SAME `ss_port` by changing `host` in `NodeTopologyKey`!
        ss_panel.node.host = "rebound-same-port.example.com".to_string();
        let rt_ss2 = NodeRuntime::spawn_or_reconcile(Some(&rt_ss1), ss_spec, &ss_panel, &services)
            .await
            .unwrap();
        assert!(!Arc::ptr_eq(&rt_ss1, &rt_ss2));
        drop(rt_ss1);

        // Send 24 UDP datagrams from 24 fresh client ephemeral sockets: 100% MUST succeed with zero SO_REUSEPORT loss!
        for seq in 0..24u8 {
            let m = ConnectionMeta::new(
                format!("127.0.0.1:{}", 53100 + u16::from(seq)).parse().unwrap(),
                "udp",
            );
            let dg = ss_out.connect_datagram(&m).await.unwrap();
            let msg = [b'G', b'2', seq];
            dg.send_to(&msg, &TargetAddr::from(udp_echo_addr))
                .await
                .unwrap();
            let (rep, _) = tokio::time::timeout(Duration::from_millis(800), dg.recv_from())
                .await
                .unwrap_or_else(|_| {
                    panic!("post-rebind UDP packet #{seq} lost to leaked generation-1 SO_REUSEPORT socket")
                })
                .unwrap();
            assert_eq!(rep.as_ref(), &msg);
        }
        drop(pre_rebind_dgrams);
        rt_ss2.shutdown().await;
        echo_cancel.cancel();
        let _ = udp_echo_task.await;

        // 2. N21: SOCKS5 listener rebind immediately closes active `UDP_ASSOCIATE` TCP control connection
        let socks_port = loop {
            let t = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p = t.local_addr().unwrap().port();
            if let Ok(u) = UdpSocket::bind(("127.0.0.1", p)).await {
                drop(u);
                drop(t);
                break p;
            }
        };
        let socks_spec = NodeSpec::new(213, ServerType::Socks);
        let mut socks_panel = PanelData {
            node: PanelNodeConfig::new(ServerType::Socks, socks_port),
            users: vec![ProxyUser {
                id: 213,
                speed_limit_bps: 0,
                device_limit: 0,
                tcp_limit: 0,
                credential: PanelCredential::UserPass {
                    username: "u213".to_string(),
                    password: "p213".to_string(),
                },
            }],
            audit_rules: Vec::new(),
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        };
        let rt_socks1 =
            NodeRuntime::spawn_or_reconcile(None, socks_spec, &socks_panel, &services)
                .await
                .unwrap();

        let mut ctrl = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
        // Greeting offering User/Pass auth (method 2)
        ctrl.write_all(&[5, 1, 2]).await.unwrap();
        let mut m_resp = [0u8; 2];
        ctrl.read_exact(&mut m_resp).await.unwrap();
        assert_eq!(m_resp, [5, 2]);
        // RFC 1929 User/Pass subnegotiation
        ctrl.write_all(b"\x01\x04u213\x04p213").await.unwrap();
        let mut a_resp = [0u8; 2];
        ctrl.read_exact(&mut a_resp).await.unwrap();
        assert_eq!(a_resp, [1, 0]);
        // SOCKS5 CMD_UDP_ASSOCIATE (3) for 0.0.0.0:0
        ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut assoc_reply = [0u8; 10];
        ctrl.read_exact(&mut assoc_reply).await.unwrap();
        assert_eq!(assoc_reply[0], 5);
        assert_eq!(assoc_reply[1], 0);

        // Trigger same-port rebind on SOCKS5 node -> `cancel_associations()` MUST close `ctrl` promptly!
        socks_panel.node.host = "rebound-socks.example.com".to_string();
        let rt_socks2 =
            NodeRuntime::spawn_or_reconcile(Some(&rt_socks1), socks_spec, &socks_panel, &services)
                .await
                .unwrap();
        assert!(!Arc::ptr_eq(&rt_socks1, &rt_socks2));

        let mut eof_buf = [0u8; 8];
        let n_after = tokio::time::timeout(Duration::from_secs(2), ctrl.read(&mut eof_buf))
            .await
            .expect("SOCKS5 UDP_ASSOCIATE TCP control connection must close promptly on rebind")
            .unwrap_or(0);
        assert_eq!(n_after, 0);

        rt_socks2.shutdown().await;
        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_issue_116_native_udp_force_proxy_protocol_caches_first_packet_mapping() {
        use std::time::Duration;
        use crate::route::out::{CompiledOutbound, PortField, RawOut};
        use soga_config::{CliArgs, ServerType, load_with_env};
        use soga_proxy::{ConnectionMeta, OutboundConnector, PanelCredential, ProxyUser, TargetAddr};
        use tokio::net::{TcpListener, UdpSocket};

        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_echo_addr = udp_echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            for _ in 0..5 {
                let (n, peer) = udp_echo.recv_from(&mut buf).await.unwrap();
                udp_echo.send_to(&buf[..n], peer).await.unwrap();
            }
        });

        let ss_port = loop {
            let t = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p = t.local_addr().unwrap().port();
            if let Ok(u) = UdpSocket::bind(("127.0.0.1", p)).await {
                drop(u);
                drop(t);
                break p;
            }
        };

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some(
                    "nodes=ss:214\nlisten=127.0.0.1\nban_private_ip=false\nip_user_cache_save_enable=false\nudp_proxy_protocol=true\nforce_proxy_protocol=true",
                ),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let spec = NodeSpec::new(214, ServerType::Ss);

        let mut ss_node = PanelNodeConfig::new(ServerType::Ss, ss_port);
        ss_node.cipher = "aes-256-gcm".to_string();
        let panel_data = PanelData {
            node: ss_node,
            users: vec![ProxyUser {
                id: 214,
                speed_limit_bps: 0,
                device_limit: 0,
                tcp_limit: 0,
                credential: PanelCredential::Password("ss-pp-pw".to_string()),
            }],
            audit_rules: Vec::new(),
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        };

        let rt = NodeRuntime::spawn_or_reconcile(None, spec, &panel_data, &services)
            .await
            .unwrap();

        // 1. Bare UDP client without Proxy Protocol header MUST be strictly dropped by `force_proxy_protocol=true`
        let bare_ss = CompiledOutbound::build(
            &RawOut {
                name: "ss-bare".to_string(),
                out_type: "ss".to_string(),
                server: "127.0.0.1".to_string(),
                port: PortField::Single(ss_port),
                cipher: "aes-256-gcm".to_string(),
                password: "ss-pp-pw".to_string(),
                send_udp_proxy_protocol: false,
                ..RawOut::default()
            },
            0,
            &conf,
        )
        .unwrap();
        let bare_meta = ConnectionMeta::new("198.51.100.11:50000".parse().unwrap(), "udp");
        let bare_dgram = bare_ss.connect_datagram(&bare_meta).await.unwrap();
        bare_dgram
            .send_to(b"must-be-dropped", &TargetAddr::from(udp_echo_addr))
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(80), bare_dgram.recv_from())
                .await
                .is_err(),
            "unauthenticated bare UDP datagram without PP header must be dropped when force_proxy_protocol=true"
        );

        // 2. Client with `send_udp_proxy_protocol = true` sends PPv2 ONLY on Packet 1 and raw non-PP UDP on Packets 2..=5!
        let pp_ss = CompiledOutbound::build(
            &RawOut {
                name: "ss-ppv2".to_string(),
                out_type: "ss".to_string(),
                server: "127.0.0.1".to_string(),
                port: PortField::Single(ss_port),
                cipher: "aes-256-gcm".to_string(),
                password: "ss-pp-pw".to_string(),
                send_udp_proxy_protocol: true,
                ..RawOut::default()
            },
            1,
            &conf,
        )
        .unwrap();
        let mut pp_meta = ConnectionMeta::new("127.0.0.1:50001".parse().unwrap(), "udp");
        pp_meta.real_peer_addr = "198.51.100.88:54321".parse().unwrap();
        let pp_dgram = pp_ss.connect_datagram(&pp_meta).await.unwrap();

        for seq in 0..5u8 {
            let payload = [b'P', b'P', seq];
            pp_dgram
                .send_to(&payload, &TargetAddr::from(udp_echo_addr))
                .await
                .unwrap();
            let (rep, src) = tokio::time::timeout(Duration::from_secs(2), pp_dgram.recv_from())
                .await
                .expect("subsequent raw UDP packets from PP-cached wire_peer must pass under force_proxy_protocol")
                .unwrap();
            assert_eq!(rep.as_ref(), &payload);
            assert_eq!(src, TargetAddr::from(udp_echo_addr));
        }

        echo_task.await.unwrap();
        drop(pp_dgram);
        tokio::time::sleep(Duration::from_millis(30)).await;

        let batch = rt.drain_submit_batch(true);
        assert!(
            batch
                .alive_ips
                .iter()
                .any(|a| a.user_id == 214 && a.ips.iter().any(|ip| ip == "198.51.100.88")),
            "restored real_peer IP 198.51.100.88 from first-packet PPv2 must be recorded in alive_ips"
        );

        rt.shutdown().await;
        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_issue_49_bad_rebind_config_preserves_running_listeners_and_applies_user_updates() {
        use soga_config::{CliArgs, ServerType, load_with_env};
        use soga_proxy::protocol::shadowsocks::{
            ShadowsocksMethod, ShadowsocksOutbound, ShadowsocksOutboundConfig,
        };
        use soga_proxy::{ConnectionMeta, OutboundConnector, PanelCredential, ProxyUser, TargetAddr};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, UdpSocket};

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            let (mut sock, _) = target_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let ss_port = loop {
            let t = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p = t.local_addr().unwrap().port();
            if let Ok(u) = UdpSocket::bind(("127.0.0.1", p)).await {
                drop(u);
                drop(t);
                break p;
            }
        };

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=ss:215\nlisten=127.0.0.1\nban_private_ip=false\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let spec = NodeSpec::new(215, ServerType::Ss);

        let user1 = ProxyUser {
            id: 601,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("u601-secret".to_string()),
        };
        let user2 = ProxyUser {
            id: 602,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("u602-secret".to_string()),
        };

        let mut ss_node = PanelNodeConfig::new(ServerType::Ss, ss_port);
        ss_node.cipher = "aes-256-gcm".to_string();
        let valid_panel = PanelData {
            node: ss_node,
            users: vec![user1],
            audit_rules: Vec::new(),
            white_list: Vec::new(),
            pull_interval_secs: None,
            push_interval_secs: None,
        };

        let rt1 = NodeRuntime::spawn_or_reconcile(None, spec, &valid_panel, &services)
            .await
            .unwrap();

        // Panel sends invalid cipher alongside newly added `user2`:
        // Prevalidation MUST fail BEFORE shutting down `rt1`'s TCP/UDP listeners, while still hot-loading `user2`!
        let mut bad_panel = valid_panel.clone();
        bad_panel.node.cipher = "broken-nonexistent-cipher".to_string();
        bad_panel.users.push(user2);

        let res = NodeRuntime::spawn_or_reconcile(Some(&rt1), spec, &bad_panel, &services).await;
        assert!(res.is_err());
        assert!(rt1.inbound.lock().await.is_some());

        // Verify newly added `user2` can connect immediately over the preserved `aes-256-gcm` listener!
        let ss_out_u2 = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", ss_port),
            method: ShadowsocksMethod::from_name("aes-256-gcm").unwrap(),
            password: "u602-secret".to_string(),
        })
        .unwrap();
        let meta = ConnectionMeta::new("127.0.0.1:52150".parse().unwrap(), "tcp");
        let mut stream = ss_out_u2
            .connect_stream(&TargetAddr::from(target_addr), &meta)
            .await
            .expect("preserved listener must remain online and accept newly added user2");
        stream.write_all(b"prevalidate-kept-listener").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"prevalidate-kept-listener");

        target_task.await.unwrap();
        rt1.shutdown().await;
        services.shutdown().await;
    }
}
