use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use rand::Rng;
use smallvec::SmallVec;
use soga_config::{Conf, DnsStrategy};
use soga_proxy::{OutboundConnector, TargetAddr, canonical_ip};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use super::health::spawn_health_checkers;
use super::out::{
    CompiledOutbound, OutboundKind, RouteOutEntry, RoutesConfig,
    build_global_direct_outbound_with_dns, parse_routes_toml,
};
use crate::dns::DnsResolver;
use crate::rules::{BareRuleMode, GeoStore, MatchInput, RuleMatcher};

/// Standard 32-bit FNV-1a prime (`16777619` = `0x0100_0193`).
pub const FNV1A_32_PRIME: u32 = 0x0100_0193;

/// Standard 32-bit FNV-1a offset basis used by `ip_hash` and `user_id_hash` (`0x811C_9DC5`).
pub const FNV1A_32_IP_BASIS: u32 = 0x811C_9DC5;

/// Compiler-folded 32-bit FNV-1a state after hashing four leading `0x00` bytes (`fnv1a(0x811C_9DC5, &[0; 4])`).
pub const FNV1A_32_USER_ID_BASIS: u32 = 0x4B95_F515;

/// Computes 32-bit FNV-1a hash with custom `offset_basis`.
#[inline]
pub const fn fnv1a_32_with_basis(bytes: &[u8], offset_basis: u32) -> u32 {
    let mut hash = offset_basis;
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u32;
        hash = hash.wrapping_mul(FNV1A_32_PRIME);
        i += 1;
    }
    hash
}

#[inline]
pub fn hash_client_ip_fnv1a(ip: IpAddr) -> u32 {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => fnv1a_32_with_basis(&v4.octets(), FNV1A_32_IP_BASIS),
        IpAddr::V6(v6) => fnv1a_32_with_basis(&v6.octets(), FNV1A_32_IP_BASIS),
    }
}

/// Computes `fnv1a32((user_id as u64).to_be_bytes())` matching case 3
/// (`bswap64((u64)uid32)` hashed over bytes 4..8 with compiler-folded prefix).
#[inline]
pub fn hash_user_id_fnv1a(user_id: u32) -> u32 {
    let be8 = u64::from(user_id).to_be_bytes();
    fnv1a_32_with_basis(&be8, FNV1A_32_IP_BASIS)
}

/// Outbound group load-balancing strategy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BalanceStrategy {
    #[default]
    Random,
    RoundRobin,
    IpHash,
    UserIdHash,
}

impl BalanceStrategy {
    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "round_robin" | "rr" => Self::RoundRobin,
            "ip_hash" => Self::IpHash,
            "user_id_hash" | "uid_hash" => Self::UserIdHash,
            _ => Self::Random,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RouteProtoMask {
    Both,
    TcpOnly,
    UdpOnly,
}

impl RouteProtoMask {
    /// Parses and validates `protocol` field ( at `..`).
    fn parse_validated(spec: &str) -> Result<Self> {
        let mut tcp = false;
        let mut udp = false;
        for raw_tok in spec.split(',') {
            let tok = raw_tok.trim();
            if tok.is_empty() {
                continue;
            }
            match tok.to_ascii_lowercase().as_str() {
                "tcp" => tcp = true,
                "udp" => udp = true,
                _ => bail!("invalid route protocol: {spec}, only support tcp, udp"),
            }
        }
        Ok(match (tcp, udp) {
            (true, false) => Self::TcpOnly,
            (false, true) => Self::UdpOnly,
            (true, true) | (false, false) => Self::Both,
        })
    }

    #[inline]
    fn matches(self, is_udp: bool) -> bool {
        match self {
            Self::Both => true,
            Self::TcpOnly => !is_udp,
            Self::UdpOnly => is_udp,
        }
    }
}

struct CompiledRouteEntry {
    proto_mask: RouteProtoMask,
    match_all: bool,
    node_ids: HashSet<u32>,
    has_matcher_rules: bool,
    matcher: RuleMatcher,
    balance: BalanceStrategy,
    rr_cursor: AtomicUsize,
    outs: Vec<Arc<CompiledOutbound>>,
}

impl CompiledRouteEntry {
    /// 1. Protocol filter (`tcp` / `udp` / `tcp,udp`)
    /// 2. `match_all` (`rules = []` with non-empty `protocol`, or `""` / `"*"` in `rules`)
    /// 3. `node_id:1,2,3` direct node binding (when hit, ignores all other domain/IP rules in this route!)
    /// 4. Domain / IP / port / protocol / user `RuleMatcher`
    fn matches(&self, input: &MatchInput<'_>, node_id: Option<u32>, is_udp: bool) -> bool {
        if !self.proto_mask.matches(is_udp) {
            return false;
        }
        if self.match_all {
            return true;
        }
        if let Some(nid) = node_id
            && !self.node_ids.is_empty()
            && self.node_ids.contains(&nid)
        {
            return true;
        }
        self.has_matcher_rules && self.matcher.matches(input)
    }

    fn select_backend(
        &self,
        client_ip: Option<IpAddr>,
        user_id: Option<u32>,
        is_udp: bool,
    ) -> Option<Arc<CompiledOutbound>> {
        // Filter out HTTP CONNECT outbounds on UDP associations (`http` outbound is TCP-only)
        let proto_eligible: SmallVec<[&Arc<CompiledOutbound>; 8]> = self
            .outs
            .iter()
            .filter(|o| !is_udp || o.kind().supports_udp())
            .collect();

        if proto_eligible.is_empty() {
            return None;
        }
        if proto_eligible.len() == 1 {
            return Some(Arc::clone(proto_eligible[0]));
        }

        // Filter to currently healthy backends; if ALL are temporarily marked down, gracefully fall back to full set.
        let healthy: SmallVec<[&Arc<CompiledOutbound>; 8]> = proto_eligible
            .iter()
            .copied()
            .filter(|o| o.is_healthy())
            .collect();
        let pool = if healthy.is_empty() {
            &proto_eligible
        } else {
            &healthy
        };

        let len = pool.len();
        let idx = match self.balance {
            BalanceStrategy::Random => rand::thread_rng().gen_range(0..len),
            // `__sync_add_and_fetch` uses the incremented (new) value ( case 1)
            BalanceStrategy::RoundRobin => {
                self.rr_cursor.fetch_add(1, Ordering::Relaxed).wrapping_add(1) % len
            }
            BalanceStrategy::IpHash => match client_ip {
                Some(ip) => (hash_client_ip_fnv1a(ip) as usize) % len,
                None => rand::thread_rng().gen_range(0..len),
            },
            // hashes only when `user_id.is_some()` and `uid != 0` ( case 3)
            BalanceStrategy::UserIdHash => match user_id {
                Some(uid) if uid != 0 => (hash_user_id_fnv1a(uid) as usize) % len,
                _ => rand::thread_rng().gen_range(0..len),
            },
        };

        Some(Arc::clone(pool[idx]))
    }
}

pub(crate) struct CompiledRouteTable {
    enable: bool,
    has_explicit_default_out: bool,
    entries: Vec<CompiledRouteEntry>,
    default_out: Arc<dyn OutboundConnector>,
    default_out_name: String,
    default_is_direct: bool,
    default_has_fixed_or_redirect_server: bool,
    default_dns_strategy: DnsStrategy,
    health_cancel: CancellationToken,
    _health_tasks: Vec<JoinHandle<()>>,
}

impl Drop for CompiledRouteTable {
    fn drop(&mut self) {
        self.health_cancel.cancel();
        for t in &self._health_tasks {
            t.abort();
        }
    }
}

/// Decision returned by [`Router::select_outbound`] and [`Router::select_outbound_for_node`].
#[derive(Clone)]
pub struct SelectedRoute {
    pub connector: Arc<dyn OutboundConnector>,
    pub is_direct: bool,
    pub has_fixed_or_redirect_server: bool,
    pub name: String,
    pub dns_strategy: DnsStrategy,
}

impl SelectedRoute {
    #[inline]
    pub fn is_direct(&self) -> bool {
        self.is_direct
    }

    #[inline]
    pub fn has_fixed_or_redirect_server(&self) -> bool {
        self.has_fixed_or_redirect_server
    }

    #[inline]
    pub fn dns_strategy(&self) -> DnsStrategy {
        self.dns_strategy
    }
}

/// Hot-reloadable outbound routing engine.
pub struct Router {
    geo: Arc<GeoStore>,
    dns: Arc<DnsResolver>,
    parent_cancel: CancellationToken,
    raw_conf: Mutex<Conf>,
    raw_routes: Mutex<RoutesConfig>,
    table: ArcSwap<CompiledRouteTable>,
}

impl std::fmt::Debug for Router {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let snap = self.table.load();
        f.debug_struct("Router")
            .field("enable", &snap.enable)
            .field("route_count", &snap.entries.len())
            .finish()
    }
}

impl Router {
    pub fn new(
        conf: &Conf,
        geo: Arc<GeoStore>,
        dns: Arc<DnsResolver>,
        parent_cancel: CancellationToken,
    ) -> Result<Arc<Self>> {
        let initial_table = Self::compile_table(
            conf,
            &RoutesConfig::default(),
            &geo,
            &dns,
            &parent_cancel,
        )?;
        Ok(Arc::new(Self {
            geo,
            dns,
            parent_cancel,
            raw_conf: Mutex::new(conf.clone()),
            raw_routes: Mutex::new(RoutesConfig::default()),
            table: ArcSwap::from_pointee(initial_table),
        }))
    }

    fn compile_table(
        conf: &Conf,
        cfg: &RoutesConfig,
        geo: &GeoStore,
        dns: &Arc<DnsResolver>,
        parent_cancel: &CancellationToken,
    ) -> Result<CompiledRouteTable> {
        let global_direct = build_global_direct_outbound_with_dns(conf, Some(Arc::clone(dns)));
        let health_cancel = parent_cancel.child_token();
        let has_explicit_default_out = !cfg.default_out.trim().is_empty();

        if !cfg.enable || (cfg.routes.is_empty() && !has_explicit_default_out) {
            return Ok(CompiledRouteTable {
                enable: cfg.enable,
                has_explicit_default_out: false,
                entries: Vec::new(),
                default_out: global_direct,
                default_out_name: "direct".to_string(),
                default_is_direct: true,
                default_has_fixed_or_redirect_server: false,
                default_dns_strategy: conf.dns.dns_strategy,
                health_cancel,
                _health_tasks: Vec::new(),
            });
        }

        // 1. Compile top-level named `[[outs]]` registry
        let mut named_outs: HashMap<String, Arc<CompiledOutbound>> =
            HashMap::with_capacity(cfg.outs.len());
        let mut health_targets: Vec<Arc<CompiledOutbound>> = Vec::new();
        let mut auto_idx = 0usize;

        for raw_out in &cfg.outs {
            let compiled =
                CompiledOutbound::build_with_dns(raw_out, auto_idx, conf, Some(Arc::clone(dns)))?;
            auto_idx += 1;
            named_outs.insert(compiled.name().to_string(), Arc::clone(&compiled));
        }

        let builtin_direct = CompiledOutbound::builtin_direct(conf, Some(Arc::clone(dns)));
        let builtin_block = CompiledOutbound::builtin_block();
        let resolve_named_out = |key: &str| -> Option<Arc<CompiledOutbound>> {
            if let Some(found) = named_outs.get(key) {
                return Some(Arc::clone(found));
            }
            if key.eq_ignore_ascii_case("direct") {
                return Some(Arc::clone(&builtin_direct));
            }
            if key.eq_ignore_ascii_case("block") {
                return Some(Arc::clone(&builtin_block));
            }
            None
        };

        // 2. Compile ordered `[[routes]]` rules ( +)
        let mut entries = Vec::with_capacity(cfg.routes.len());
        for raw_route in &cfg.routes {
            let mut route_outs = Vec::new();
            if let Some(ref single_name) = raw_route.out
                && !single_name.trim().is_empty()
            {
                let key = single_name.trim();
                let found = resolve_named_out(key)
                    .ok_or_else(|| anyhow::anyhow!("unknown outbound '{key}' in [[routes]]"))?;
                route_outs.push(found);
            }

            for entry in &raw_route.outs {
                match entry {
                    RouteOutEntry::Named(name) => {
                        let key = name.trim();
                        let found = resolve_named_out(key).ok_or_else(|| {
                            anyhow::anyhow!("unknown outbound '{key}' in [[routes]].outs")
                        })?;
                        route_outs.push(found);
                    }
                    RouteOutEntry::Inline(inline_raw) => {
                        let compiled = CompiledOutbound::build_with_dns(
                            inline_raw,
                            auto_idx,
                            conf,
                            Some(Arc::clone(dns)),
                        )?;
                        auto_idx += 1;
                        route_outs.push(compiled);
                    }
                }
            }

            // ` -> `: "please configure at least one outs"
            if route_outs.is_empty() {
                bail!("please configure at least one outs");
            }

            // ` -> `: "please configure at least one rules or protocol"
            if raw_route.rules.is_empty() && raw_route.protocol.trim().is_empty() {
                bail!("please configure at least one rules or protocol");
            }

            let proto_mask = RouteProtoMask::parse_validated(&raw_route.protocol)?;
            let balance = BalanceStrategy::from_str_loose(&raw_route.balance);
            let hc_enabled = raw_route.health_check.unwrap_or(true);

            if matches!(proto_mask, RouteProtoMask::Both | RouteProtoMask::UdpOnly)
                && route_outs.iter().any(|o| o.kind() == OutboundKind::Http)
            {
                warn!(
                    "[[routes]] includes HTTP CONNECT outbound on a UDP-capable route; HTTP outbound proxies TCP only"
                );
            }

            if hc_enabled {
                for o in &route_outs {
                    if o.probe_target().is_some()
                        && !health_targets
                            .iter()
                            .any(|existing| Arc::ptr_eq(existing, o))
                    {
                        health_targets.push(Arc::clone(o));
                    }
                }
            }

            // - `match_all` (`route + 384`) starts true when `rules` is empty (protocol-only fallback route, e.g. `protocol = "tcp,udp"`),
            //   or becomes true if any rule is `""` or `"*"`.
            // - `"node_id:..."` rules ( 8-byte prefix) are split by `','`, trimmed, parsed as `u32`,
            //   and inserted into `node_ids` (`route + 328`).
            // - All other rules are compiled into `RuleMatcher`.
            let mut match_all = raw_route.rules.is_empty();
            let mut node_ids: HashSet<u32> = HashSet::new();
            let mut matcher_rules: Vec<&str> = Vec::with_capacity(raw_route.rules.len());

            for raw_rule in &raw_route.rules {
                let trimmed = raw_rule.trim();
                if trimmed.is_empty() || trimmed == "*" {
                    match_all = true;
                } else if trimmed
                    .get(..8)
                    .is_some_and(|p| p.eq_ignore_ascii_case("node_id:"))
                {
                    if let Some(rest) = trimmed.get(8..) {
                        for part in rest.split(',') {
                            if let Ok(id) = part.trim().parse::<u32>() {
                                node_ids.insert(id);
                            }
                        }
                    }
                } else {
                    matcher_rules.push(trimmed);
                }
            }

            let has_matcher_rules = !matcher_rules.is_empty();
            let matcher = if has_matcher_rules {
                RuleMatcher::compile(&matcher_rules, Some(geo), BareRuleMode::DomainSuffix)?
            } else {
                RuleMatcher::empty()
            };

            entries.push(CompiledRouteEntry {
                proto_mask,
                match_all,
                node_ids,
                has_matcher_rules,
                matcher,
                balance,
                rr_cursor: AtomicUsize::new(0),
                outs: route_outs,
            });
        }

        // 3. Resolve optional `default_out`
        let (
            default_out,
            default_out_name,
            default_is_direct,
            default_has_fixed_or_redirect_server,
            default_dns_strategy,
        ): (
            Arc<dyn OutboundConnector>,
            String,
            bool,
            bool,
            DnsStrategy,
        ) = if has_explicit_default_out {
            let def_name = cfg.default_out.trim();
            if let Some(found) = resolve_named_out(def_name) {
                if found.probe_target().is_some()
                    && !health_targets.iter().any(|e| Arc::ptr_eq(e, &found))
                {
                    health_targets.push(Arc::clone(&found));
                }
                let is_dir = found.is_direct();
                let has_fixed_srv = found.has_fixed_or_redirect_server();
                let out_name = found.name().to_string();
                let strat = found.dns_strategy();
                (
                    found as Arc<dyn OutboundConnector>,
                    out_name,
                    is_dir,
                    has_fixed_srv,
                    strat,
                )
            } else {
                bail!("default_out '{def_name}' not found in [[outs]]");
            }
        } else {
            (
                global_direct,
                "direct".to_string(),
                true,
                false,
                conf.dns.dns_strategy,
            )
        };

        // Warn operator when non-empty `[[routes]]` has neither `default_out` nor an unrestricted catch-all rule
        if !entries.is_empty() && !has_explicit_default_out {
            let has_global_catch_all = entries.iter().any(|e| {
                e.proto_mask == RouteProtoMask::Both
                    && e.match_all
                    && e.node_ids.is_empty()
                    && !e.has_matcher_rules
            });
            if !has_global_catch_all {
                warn!(
                    "routes.toml defines {} route rule(s) without `default_out` or a global `*` catch-all rule; unmatched connections will be closed",
                    entries.len()
                );
            }
        }

        // 4. Spawn staggered background health checkers only if a Tokio runtime is active
        let health_tasks =
            if !health_targets.is_empty() && tokio::runtime::Handle::try_current().is_ok() {
                spawn_health_checkers(health_targets, Arc::clone(dns), health_cancel.clone())
            } else {
                Vec::new()
            };

        Ok(CompiledRouteTable {
            enable: true,
            has_explicit_default_out,
            entries,
            default_out,
            default_out_name,
            default_is_direct,
            default_has_fixed_or_redirect_server,
            default_dns_strategy,
            health_cancel,
            _health_tasks: health_tasks,
        })
    }

    /// Hot-reloads `routes.toml` bytes (invoked by `ConfigWatcher` on `WatchSlot::Routes`).
    pub fn reload_routes_toml_bytes(&self, bytes: &[u8]) -> Result<()> {
        let parsed = parse_routes_toml(bytes)?;
        let conf = self.raw_conf.lock().clone();
        let next_table =
            Self::compile_table(&conf, &parsed, &self.geo, &self.dns, &self.parent_cancel)?;
        *self.raw_routes.lock() = parsed;
        let old = self.table.swap(Arc::new(next_table));
        old.health_cancel.cancel();
        Ok(())
    }

    /// Pre-compiles an updated [`CompiledRouteTable`] for `conf` without mutating active state.
    pub(crate) fn prepare_global_conf(&self, conf: &Conf) -> Result<CompiledRouteTable> {
        let routes = self.raw_routes.lock().clone();
        Self::compile_table(conf, &routes, &self.geo, &self.dns, &self.parent_cancel)
    }

    /// Commits a pre-compiled [`CompiledRouteTable`] prepared by [`Router::prepare_global_conf`].
    pub(crate) fn commit_global_conf(&self, conf: &Conf, next_table: CompiledRouteTable) {
        *self.raw_conf.lock() = conf.clone();
        let old = self.table.swap(Arc::new(next_table));
        old.health_cancel.cancel();
    }

    /// Updates global `Conf` socket parameters (`tfo`, `mptcp`, `auto_out_ip`, `dns_strategy`) on `SIGUSR1`.
    pub fn update_global_conf(&self, conf: &Conf) -> Result<()> {
        let next_table = self.prepare_global_conf(conf)?;
        self.commit_global_conf(conf, next_table);
        Ok(())
    }

    /// Recompiles `geosite:` / `geoip:` matchers inside `routes.toml` when `GeoStore` updates `.dat` files.
    pub fn recompile_geo(&self) {
        let conf = self.raw_conf.lock().clone();
        let routes = self.raw_routes.lock().clone();
        if let Ok(next_table) =
            Self::compile_table(&conf, &routes, &self.geo, &self.dns, &self.parent_cancel)
        {
            let old = self.table.swap(Arc::new(next_table));
            old.health_cancel.cancel();
        }
    }

    /// Returns `true` when `routes.toml` is enabled and contains at least one compiled `[[routes]]` rule.
    #[inline]
    pub fn has_active_routes(&self) -> bool {
        let snap = self.table.load();
        snap.enable && !snap.entries.is_empty()
    }

    /// Node-aware outbound selector:
    /// - When `routes.toml` is disabled (`enable = false`) or has no `[[routes]]` entries, returns `Some(global_direct)`.
    /// - Evaluates `[[routes]]` in order, honoring `node_id:1,2,3` direct node binding (ignoring other rules in that route).
    /// - When `routes.toml` is enabled with non-empty `[[routes]]` (and no explicit `default_out`) and no route matches,
    ///   logs `"no route matches {network} {target}"` and returns `None` ( return `1`) so the caller
    ///   closes the connection immediately without falling back to direct.
    #[allow(clippy::too_many_arguments)]
    pub fn select_outbound_for_node(
        &self,
        target: &TargetAddr,
        resolved_ip: Option<IpAddr>,
        sniffed_domain: Option<&str>,
        sniff_protocol: Option<&str>,
        client_ip: Option<IpAddr>,
        user_id: Option<u32>,
        node_id: Option<u32>,
        is_udp: bool,
    ) -> Option<SelectedRoute> {
        let snap = self.table.load();
        if !snap.enable || (snap.entries.is_empty() && !snap.has_explicit_default_out) {
            return Some(self.default_selected_route(&snap));
        }

        let effective_domain = sniffed_domain
            .filter(|s| !s.is_empty())
            .or_else(|| target.host.as_domain());
        let effective_ip = resolved_ip.or_else(|| target.host.as_ip());
        let network = if is_udp { "udp" } else { "tcp" };

        let input = MatchInput {
            domain: effective_domain,
            ip: effective_ip,
            port: Some(target.port),
            network: Some(network),
            sniff_protocol,
            user_id,
            payload: None,
        };

        for entry in &snap.entries {
            if entry.matches(&input, node_id, is_udp)
                && let Some(chosen) = entry.select_backend(client_ip, user_id, is_udp)
            {
                let is_dir = chosen.is_direct();
                let has_fixed_or_redirect_server = chosen.has_fixed_or_redirect_server();
                let name = chosen.name().to_string();
                let dns_strategy = chosen.dns_strategy();
                return Some(SelectedRoute {
                    connector: chosen as Arc<dyn OutboundConnector>,
                    is_direct: is_dir,
                    has_fixed_or_redirect_server,
                    name,
                    dns_strategy,
                });
            }
        }

        // template at (xref)
        tracing::debug!("no route matches {network} {target}");

        if snap.has_explicit_default_out {
            Some(self.default_selected_route(&snap))
        } else {
            None
        }
    }

    /// Backward-compatible outbound selector without `node_id`, falling back to `default_out` / `direct`.
    ///
    /// Phase 2 `dispatch/mod.rs` callers that have a `NodeSpec` and close unmatched connections should call
    /// [`Router::select_outbound_for_node`] instead.
    #[allow(clippy::too_many_arguments)]
    pub fn select_outbound(
        &self,
        target: &TargetAddr,
        resolved_ip: Option<IpAddr>,
        sniffed_domain: Option<&str>,
        sniff_protocol: Option<&str>,
        client_ip: Option<IpAddr>,
        user_id: Option<u32>,
        is_udp: bool,
    ) -> SelectedRoute {
        self.select_outbound_for_node(
            target,
            resolved_ip,
            sniffed_domain,
            sniff_protocol,
            client_ip,
            user_id,
            None,
            is_udp,
        )
        .unwrap_or_else(|| {
            let snap = self.table.load();
            self.default_selected_route(&snap)
        })
    }

    #[inline]
    fn default_selected_route(&self, snap: &CompiledRouteTable) -> SelectedRoute {
        SelectedRoute {
            connector: Arc::clone(&snap.default_out),
            is_direct: snap.default_is_direct,
            has_fixed_or_redirect_server: snap.default_has_fixed_or_redirect_server,
            name: snap.default_out_name.clone(),
            dns_strategy: snap.default_dns_strategy,
        }
    }
}

#[cfg(test)]
mod tests {
    use soga_config::{CliArgs, load_with_env};

    use super::*;

    #[tokio::test]
    async fn test_routes_toml_32_fields_12_protocols_and_4_load_balancers() {
        let toml_doc = r#"
enable = true
default_out = "fallback-direct"

[[outs]]
name = "fallback-direct"
type = "direct"
listen_strategy = "ipv4_first"

[[outs]]
name = "ads-block"
type = "block"

[[routes]]
rules = ["domain:ads.example.com"]
out = "ads-block"

[[routes]]
protocol = "tcp,udp"
balance = "round_robin"
health_check = false
rules = ["domain:openai.com"]
  [[routes.outs]]
  name = "vless-reality-01"
  type = "vless"
  server = "198.51.100.10"
  port = 443
  uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
  flow = "xtls-rprx-vision"
  xudp = true
  tls = true
  sni = "www.microsoft.com"
  reality_public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
  send_tcp_proxy_protocol = 2

  [[routes.outs]]
  name = "ss2022-uot-02"
  type = "ss"
  server = "198.51.100.11"
  port = 8388
  cipher = "2022-blake3-aes-128-gcm"
  password = "AAAAAAAAAAAAAAAAAAAAAA=="
  obfs = "http"
  obfs_param = "cloudfront.net"
  udp_over_tcp = true

  [[routes.outs]]
  name = "hy2-salamander-03"
  type = "hysteria2"
  server = "198.51.100.12"
  port = 8443
  password = "hy2-secret"
  sni = "quic.example.com"
  obfs = "salamander"
  obfs_param = "salamander-psk"
  up_mbps = 100
  down_mbps = 300
  send_udp_proxy_protocol = true

[[routes]]
protocol = "tcp"
balance = "ip_hash"
health_check = false
rules = ["domain:sticky-ip.example.com"]
  [[routes.outs]]
  name = "trojan-ws-a"
  type = "trojan"
  server = "203.0.113.1"
  port = 443
  password = "pw1"
  network = "ws"
  ws_path = "/ws?ed=2048"
  tls = true
  sni = "ws.example.com"

  [[routes.outs]]
  name = "anytls-b"
  type = "anytls"
  server = "203.0.113.2"
  port = 443
  password = "pw2"
  tls = true
  sni = "any.example.com"

[[routes]]
protocol = "tcp,udp"
balance = "user_id_hash"
health_check = false
rules = ["domain:sticky-uid.example.com"]
  [[routes.outs]]
  name = "mieru-a"
  type = "mieru"
  server = "203.0.113.10"
  port = "2012-2015"
  network = "udp"
  username = "u1"
  password = "p1"

  [[routes.outs]]
  name = "vmess-grpc-b"
  type = "vmess"
  server = "203.0.113.11"
  port = 443
  uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
  cipher = "chacha20-poly1305"
  authenticated_length = true
  network = "grpc"
  service_name = "GunService"
  tls = true
"#;

        let conf = load_with_env(&CliArgs::default(), Some("nodes=vless:1"), &[]).unwrap();
        let geo = GeoStore::from_in_memory(None, None).unwrap();
        let dns = DnsResolver::new(&conf, Arc::clone(&geo));
        let cancel = CancellationToken::new();

        let router = Router::new(&conf, geo, dns, cancel.clone()).unwrap();
        router.reload_routes_toml_bytes(toml_doc.as_bytes()).unwrap();

        // 1. Block outbound
        let blk = router.select_outbound(
            &TargetAddr::new("ads.example.com", 443),
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert_eq!(blk.name, "ads-block");

        // 2. Round-robin across 3 backends (`add_and_fetch`: counter 0 -> 1, 2, 0, 1; case 1)
        let t_ai = TargetAddr::new("api.openai.com", 443);
        let r0 = router.select_outbound(&t_ai, None, None, None, None, None, false);
        let r1 = router.select_outbound(&t_ai, None, None, None, None, None, false);
        let r2 = router.select_outbound(&t_ai, None, None, None, None, None, false);
        let r3 = router.select_outbound(&t_ai, None, None, None, None, None, false);
        assert_eq!(r0.name, "ss2022-uot-02");
        assert_eq!(r1.name, "hy2-salamander-03");
        assert_eq!(r2.name, "vless-reality-01");
        assert_eq!(r3.name, "ss2022-uot-02");

        // 3. FNV-1a `ip_hash` deterministic stickiness
        let ip: IpAddr = "198.51.100.200".parse().unwrap();
        assert_eq!(
            hash_client_ip_fnv1a(ip),
            fnv1a_32_with_basis(&[198, 51, 100, 200], 0x811C_9DC5)
        );
        let t_ip = TargetAddr::new("sticky-ip.example.com", 443);
        let first_ip_pick = router
            .select_outbound(&t_ip, None, None, None, Some(ip), None, false)
            .name;
        for _ in 0..10 {
            assert_eq!(
                router
                    .select_outbound(&t_ip, None, None, None, Some(ip), None, false)
                    .name,
                first_ip_pick
            );
        }

        // 4. FNV-1a `user_id_hash` = `fnv1a32((uid as u64).to_be_bytes())` ( case 3);
        //     is the compiler-folded state after the 4 leading zero bytes.
        assert_eq!(
            fnv1a_32_with_basis(&[0, 0, 0, 0], FNV1A_32_IP_BASIS),
            FNV1A_32_USER_ID_BASIS
        );
        assert_eq!(
            hash_user_id_fnv1a(10086),
            fnv1a_32_with_basis(&10086u64.to_be_bytes(), FNV1A_32_IP_BASIS)
        );
        assert_eq!(
            hash_user_id_fnv1a(10086),
            fnv1a_32_with_basis(&10086u32.to_be_bytes(), FNV1A_32_USER_ID_BASIS)
        );
        let t_uid = TargetAddr::new("sticky-uid.example.com", 443);
        let uid_pick_wifi = router
            .select_outbound(
                &t_uid,
                None,
                None,
                None,
                Some("198.51.100.1".parse().unwrap()),
                Some(10086),
                false,
            )
            .name;
        let uid_pick_lte = router
            .select_outbound(
                &t_uid,
                None,
                None,
                None,
                Some("203.0.113.99".parse().unwrap()),
                Some(10086),
                false,
            )
            .name;
        assert_eq!(uid_pick_wifi, uid_pick_lte);

        // 5. Unmatched traffic hits `default_out = "fallback-direct"`
        let def = router.select_outbound(
            &TargetAddr::new("unmatched.org", 80),
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert!(def.is_direct);
        assert_eq!(def.name, "fallback-direct");

        cancel.cancel();
    }

    #[tokio::test]
    async fn test_node_id_direct_binding_ignores_other_rules_and_unmatched_returns_none() {
        let conf = load_with_env(&CliArgs::default(), Some("nodes=vless:1"), &[]).unwrap();
        let geo = GeoStore::from_in_memory(None, None).unwrap();
        let dns = DnsResolver::new(&conf, Arc::clone(&geo));
        let cancel = CancellationToken::new();

        // 0. Before loading `routes.toml`, `select_outbound_for_node` returns `Some(direct)` ( empty table)
        let router = Router::new(&conf, geo, dns, cancel.clone()).unwrap();
        assert!(!router.has_active_routes());
        let init_pick = router
            .select_outbound_for_node(
                &TargetAddr::new("anywhere.org", 443),
                None,
                None,
                None,
                None,
                None,
                Some(1),
                false,
            )
            .expect("disabled/empty routes.toml must default to direct");
        assert!(init_pick.is_direct);

        // 1. Load `routes.toml` with:
        //    - Route 0: `node_id:1, 2, 3` + `domain:openai.com` (`protocol = "tcp"`) -> `[[routes.Outs]]` uppercase!
        //    - Route 1: `node_id:9` only -> dedicated node 9 outbound
        //    - NO fallback default route!
        let toml_no_fallback = r#"
[[routes]]
protocol = "tcp"
health_check = false
rules = ["node_id:1, 2, 3", "domain:openai.com"]
  [[routes.Outs]]
  name = "node123-or-openai"
  type = "trojan"
  server = "198.51.100.50"
  port = 443
  password = "pw"
  skip_cert_verify = true
  send_tcp_proxy_protocol = false

[[routes]]
health_check = false
rules = ["node_id:9"]
  [[routes.Outs]]
  name = "node9-dedicated"
  type = "direct"
"#;
        router
            .reload_routes_toml_bytes(toml_no_fallback.as_bytes())
            .unwrap();
        assert!(router.has_active_routes());

        // Node 2 requesting `unrelated.example.net` on TCP matches Route 0 immediately (ignoring `domain:openai.com`)!
        let hit_node2_tcp = router
            .select_outbound_for_node(
                &TargetAddr::new("unrelated.example.net", 443),
                None,
                None,
                None,
                None,
                None,
                Some(2),
                false,
            )
            .expect("node_id=2 on TCP must hit Route 0");
        assert_eq!(hit_node2_tcp.name, "node123-or-openai");

        // Node 2 on UDP does NOT match Route 0 (`protocol = "tcp"`) and has no fallback -> returns `None` (close connection)!
        let miss_node2_udp = router.select_outbound_for_node(
            &TargetAddr::new("unrelated.example.net", 443),
            None,
            None,
            None,
            None,
            None,
            Some(2),
            true,
        );
        assert!(miss_node2_udp.is_none());

        // Node 99 requesting `api.openai.com` on TCP matches Route 0 via `domain:openai.com`!
        let hit_node99_openai = router
            .select_outbound_for_node(
                &TargetAddr::new("api.openai.com", 443),
                None,
                None,
                None,
                None,
                None,
                Some(99),
                false,
            )
            .expect("node_id=99 to openai.com must hit Route 0");
        assert_eq!(hit_node99_openai.name, "node123-or-openai");

        // Node 99 requesting `unmatched.org` matches NEITHER Route 0 NOR Route 1 -> returns `None` ( return `1`)!
        let miss_node99 = router.select_outbound_for_node(
            &TargetAddr::new("unmatched.org", 443),
            None,
            None,
            None,
            None,
            None,
            Some(99),
            false,
        );
        assert!(miss_node99.is_none());

        // Node 9 requesting `unmatched.org` hits Route 1 (`node9-dedicated`) on both TCP and UDP!
        for is_udp in [false, true] {
            let hit_node9 = router
                .select_outbound_for_node(
                    &TargetAddr::new("unmatched.org", 53),
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(9),
                    is_udp,
                )
                .unwrap();
            assert_eq!(hit_node9.name, "node9-dedicated");
        }

        cancel.cancel();
    }

    #[tokio::test]
    async fn test_protocol_tcp_udp_with_empty_rules_fallback_and_validation() {
        let conf = load_with_env(&CliArgs::default(), Some("nodes=vless:1"), &[]).unwrap();
        let geo = GeoStore::from_in_memory(None, None).unwrap();
        let dns = DnsResolver::new(&conf, Arc::clone(&geo));
        let cancel = CancellationToken::new();
        let router = Router::new(&conf, geo, dns, cancel.clone()).unwrap();

        // 1. `protocol = "tcp,udp"` with empty `rules = []` is a valid catch-all fallback route ( +)
        let toml_proto_fallback = r#"
[[routes]]
protocol = "tcp,udp"
rules = []
  [[routes.Outs]]
  name = "catchall-direct"
  type = "direct"
"#;
        router
            .reload_routes_toml_bytes(toml_proto_fallback.as_bytes())
            .unwrap();
        for is_udp in [false, true] {
            let picked = router
                .select_outbound_for_node(
                    &TargetAddr::new("any.domain.test", 80),
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(77),
                    is_udp,
                )
                .expect("protocol='tcp,udp' with empty rules must match both TCP and UDP");
            assert_eq!(picked.name, "catchall-direct");
        }

        // 2. Empty `rules = []` AND empty `protocol = ""` is rejected (` -> `)
        let toml_both_empty = r#"
[[routes]]
  [[routes.Outs]]
  type = "direct"
"#;
        let err = router
            .reload_routes_toml_bytes(toml_both_empty.as_bytes())
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("please configure at least one rules or protocol"),
            "unexpected error: {err}"
        );

        // 3. Invalid `protocol = "icmp"` is rejected
        let toml_bad_proto = r#"
[[routes]]
protocol = "icmp"
rules = ["*"]
  [[routes.Outs]]
  type = "direct"
"#;
        let err_proto = router
            .reload_routes_toml_bytes(toml_bad_proto.as_bytes())
            .unwrap_err();
        assert!(
            err_proto.to_string().contains("invalid route protocol"),
            "unexpected error: {err_proto}"
        );

        cancel.cancel();
    }

    #[tokio::test]
    async fn test_chinese_utf8_route_rules_and_builtin_direct_or_block_without_outs_definition() {
        let conf = load_with_env(
            &CliArgs::default(),
            Some("nodes=vless:1\ndns_strategy=ipv6_first"),
            &[],
        )
        .unwrap();
        let geo = GeoStore::from_in_memory(None, None).unwrap();
        let dns = DnsResolver::new(&conf, Arc::clone(&geo));
        let cancel = CancellationToken::new();
        let router = Router::new(&conf, geo, dns, cancel.clone()).unwrap();

        // 1. 3-character UTF-8 Chinese rule ("中文网" = 9 bytes >= 8, byte 8 inside 3rd char!)
        //    plus `out = "direct"` / `outs = ["DIRECT"]` / `out = "block"` without `[[outs]]`!
        let toml_doc = r#"
enable = true
default_out = "direct"

[[routes]]
rules = ["中文网", "中文网站", "domain:测试.cn"]
out = "direct"

[[routes]]
rules = ["Node_Id: 42, 43"]
outs = ["BLOCK"]
"#;
        router
            .reload_routes_toml_bytes(toml_doc.as_bytes())
            .expect("Chinese rules and builtin direct/block outbounds must compile cleanly");

        let hit_cn = router
            .select_outbound_for_node(
                &TargetAddr::new("sub.中文网站.com", 443),
                None,
                None,
                None,
                None,
                None,
                Some(1),
                false,
            )
            .unwrap();
        assert!(hit_cn.is_direct);
        assert_eq!(hit_cn.name, "direct");
        assert_eq!(hit_cn.dns_strategy(), DnsStrategy::Ipv6First);

        let hit_blk = router
            .select_outbound_for_node(
                &TargetAddr::new("example.com", 80),
                None,
                None,
                None,
                None,
                None,
                Some(42),
                false,
            )
            .unwrap();
        assert!(!hit_blk.is_direct);
        assert_eq!(hit_blk.name, "block");

        cancel.cancel();
    }
}
