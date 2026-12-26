pub mod default;
pub mod family;
pub mod system;
pub mod upstream;

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use ipnet::{Ipv4Net, Ipv6Net};
use parking_lot::Mutex;
use serde::de::{Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use soga_config::{Conf, DnsGlobalConf, DnsStrategy};
use soga_panel::PanelDnsRoute;
use soga_proxy::canonical_ip;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use default::{
    DEFAULT_BUILTIN_DNS_SERVERS, DEFAULT_DNS_RESOLVER, DefaultDnsResolver,
    ReqwestDefaultDnsResolver, build_default_upstream_group, register_global_dns_fallback,
    resolve_default,
};
pub use family::{FAMILY_FAILURE_THRESHOLD, FamilyCircuitBreaker};
pub use system::{SystemResolver, apply_ip_strategy, parse_etc_hosts, parse_resolv_conf};
pub use upstream::{
    DNS_QCLASS_IN, DNS_QTYPE_A, DNS_QTYPE_AAAA, DnsUpstream, DnsUpstreamGroup, DnsWireAnswer,
    decode_dns_response, encode_dns_query, skip_dns_name,
};

use crate::flight::SingleFlight;
use crate::rules::{BareRuleMode, GeoStore, MatchInput, RuleMatcher};
use crate::dns::system::normalize_query_host;

/// Order-preserving `dns.yml` document (..).
///
/// Uses a custom streaming `MapAccess` visitor to push `(upstream_key, entry)` directly into
/// `Vec<(String, DnsYamlEntry)>` in exact top-to-bottom YAML file order, eliminating Go v2's
/// randomized `map[string]*Rule` evaluation bug.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OrderedDnsConfig(pub Vec<(String, DnsYamlEntry)>);

impl<'de> Deserialize<'de> for OrderedDnsConfig {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OrderedMapVisitor;

        impl<'de> Visitor<'de> for OrderedMapVisitor {
            type Value = OrderedDnsConfig;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a YAML mapping of upstream DNS server keys to rule entries")
            }

            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(OrderedDnsConfig(Vec::new()))
            }

            fn visit_map<M>(self, mut access: M) -> std::result::Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut entries = Vec::with_capacity(access.size_hint().unwrap_or(0));
                //  ->: YAML null/empty values (`8.8.4.4:` / `~` / `null`)
                // deserialize via `Option<DnsYamlEntry>::None` as an empty rule entry without error.
                while let Some((key, value_opt)) =
                    access.next_entry::<String, Option<DnsYamlEntry>>()?
                {
                    let value = match value_opt {
                        Some(entry) => {
                            let is_empty_rules = match &entry {
                                DnsYamlEntry::Current { rules, .. } => rules.is_empty(),
                                DnsYamlEntry::Legacy(rules) => rules.is_empty(),
                            };
                            if is_empty_rules {
                                tracing::warn!(
                                    upstream = %key,
                                    "dns.yml upstream entry has empty rules and will not match any domain"
                                );
                            }
                            entry
                        }
                        None => DnsYamlEntry::Legacy(Vec::new()),
                    };
                    entries.push((key, value));
                }
                Ok(OrderedDnsConfig(entries))
            }
        }

        deserializer.deserialize_any(OrderedMapVisitor)
    }
}

/// Single entry inside `dns.yml` supporting both modern `{ strategy, rules }` and legacy `[rules...]` syntax.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum DnsYamlEntry {
    /// v2.7.6+ & v3 standard format: `{ strategy: ipv4_first, rules: [...] }`.
    Current {
        #[serde(default, deserialize_with = "de_opt_dns_strategy")]
        strategy: Option<DnsStrategy>,
        #[serde(default, deserialize_with = "de_null_default_vec")]
        rules: Vec<String>,
    },
    /// v2.7.5- legacy sequence format: `["domain:corp.internal",...]` (inherits global `dns_strategy`).
    Legacy(Vec<String>),
}

fn de_null_default_vec<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_default())
}

fn de_opt_dns_strategy<'de, D>(deserializer: D) -> std::result::Result<Option<DnsStrategy>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    Ok(opt
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(|s| DnsStrategy::from_loose_str(&s)))
}

/// Parses `dns.yml` bytes while strictly preserving YAML top-to-bottom rule group order.
pub fn parse_dns_yaml(bytes: &[u8]) -> Result<OrderedDnsConfig> {
    let trimmed = std::str::from_utf8(bytes)?.trim();
    if trimmed.is_empty() {
        return Ok(OrderedDnsConfig(Vec::new()));
    }
    let parsed: OrderedDnsConfig = serde_saphyr::from_str(trimmed)?;
    Ok(parsed)
}

#[derive(Clone, Debug)]
struct CompiledDnsRule {
    matcher: RuleMatcher,
    strategy: Option<DnsStrategy>,
    upstreams: DnsUpstreamGroup,
}

#[derive(Clone, Debug)]
struct CompiledDnsTable {
    global_strategy: DnsStrategy,
    cache_ttl: Duration,
    default_upstreams: DnsUpstreamGroup,
    rules: Vec<CompiledDnsRule>,
    ecs_enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct DnsCacheKey {
    domain: String,
    strategy: DnsStrategy,
    ecs_subnet: Option<IpAddr>,
    panel_route_dns: Option<String>,
}

#[derive(Clone, Debug)]
struct CachedDnsRecord {
    ips: Arc<Vec<IpAddr>>,
    expires_at: Instant,
}

/// Compiled node-level `PanelDnsRoute` table pushed dynamically by XBoard / V2Board / XiaoV2Board / PPanel.
#[derive(Clone, Debug, Default)]
pub struct CompiledPanelDnsRoutes {
    routes: Vec<(String, RuleMatcher, DnsUpstreamGroup)>,
}

impl CompiledPanelDnsRoutes {
    pub fn compile(routes: &[PanelDnsRoute], geo: Option<&GeoStore>) -> Self {
        let mut compiled = Vec::with_capacity(routes.len());
        for item in routes {
            let dns_key = item.dns.trim();
            if dns_key.is_empty() || item.domains.is_empty() {
                continue;
            }
            if let Ok(matcher) =
                RuleMatcher::compile(&item.domains, geo, BareRuleMode::DomainSuffix)
                && !matcher.is_empty()
            {
                let group = DnsUpstreamGroup::parse_comma_list(dns_key);
                compiled.push((dns_key.to_string(), matcher, group));
            }
        }
        Self { routes: compiled }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }
}

/// High-concurrency split-routing DNS resolver with:
/// - Order-preserving `dns.yml` split routing + dynamic panel `PanelDnsRoute` overrides
/// - 5 upstream protocols (`local`, `udp://`, `tcp://`, `tls://` / `tcp-tls://`, `https://`)
/// - `select_ok` concurrent upstream racing
/// - 3-consecutive-failure `FamilyCircuitBreaker`
/// - `SingleFlight` request coalescing
/// - EDNS Client Subnet sharded `DashMap` TTL cache (`dns_cache_time` minutes)
pub struct DnsResolver {
    geo: Arc<GeoStore>,
    system: Arc<SystemResolver>,
    family_cb: Arc<FamilyCircuitBreaker>,
    raw_yaml: Mutex<OrderedDnsConfig>,
    raw_global: Mutex<DnsGlobalConf>,
    table: ArcSwap<CompiledDnsTable>,
    cache: DashMap<DnsCacheKey, CachedDnsRecord>,
    flight: SingleFlight<DnsCacheKey, Arc<Vec<IpAddr>>>,
}

impl fmt::Debug for DnsResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsResolver")
            .field("cache_entries", &self.cache.len())
            .field("in_flight", &self.flight.in_flight_count())
            .finish()
    }
}

impl DnsResolver {
    pub fn new(conf: &Conf, geo: Arc<GeoStore>) -> Arc<Self> {
        let global = conf.dns.clone();
        let initial_table = Self::build_table(&global, &OrderedDnsConfig::default(), &geo);
        Arc::new(Self {
            geo,
            system: Arc::new(SystemResolver::new()),
            family_cb: Arc::new(FamilyCircuitBreaker::new()),
            raw_yaml: Mutex::new(OrderedDnsConfig::default()),
            raw_global: Mutex::new(global),
            table: ArcSwap::from_pointee(initial_table),
            cache: DashMap::new(),
            flight: SingleFlight::new(),
        })
    }

    #[inline]
    pub fn family_circuit_breaker(&self) -> &Arc<FamilyCircuitBreaker> {
        &self.family_cb
    }

    #[inline]
    pub fn system_resolver(&self) -> &Arc<SystemResolver> {
        &self.system
    }

    pub fn spawn_background_tasks(self: &Arc<Self>, cancel: CancellationToken) -> Vec<JoinHandle<()>> {
        let probe_handle = self.family_cb.spawn_probe_loop(cancel.clone());
        let this = Arc::clone(self);
        let gc_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(120));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let now = Instant::now();
                        this.cache.retain(|_, v| v.expires_at > now);
                    }
                }
            }
        });
        vec![probe_handle, gc_handle]
    }

    fn build_table(
        global: &DnsGlobalConf,
        yaml: &OrderedDnsConfig,
        geo: &GeoStore,
    ) -> CompiledDnsTable {
        let default_upstreams = build_default_upstream_group(global);
        let mut ecs_enabled = default_upstreams.has_non_local();
        let mut rules = Vec::with_capacity(yaml.0.len());

        for (server_spec, entry) in &yaml.0 {
            let (strategy, raw_rules) = match entry {
                DnsYamlEntry::Current { strategy, rules } => (*strategy, rules.as_slice()),
                DnsYamlEntry::Legacy(rules) => (None, rules.as_slice()),
            };
            if raw_rules.is_empty() {
                continue;
            }
            if let Ok(matcher) =
                RuleMatcher::compile(raw_rules, Some(geo), BareRuleMode::DomainSuffix)
                && !matcher.is_empty()
            {
                let upstreams = DnsUpstreamGroup::parse_comma_list(server_spec);
                if upstreams.has_non_local() {
                    ecs_enabled = true;
                }
                rules.push(CompiledDnsRule {
                    matcher,
                    strategy,
                    upstreams,
                });
            }
        }

        let ttl_mins = global.dns_cache_time.max(1) as u64;
        CompiledDnsTable {
            global_strategy: global.dns_strategy,
            cache_ttl: Duration::from_secs(ttl_mins.saturating_mul(60)),
            default_upstreams,
            rules,
            ecs_enabled,
        }
    }

    /// Hot-reloads `dns.yml` bytes (invoked by `ConfigWatcher` on `WatchSlot::DnsConfig`).
    pub fn reload_dns_yaml_bytes(&self, bytes: &[u8]) -> Result<()> {
        let parsed = parse_dns_yaml(bytes)?;
        let global = self.raw_global.lock().clone();
        let next_table = Self::build_table(&global, &parsed, &self.geo);
        *self.raw_yaml.lock() = parsed;
        self.table.store(Arc::new(next_table));
        self.cache.clear();
        Ok(())
    }

    /// Updates global `soga.conf` DNS parameters (`default_dns`, `dns_cache_time`, `dns_strategy`) on `SIGUSR1`.
    pub fn update_global_conf(&self, conf: &Conf) {
        let next_global = conf.dns.clone();
        let yaml = self.raw_yaml.lock().clone();
        let next_table = Self::build_table(&next_global, &yaml, &self.geo);
        *self.raw_global.lock() = next_global;
        self.table.store(Arc::new(next_table));
        self.cache.clear();
    }

    /// Recompiles `geosite:` rules in `dns.yml` after `GeoStore` updates `geosite.dat`.
    pub fn recompile_geo(&self) {
        let global = self.raw_global.lock().clone();
        let yaml = self.raw_yaml.lock().clone();
        let next_table = Self::build_table(&global, &yaml, &self.geo);
        self.table.store(Arc::new(next_table));
        self.cache.clear();
    }

    /// Resolves `host` using the global strategy and configured `dns.yml` table.
    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        self.resolve_with_context(host, None, None, None).await
    }

    /// Full context-aware resolution honoring optional strategy override, EDNS client IP subnetting,
    /// and node-specific `PanelDnsRoute` dynamic split rules.
    pub async fn resolve_with_context(
        &self,
        host: &str,
        strategy_override: Option<DnsStrategy>,
        client_ip: Option<IpAddr>,
        panel_routes: Option<&CompiledPanelDnsRoutes>,
    ) -> Result<Vec<IpAddr>> {
        let normalized = normalize_query_host(host);
        if normalized.is_empty() {
            anyhow::bail!("empty target hostname");
        }

        let snap = self.table.load_full();

        // 1. Literal IP short-circuit (zero cache or network overhead)
        if let Ok(ip) = IpAddr::from_str(&normalized) {
            let ip = canonical_ip(ip);
            let strat = strategy_override.unwrap_or(snap.global_strategy);
            let out = apply_ip_strategy(vec![ip], strat);
            if out.is_empty() {
                anyhow::bail!("literal IP {ip} excluded by DNS strategy {strat}");
            }
            return Ok(out);
        }

        let match_in = MatchInput {
            domain: Some(&normalized),
            ..MatchInput::default()
        };

        // 2. Select upstream group & effective strategy:
        //    Priority: PanelDnsRoute > ordered `dns.yml` rules > `default_dns`.
        let mut chosen_panel_key: Option<String> = None;
        let mut is_default_group = false;
        let (chosen_group, base_strategy): (DnsUpstreamGroup, DnsStrategy) =
            if let Some(p_routes) = panel_routes
                && let Some((dns_key, _, grp)) =
                    p_routes.routes.iter().find(|(_, m, _)| m.matches(&match_in))
            {
                chosen_panel_key = Some(dns_key.clone());
                (grp.clone(), strategy_override.unwrap_or(snap.global_strategy))
            } else if let Some(rule) = snap.rules.iter().find(|r| r.matcher.matches(&match_in)) {
                let strat = strategy_override
                    .or(rule.strategy)
                    .unwrap_or(snap.global_strategy);
                (rule.upstreams.clone(), strat)
            } else {
                is_default_group = true;
                (
                    snap.default_upstreams.clone(),
                    strategy_override.unwrap_or(snap.global_strategy),
                )
            };

        let ecs_subnet = if snap.ecs_enabled && chosen_group.has_non_local() {
            client_ip.and_then(mask_ecs_cache_subnet)
        } else {
            None
        };

        let cache_key = DnsCacheKey {
            domain: normalized.clone(),
            strategy: base_strategy,
            ecs_subnet,
            panel_route_dns: chosen_panel_key,
        };

        // 3. Fast-path lock-free DashMap TTL cache lookup
        let now = Instant::now();
        if let Some(hit) = self.cache.get(&cache_key) {
            if hit.expires_at > now {
                return Ok((*hit.ips).clone());
            }
            drop(hit);
            self.cache.remove(&cache_key);
        }

        // 4. Coalesce concurrent misses via `SingleFlight`
        let system = Arc::clone(&self.system);
        let family_cb = Arc::clone(&self.family_cb);
        let max_cache_ttl = snap.cache_ttl;
        let cache_ref = &self.cache;

        let resolved = self
            .flight
            .work(cache_key.clone(), || {
                let grp = chosen_group.clone();
                let dom = normalized.clone();
                let sys = Arc::clone(&system);
                let fcb = Arc::clone(&family_cb);
                let ck = cache_key.clone();
                async move {
                    // When `default_dns` is selected (`is_default_group`) and all configured default
                    // upstreams fail, automatically fall back to system (`local`) DNS!
                    let (ips, wire_ttl) = match grp
                        .resolve(&dom, base_strategy, ecs_subnet, &sys, &fcb)
                        .await
                    {
                        Ok(res) => res,
                        Err(err) if is_default_group && grp.has_non_local() => {
                            let eff = fcb.effective_strategy(base_strategy);
                            match sys.resolve(&dom, eff).await {
                                Ok(local_ips) => (local_ips, None),
                                Err(local_err) => {
                                    return Err(anyhow::anyhow!("{err}; local: {local_err}"));
                                }
                            }
                        }
                        Err(err) => return Err(err),
                    };
                    let ttl_dur = match wire_ttl {
                        Some(secs) => Duration::from_secs(u64::from(secs.max(5))).min(max_cache_ttl),
                        None => max_cache_ttl,
                    };
                    let arc_ips = Arc::new(ips);
                    cache_ref.insert(
                        ck,
                        CachedDnsRecord {
                            ips: Arc::clone(&arc_ips),
                            expires_at: Instant::now() + ttl_dur,
                        },
                    );
                    Ok(arc_ips)
                }
            })
            .await?;

        Ok((*resolved).clone())
    }
}

fn mask_ecs_cache_subnet(ip: IpAddr) -> Option<IpAddr> {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if o[0] == 0
                || o[0] == 10
                || o[0] == 127
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 172 && (o[1] & 0xF0) == 16)
                || (o[0] == 192 && o[1] == 168)
                || o[0] >= 224
            {
                return None;
            }
            Ipv4Net::new(v4, 24).ok().map(|n| IpAddr::V4(n.network()))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if v6.is_unspecified()
                || v6.is_loopback()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xff00) == 0xff00
            {
                return None;
            }
            Ipv6Net::new(v6, 56).ok().map(|n| IpAddr::V6(n.network()))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use bytes::{BufMut, BytesMut};
    use soga_config::{CliArgs, load_with_env};
    use tokio::net::UdpSocket;

    use super::*;

    #[tokio::test]
    async fn test_dns_yml_order_preservation_modern_and_legacy_syntax_and_panel_override() {
        let yaml = br#"
"udp://127.0.0.1:5301":
  strategy: ipv4_only
  rules:
    - "full:vip.corp.cn"
"udp://127.0.0.1:5302, udp://127.0.0.1:5303":
  strategy: ipv6_first
  rules:
    - "domain:corp.cn"
"local":
  - "domain:internal.lan"
"#;
        let ordered = parse_dns_yaml(yaml).unwrap();
        assert_eq!(ordered.0.len(), 3);
        assert_eq!(ordered.0[0].0, "udp://127.0.0.1:5301");
        assert_eq!(
            ordered.0[1].0,
            "udp://127.0.0.1:5302, udp://127.0.0.1:5303"
        );
        assert_eq!(ordered.0[2].0, "local");
        assert!(matches!(ordered.0[0].1, DnsYamlEntry::Current { .. }));
        assert!(matches!(ordered.0[2].1, DnsYamlEntry::Legacy(_)));

        // Spin up two local mock UDP DNS servers returning distinct IPs so we prove exact rule-order matching!
        async fn spawn_fixed_dns(answer_ip: Ipv4Addr) -> u16 {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = sock.local_addr().unwrap().port();
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                    let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
                    let q_end = skip_dns_name(&buf[..n], 12).unwrap() + 4;
                    let mut out = BytesMut::with_capacity(64);
                    out.put_u16(tx_id);
                    out.put_u16(0x8180);
                    out.put_u16(1);
                    out.put_u16(1);
                    out.put_u16(0);
                    out.put_u16(0);
                    out.put_slice(&buf[12..q_end]);
                    out.put_u16(0xC00C);
                    out.put_u16(DNS_QTYPE_A);
                    out.put_u16(DNS_QCLASS_IN);
                    out.put_u32(120);
                    out.put_u16(4);
                    out.put_slice(&answer_ip.octets());
                    let _ = sock.send_to(&out, peer).await;
                }
            });
            port
        }

        let p_specific = spawn_fixed_dns(Ipv4Addr::new(10, 1, 1, 1)).await;
        let p_broad = spawn_fixed_dns(Ipv4Addr::new(10, 2, 2, 2)).await;
        let p_panel = spawn_fixed_dns(Ipv4Addr::new(10, 9, 9, 9)).await;

        let live_yaml = format!(
            "\"udp://127.0.0.1:{p_specific}\":\n  strategy: ipv4_only\n  rules:\n    - \"full:vip.corp.cn\"\n\"udp://127.0.0.1:{p_broad}\":\n  - \"domain:corp.cn\"\n"
        );

        let conf = load_with_env(&CliArgs::default(), Some("nodes=vless:1"), &[]).unwrap();
        let geo = GeoStore::from_in_memory(None, None).unwrap();
        let resolver = DnsResolver::new(&conf, Arc::clone(&geo));
        resolver.reload_dns_yaml_bytes(live_yaml.as_bytes()).unwrap();

        // First rule (`full:vip.corp.cn`) wins over second broader rule (`domain:corp.cn`)!
        let vip_ips = resolver.resolve("vip.corp.cn").await.unwrap();
        assert_eq!(vip_ips, vec![IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))]);

        let sub_ips = resolver.resolve("other.corp.cn").await.unwrap();
        assert_eq!(sub_ips, vec![IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2))]);

        // PanelDnsRoute overrides `dns.yml` dynamically!
        let panel_routes = CompiledPanelDnsRoutes::compile(
            &[PanelDnsRoute {
                dns: format!("udp://127.0.0.1:{p_panel}"),
                domains: vec!["domain:corp.cn".to_string()],
            }],
            Some(&geo),
        );
        let overridden = resolver
            .resolve_with_context("other.corp.cn", Some(DnsStrategy::Ipv4Only), None, Some(&panel_routes))
            .await
            .unwrap();
        assert_eq!(overridden, vec![IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9))]);
    }

    #[tokio::test]
    async fn test_dns_yml_null_key_and_default_dns_failure_fallback_to_system_dns() {
        // 1. `8.8.4.4:` (YAML null / `~` / empty rules) in `dns.yml` (`docs/other/dns-config.md:127`)
        let yaml_with_nulls = br#"
8.8.4.4:
1.1.1.1: ~
"udp://127.0.0.1:5399":
  strategy: ipv4_only
  rules:
"local":
  - "localhost"
"#;
        let parsed = parse_dns_yaml(yaml_with_nulls).unwrap();
        assert_eq!(parsed.0.len(), 4);

        // 2. Spin up a mock `default_dns` server that always returns `NXDOMAIN` (`RCODE = 3`),
        //    and verify `DnsResolver` falls back to `SystemResolver` (`localhost` -> `127.0.0.1` / `::1`)
        //    per !
        let nx_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let nx_port = nx_sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = nx_sock.recv_from(&mut buf).await {
                let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
                let q_end = skip_dns_name(&buf[..n], 12).unwrap() + 4;
                let mut out = BytesMut::with_capacity(64);
                out.put_u16(tx_id);
                out.put_u16(0x8183); // QR=1, RCODE=3 (NXDOMAIN)
                out.put_u16(1);
                out.put_u16(0);
                out.put_u16(0);
                out.put_u16(0);
                out.put_slice(&buf[12..q_end]);
                let _ = nx_sock.send_to(&out, peer).await;
            }
        });

        let conf_str = format!(
            "nodes=vless:1\ndefault_dns=udp://127.0.0.1:{nx_port}\ndns_strategy=ipv4_first\n"
        );
        let conf = load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap();
        let geo = GeoStore::from_in_memory(None, None).unwrap();
        let resolver = DnsResolver::new(&conf, Arc::clone(&geo));
        resolver
            .reload_dns_yaml_bytes(b"8.8.4.4:\n")
            .unwrap();

        // `localhost` misses `dns.yml` (`8.8.4.4:` has 0 rules), tries `default_dns` (gets NXDOMAIN),
        // and falls back to `SystemResolver` (`local`) -> resolves loopback!
        let ips = resolver.resolve("localhost").await.unwrap();
        assert!(!ips.is_empty());
        assert!(ips.iter().all(|ip| ip.is_loopback()));
    }

    #[test]
    fn test_dns_yml_rejects_unknown_fields_in_mapping() {
        let typo_rules = br#"
"udp://8.8.8.8:53":
  strategy: ipv4_only
  rule:
    - "domain:google.com"
"#;
        assert!(
            parse_dns_yaml(typo_rules).is_err(),
            "unknown field `rule` (typo for `rules`) in dns.yml must return parse error"
        );

        let typo_strategy = br#"
"udp://1.1.1.1:53":
  stratgy: ipv6_first
  rules:
    - "domain:cloudflare.com"
"#;
        assert!(
            parse_dns_yaml(typo_strategy).is_err(),
            "unknown field `stratgy` in dns.yml must return parse error"
        );
    }
}
