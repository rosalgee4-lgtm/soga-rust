use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use dashmap::DashMap;
use soga_config::{DnsGlobalConf, DnsStrategy};
use soga_proxy::canonical_ip;

use super::family::FamilyCircuitBreaker;
use super::system::{SystemResolver, normalize_query_host};
use super::upstream::{DnsUpstream, DnsUpstreamGroup};

/// Hard-coded 16 built-in DNS upstream entries in exact order from `LazyLock` init.
pub const DEFAULT_BUILTIN_DNS_SERVERS: [&str; 16] = [
    "local",
    "https://8.8.8.8/dns-query",
    "https://1.1.1.1/dns-query",
    "https://208.67.222.222/dns-query",
    "tcp-tls://8.8.8.8:853",
    "tcp-tls://1.1.1.1:853",
    "tcp-tls://208.67.222.222:853",
    "tcp://8.8.8.8:53",
    "tcp://1.1.1.1:53",
    "tcp://208.67.222.222:53",
    "8.8.8.8:53",
    "1.1.1.1:53",
    "208.67.222.222:53",
    "2001:4860:4860::8888",
    "2400:3200::1",
    "2400:3200:baba::1",
];

const DEFAULT_BUILTIN_CACHE_TTL: Duration = Duration::from_secs(60);

struct CachedEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

/// Built-in fallback resolver backed by `DEFAULT_BUILTIN_DNS_SERVERS` ( -> `AD7800`,
/// consumed at: literal IP parse -> cache lookup -> upstream resolve).
pub struct DefaultDnsResolver {
    upstreams: DnsUpstreamGroup,
    system: SystemResolver,
    family_cb: FamilyCircuitBreaker,
    cache: DashMap<String, CachedEntry>,
    cache_ttl: Duration,
}

impl DefaultDnsResolver {
    fn from_builtin() -> Self {
        let servers: Vec<DnsUpstream> = DEFAULT_BUILTIN_DNS_SERVERS
            .iter()
            .filter_map(|s| DnsUpstream::parse(s))
            .collect();
        Self {
            upstreams: DnsUpstreamGroup::new(servers),
            system: SystemResolver::new(),
            family_cb: FamilyCircuitBreaker::new(),
            cache: DashMap::new(),
            cache_ttl: DEFAULT_BUILTIN_CACHE_TTL,
        }
    }

    pub fn upstreams(&self) -> &DnsUpstreamGroup {
        &self.upstreams
    }

    /// Resolves `host` following:
    /// 1. Literal IP short-circuit (`IpAddr::from_str`)
    /// 2. TTL cache lookup ( on static `+0x60`)
    /// 3. Fallback resolution across the 16 built-in upstreams
    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        let normalized = normalize_query_host(host);
        if normalized.is_empty() {
            anyhow::bail!("empty target hostname");
        }
        if let Ok(ip) = IpAddr::from_str(&normalized) {
            return Ok(vec![canonical_ip(ip)]);
        }

        let now = Instant::now();
        if let Some(hit) = self.cache.get(&normalized) {
            if hit.expires_at > now {
                return Ok(hit.ips.clone());
            }
            drop(hit);
            self.cache.remove(&normalized);
        }

        // Try local `/etc/hosts` + OS system resolver first (`DEFAULT_BUILTIN_DNS_SERVERS[0] == "local"`),
        // avoiding unnecessary outbound queries when host DNS is healthy; fall back to the 16 built-in
        // DoH / DoT / TCP / UDP public upstreams if system DNS fails or returns empty.
        if let Ok(sys_ips) = self
            .system
            .resolve(&normalized, self.family_cb.effective_strategy(DnsStrategy::Ipv4First))
            .await
            && !sys_ips.is_empty()
        {
            self.cache.insert(
                normalized,
                CachedEntry {
                    ips: sys_ips.clone(),
                    expires_at: Instant::now() + self.cache_ttl,
                },
            );
            return Ok(sys_ips);
        }

        let (ips, wire_ttl) = self
            .upstreams
            .resolve(&normalized, DnsStrategy::Ipv4First, None, &self.system, &self.family_cb)
            .await?;
        let ttl = match wire_ttl {
            Some(secs) => Duration::from_secs(u64::from(secs.max(1))).min(self.cache_ttl),
            None => self.cache_ttl,
        };
        self.cache.insert(
            normalized,
            CachedEntry {
                ips: ips.clone(),
                expires_at: Instant::now() + ttl,
            },
        );
        Ok(ips)
    }
}

/// Global `LazyLock` instance matching static initialized by.
pub static DEFAULT_DNS_RESOLVER: LazyLock<Arc<DefaultDnsResolver>> =
    LazyLock::new(|| Arc::new(DefaultDnsResolver::from_builtin()));

/// Resolves `host` through [`DEFAULT_DNS_RESOLVER`].
pub async fn resolve_default(host: &str) -> Result<Vec<IpAddr>> {
    DEFAULT_DNS_RESOLVER.resolve(host).await
}

/// `reqwest::dns::Resolve` adapter backed by [`DEFAULT_DNS_RESOLVER`] (dispatch table).
///
/// Resolves via system DNS / `/etc/hosts` first and falls back across the 16 built-in public
/// DoH / DoT / TCP / UDP resolvers, yielding `SocketAddr::new(ip, 0)` items.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReqwestDefaultDnsResolver;

impl reqwest::dns::Resolve for ReqwestDefaultDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let ips = DEFAULT_DNS_RESOLVER
                .resolve(&host)
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;
            let addrs: reqwest::dns::Addrs =
                Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

/// Installs [`ReqwestDefaultDnsResolver`] and [`resolve_default`] as the global process-wide
/// HTTP (`reqwest::Client`) and MySQL DB (`soga_common::http::resolve_host_with_fallback`) DNS fallbacks.
pub fn register_global_dns_fallback() {
    let reqwest_resolver: Arc<dyn reqwest::dns::Resolve> = Arc::new(ReqwestDefaultDnsResolver);
    soga_common::http::install_default_dns_resolver(
        reqwest_resolver,
        Arc::new(|host| Box::pin(async move { resolve_default(&host).await })),
    );
}

/// Builds the global fallback [`DnsUpstreamGroup`] from `soga.confdefault_dns`.
///
/// - When `default_dns` is empty, defaults to `[DnsUpstream::Local]`.
/// - When multiple comma-separated upstreams are configured, they are raced concurrently via `select_ok`.
/// - Unsupported URL schemes log the exact fallback warning and degrade cleanly to UDP `:53`.
pub fn build_default_upstream_group(dns_conf: &DnsGlobalConf) -> DnsUpstreamGroup {
    if dns_conf.default_dns.is_empty() {
        return DnsUpstreamGroup::new(vec![DnsUpstream::Local]);
    }
    let servers: Vec<DnsUpstream> = dns_conf
        .default_dns
        .iter()
        .flat_map(|item| item.split(','))
        .filter_map(DnsUpstream::parse)
        .collect();
    DnsUpstreamGroup::new(servers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_builtin_16_entries_and_literal_ip_short_circuit() {
        // Matches list count and exact order
        assert_eq!(DEFAULT_BUILTIN_DNS_SERVERS.len(), 16);
        assert_eq!(DEFAULT_BUILTIN_DNS_SERVERS[0], "local");
        assert_eq!(DEFAULT_BUILTIN_DNS_SERVERS[1], "https://8.8.8.8/dns-query");
        assert_eq!(DEFAULT_BUILTIN_DNS_SERVERS[4], "tcp-tls://8.8.8.8:853");
        assert_eq!(DEFAULT_BUILTIN_DNS_SERVERS[7], "tcp://8.8.8.8:53");
        assert_eq!(DEFAULT_BUILTIN_DNS_SERVERS[10], "8.8.8.8:53");
        assert_eq!(DEFAULT_BUILTIN_DNS_SERVERS[13], "2001:4860:4860::8888");
        assert_eq!(DEFAULT_BUILTIN_DNS_SERVERS[15], "2400:3200:baba::1");
        assert_eq!(DEFAULT_DNS_RESOLVER.upstreams().servers().len(), 16);

        // Step 1 of: literal IP returns directly without upstream resolution
        assert_eq!(
            resolve_default("1.2.3.4").await.unwrap(),
            vec!["1.2.3.4".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            resolve_default("2001:4860:4860::8888").await.unwrap(),
            vec!["2001:4860:4860::8888".parse::<IpAddr>().unwrap()]
        );

        // Verify ReqwestDefaultDnsResolver implements reqwest::dns::Resolve and yields SocketAddr(ip, 0)
        use reqwest::dns::Resolve;
        let resolver = ReqwestDefaultDnsResolver;
        let name: reqwest::dns::Name = "localhost".parse().unwrap();
        let resolved: Vec<SocketAddr> = resolver.resolve(name).await.unwrap().collect();
        assert!(!resolved.is_empty());
        assert!(resolved.iter().all(|sa| sa.ip().is_loopback() && sa.port() == 0));

        // Verify global fallback registration wires into soga_common::http cleanly
        register_global_dns_fallback();
        let fallback_ips = soga_common::http::resolve_host_with_fallback("127.0.0.1")
            .await
            .unwrap();
        assert_eq!(fallback_ips, vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
    }
}
