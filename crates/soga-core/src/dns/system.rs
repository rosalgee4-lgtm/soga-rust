use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use hashbrown::HashMap;
use parking_lot::RwLock;
use soga_config::DnsStrategy;
use soga_proxy::canonical_ip;

/// System / local DNS resolver.
///
/// Resolution order:
/// 1. IPv4 / IPv6 literal passthrough
/// 2. RFC 6761 `localhost` / `*.localhost` built-in short-circuit (`127.0.0.1` / `::1`)
/// 3. Parsed `/etc/hosts` static table
/// 4. OS `tokio::net::lookup_host` (`/etc/resolv.conf` / system NSS)
#[derive(Debug)]
pub struct SystemResolver {
    hosts: RwLock<HashMap<String, Vec<IpAddr>>>,
    resolv_nameservers: RwLock<Vec<SocketAddr>>,
}

impl Default for SystemResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemResolver {
    pub fn new() -> Self {
        let hosts_map = std::fs::read_to_string("/etc/hosts")
            .map(|s| parse_etc_hosts(&s))
            .unwrap_or_default();
        let ns_list = std::fs::read_to_string("/etc/resolv.conf")
            .map(|s| parse_resolv_conf(&s))
            .unwrap_or_default();

        Self {
            hosts: RwLock::new(hosts_map),
            resolv_nameservers: RwLock::new(ns_list),
        }
    }

    pub fn from_custom_files(hosts_content: &str, resolv_content: &str) -> Self {
        Self {
            hosts: RwLock::new(parse_etc_hosts(hosts_content)),
            resolv_nameservers: RwLock::new(parse_resolv_conf(resolv_content)),
        }
    }

    pub fn reload_system_files(&self) {
        if let Ok(s) = std::fs::read_to_string("/etc/hosts") {
            *self.hosts.write() = parse_etc_hosts(&s);
        }
        if let Ok(s) = std::fs::read_to_string("/etc/resolv.conf") {
            *self.resolv_nameservers.write() = parse_resolv_conf(&s);
        }
    }

    pub fn resolv_nameservers(&self) -> Vec<SocketAddr> {
        self.resolv_nameservers.read().clone()
    }

    /// Resolves `host` via the local system stack and orders/filters IPs according to `strategy`.
    pub async fn resolve(&self, host: &str, strategy: DnsStrategy) -> Result<Vec<IpAddr>> {
        let normalized = normalize_query_host(host);
        if normalized.is_empty() {
            bail!("empty domain name");
        }

        // 1. Literal IP short-circuit
        if let Ok(ip) = IpAddr::from_str(&normalized) {
            let ip = canonical_ip(ip);
            let filtered = apply_ip_strategy(vec![ip], strategy);
            if filtered.is_empty() {
                bail!("IP literal {ip} incompatible with DNS strategy {strategy}");
            }
            return Ok(filtered);
        }

        // 2. RFC 6761 `localhost` & `*.localhost` built-in short-circuit
        if normalized == "localhost" || normalized.ends_with(".localhost") {
            let local_ips = vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ];
            return Ok(apply_ip_strategy(local_ips, strategy));
        }

        // 3. `/etc/hosts` static table lookup
        if let Some(static_ips) = self.hosts.read().get(&normalized).cloned() {
            let ordered = apply_ip_strategy(static_ips, strategy);
            if !ordered.is_empty() {
                return Ok(ordered);
            }
        }

        // 4. OS async `getaddrinfo` (`tokio::net::lookup_host`)
        let addrs: Vec<IpAddr> = tokio::net::lookup_host((normalized.as_str(), 0))
            .await
            .with_context(|| format!("system DNS lookup failed for '{normalized}'"))?
            .map(|sa| canonical_ip(sa.ip()))
            .collect();

        let ordered = apply_ip_strategy(dedup_ips_preserve_order(addrs), strategy);
        if ordered.is_empty() {
            bail!(
                "no IP addresses resolved for '{}' under strategy {}",
                normalized,
                strategy
            );
        }
        Ok(ordered)
    }
}

pub fn normalize_query_host(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub fn dedup_ips_preserve_order(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    let mut out = Vec::with_capacity(ips.len());
    for ip in ips {
        let c = canonical_ip(ip);
        if !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

pub fn apply_ip_strategy(ips: Vec<IpAddr>, strategy: DnsStrategy) -> Vec<IpAddr> {
    let deduped = dedup_ips_preserve_order(ips);
    match strategy {
        DnsStrategy::Ipv4Only => deduped.into_iter().filter(IpAddr::is_ipv4).collect(),
        DnsStrategy::Ipv6Only => deduped.into_iter().filter(IpAddr::is_ipv6).collect(),
        DnsStrategy::Ipv4First => {
            let (mut v4, v6): (Vec<_>, Vec<_>) = deduped.into_iter().partition(IpAddr::is_ipv4);
            v4.extend(v6);
            v4
        }
        DnsStrategy::Ipv6First => {
            let (mut v6, v4): (Vec<_>, Vec<_>) = deduped.into_iter().partition(IpAddr::is_ipv6);
            v6.extend(v4);
            v6
        }
    }
}

/// Parses `/etc/hosts` text into a `lowercase_hostname -> Vec<IpAddr>` lookup table.
pub fn parse_etc_hosts(content: &str) -> HashMap<String, Vec<IpAddr>> {
    let mut map: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let Some(ip_str) = tokens.next() else {
            continue;
        };
        // Strip IPv6 zone index (`fe80::1%lo0`) if present
        let ip_clean = ip_str.split('%').next().unwrap_or(ip_str);
        let Ok(ip) = IpAddr::from_str(ip_clean) else {
            continue;
        };
        let ip = canonical_ip(ip);
        for alias in tokens {
            let host = normalize_query_host(alias);
            if !host.is_empty() {
                let entry = map.entry(host).or_default();
                if !entry.contains(&ip) {
                    entry.push(ip);
                }
            }
        }
    }
    map
}

/// Parses `/etc/resolv.confnameserver <ip>` lines into `SocketAddr`s on port `53`.
pub fn parse_resolv_conf(content: &str) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        if let (Some(kw), Some(addr_tok)) = (parts.next(), parts.next())
            && kw.eq_ignore_ascii_case("nameserver")
        {
            let clean = addr_tok.split('%').next().unwrap_or(addr_tok);
            if let Ok(ip) = IpAddr::from_str(clean) {
                let sa = SocketAddr::new(canonical_ip(ip), 53);
                if !servers.contains(&sa) {
                    servers.push(sa);
                }
            }
        }
    }
    servers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_system_resolver_localhost_rfc6761_and_etc_hosts() {
        let hosts = "
            # custom hosts
            10.10.20.30   corp.internal api.corp.internal
            2001:db8::88  corp.internal
        ";
        let resolv = "
            nameserver 1.1.1.1
            nameserver 2606:4700:4700::1111
        ";
        let sys = SystemResolver::from_custom_files(hosts, resolv);
        assert_eq!(sys.resolv_nameservers().len(), 2);

        // RFC 6761 localhost + *.localhost
        let loc_v4 = sys.resolve("sub.localhost.", DnsStrategy::Ipv4Only).await.unwrap();
        assert_eq!(loc_v4, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let loc_v6_first = sys.resolve("LOCALHOST", DnsStrategy::Ipv6First).await.unwrap();
        assert_eq!(
            loc_v6_first,
            vec![
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            ]
        );

        // /etc/hosts dual-stack ordering
        let corp_v6 = sys
            .resolve("corp.internal", DnsStrategy::Ipv6First)
            .await
            .unwrap();
        assert_eq!(
            corp_v6,
            vec![
                "2001:db8::88".parse::<IpAddr>().unwrap(),
                "10.10.20.30".parse::<IpAddr>().unwrap(),
            ]
        );
    }
}
