use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use anyhow::{Result, bail};
use serde::{Deserialize, Deserializer, Serialize};
use soga_config::DnsStrategy;
use soga_proxy::canonical_ip;

fn default_true() -> bool {
    true
}

fn default_direct() -> String {
    "direct".to_string()
}

fn default_ipv4_first() -> String {
    "ipv4_first".to_string()
}

fn default_none() -> String {
    "none".to_string()
}

fn default_tcp() -> String {
    "tcp".to_string()
}

fn default_slash() -> String {
    "/".to_string()
}

fn default_auto() -> String {
    "auto".to_string()
}

/// Top-level `routes.toml` document.
///
/// Supports both inline `[[routes.outs]]` / `[[routes.Outs]]` definitions and reusable top-level `[[outs]]` + `default_out`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoutesConfig {
    #[serde(default = "default_true")]
    pub enable: bool,
    #[serde(default)]
    pub default_out: String,
    #[serde(default, alias = "Outs")]
    pub outs: Vec<RawOut>,
    #[serde(default, alias = "Routes")]
    pub routes: Vec<RawRoute>,
}

impl Default for RoutesConfig {
    fn default() -> Self {
        Self {
            enable: true,
            default_out: String::new(),
            outs: Vec::new(),
            routes: Vec::new(),
        }
    }
}

/// Reference to an outbound inside `[[routes]]`: either an inline `[[routes.outs]]` table
/// or the `name` string of a top-level `[[outs]]` definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RouteOutEntry {
    Named(String),
    Inline(Box<RawOut>),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawRoute {
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub balance: String,
    #[serde(default)]
    pub health_check: Option<bool>,
    #[serde(default)]
    pub out: Option<String>,
    #[serde(default, alias = "Outs")]
    pub outs: Vec<RouteOutEntry>,
}

/// Normalized local source IP binding and resolution strategy ( at `..`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedListenConfig {
    pub listen_ipv4: Option<Ipv4Addr>,
    pub listen_ipv6: Option<Ipv6Addr>,
    pub ipv6_first: bool,
    /// Ordered local bind IPs (`[V6, V4]` when dual-stack + `ipv6_first`, else `[V4, V6]` or single-stack `[V4]` / `[V6]`).
    pub configured_ips: Vec<IpAddr>,
    /// Effective DNS family strategy (single-stack `Ipv4Only` / `Ipv6Only` when only one family is configured,
    /// otherwise `Ipv4First` / `Ipv6First` per `listen_strategy`).
    pub dns_strategy: DnsStrategy,
}

/// Complete 33-field outbound node definition (`RawOut`, `..`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawOut {
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type", default = "default_direct")]
    pub out_type: String,
    #[serde(default)]
    pub server: String,
    #[serde(default, deserialize_with = "de_port_spec")]
    pub port: PortField,

    // Local source IP binding & dual-stack resolution preference
    #[serde(default, deserialize_with = "de_opt_checked_ip")]
    pub listen: Option<IpAddr>,
    #[serde(default, deserialize_with = "de_opt_ipv4")]
    pub listen_ipv4: Option<Ipv4Addr>,
    #[serde(default, deserialize_with = "de_opt_ipv6")]
    pub listen_ipv6: Option<Ipv6Addr>,
    #[serde(default = "default_ipv4_first")]
    pub listen_strategy: String,

    // Outbound HAProxy Proxy Protocol ( bool -> PPv2 `2`, also accepting `0/1/2` int; UDP PPv2)
    #[serde(default, deserialize_with = "de_tcp_proxy_protocol")]
    pub send_tcp_proxy_protocol: u8,
    #[serde(default, deserialize_with = "de_bool_or_int")]
    pub send_udp_proxy_protocol: bool,

    // Authentication & encryption
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub alter_id: u16,
    #[serde(default)]
    pub cipher: String,
    #[serde(default)]
    pub authenticated_length: bool,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,

    // VLESS extensions
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub xudp: bool,
    #[serde(default = "default_none")]
    pub encryption: String,

    // Stream transport layer
    #[serde(default = "default_tcp")]
    pub network: String,
    #[serde(default = "default_slash")]
    pub ws_path: String,
    #[serde(default)]
    pub service_name: String,
    #[serde(default = "default_auto")]
    pub xhttp_mode: String,

    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub skip_cert_verify: bool,
    #[serde(default)]
    pub reality_public_key: String,
    #[serde(default)]
    pub short_id: String,

    // Obfuscation, SSR plugins, UoT, and Hysteria2 Brutal bandwidth
    #[serde(default)]
    pub obfs: String,
    #[serde(default)]
    pub obfs_param: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub protocol_param: String,
    #[serde(default)]
    pub udp_over_tcp: bool,
    #[serde(default)]
    pub up_mbps: u64,
    #[serde(default)]
    pub down_mbps: u64,
}

impl Default for RawOut {
    fn default() -> Self {
        Self {
            name: String::new(),
            out_type: default_direct(),
            server: String::new(),
            port: PortField::Single(0),
            listen: None,
            listen_ipv4: None,
            listen_ipv6: None,
            listen_strategy: default_ipv4_first(),
            send_tcp_proxy_protocol: 0,
            send_udp_proxy_protocol: false,
            uuid: String::new(),
            alter_id: 0,
            cipher: String::new(),
            authenticated_length: false,
            username: String::new(),
            password: String::new(),
            flow: String::new(),
            xudp: false,
            encryption: default_none(),
            network: default_tcp(),
            ws_path: default_slash(),
            service_name: String::new(),
            xhttp_mode: default_auto(),
            tls: false,
            sni: String::new(),
            skip_cert_verify: false,
            reality_public_key: String::new(),
            short_id: String::new(),
            obfs: String::new(),
            obfs_param: String::new(),
            protocol: String::new(),
            protocol_param: String::new(),
            udp_over_tcp: false,
            up_mbps: 0,
            down_mbps: 0,
        }
    }
}

impl RawOut {
    /// Normalizes `listen`, `listen_ipv4`, `listen_ipv6`, and `listen_strategy` ( at `..`).
    pub fn resolve_listen_config(&self) -> Result<ResolvedListenConfig> {
        let strat_trimmed = self.listen_strategy.trim();
        let (ipv6_first, explicit_only_strategy) = match strat_trimmed.to_ascii_lowercase().as_str() {
            "" | "ipv4_first" => (false, None),
            "ipv6_first" => (true, None),
            "ipv4_only" => (false, Some(DnsStrategy::Ipv4Only)),
            "ipv6_only" => (true, Some(DnsStrategy::Ipv6Only)),
            _ => bail!("unknown listen_strategy: {strat_trimmed}"),
        };

        let mut v4 = self.listen_ipv4;
        let mut v6 = self.listen_ipv6;
        if let Some(ip) = self.listen {
            match canonical_ip(ip) {
                IpAddr::V4(ip4) => {
                    if v4.is_none() {
                        v4 = Some(ip4);
                    }
                }
                IpAddr::V6(ip6) => {
                    if v6.is_none() {
                        v6 = Some(ip6);
                    }
                }
            }
        }

        let configured_ips = match (v4, v6) {
            (Some(ip4), Some(ip6)) if ipv6_first => vec![IpAddr::V6(ip6), IpAddr::V4(ip4)],
            (Some(ip4), Some(ip6)) => vec![IpAddr::V4(ip4), IpAddr::V6(ip6)],
            (Some(ip4), None) => vec![IpAddr::V4(ip4)],
            (None, Some(ip6)) => vec![IpAddr::V6(ip6)],
            (None, None) => Vec::new(),
        };

        // When only one family is configured, do not block behind `listen_strategy` — dial that family directly
        // (`..` &).
        let dns_strategy = match (v4, v6) {
            (Some(_), None) => DnsStrategy::Ipv4Only,
            (None, Some(_)) => DnsStrategy::Ipv6Only,
            _ => explicit_only_strategy.unwrap_or(if ipv6_first {
                DnsStrategy::Ipv6First
            } else {
                DnsStrategy::Ipv4First
            }),
        };

        Ok(ResolvedListenConfig {
            listen_ipv4: v4,
            listen_ipv6: v6,
            ipv6_first,
            configured_ips,
            dns_strategy,
        })
    }
}

/// Supports both numeric `port = 443` and Mieru multi-port range `port = "2012-2022"`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum PortField {
    Single(u16),
    RangeSpec(String),
}

impl Default for PortField {
    fn default() -> Self {
        Self::Single(0)
    }
}

impl PortField {
    pub fn primary_port(&self) -> u16 {
        match self {
            Self::Single(p) => *p,
            Self::RangeSpec(s) => s
                .split([',', '-', ';'])
                .next()
                .and_then(|tok| tok.trim().parse::<u16>().ok())
                .unwrap_or(0),
        }
    }

    pub fn spec_string(&self) -> String {
        match self {
            Self::Single(p) => p.to_string(),
            Self::RangeSpec(s) => s.clone(),
        }
    }
}

fn de_port_spec<'de, D>(deserializer: D) -> std::result::Result<PortField, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Repr {
        Num(i64),
        Str(String),
    }
    match Repr::deserialize(deserializer)? {
        Repr::Num(n) => {
            if !(0..=65535).contains(&n) {
                return Err(serde::de::Error::custom(format!("invalid port: {n}")));
            }
            Ok(PortField::Single(n as u16))
        }
        Repr::Str(s) => {
            let t = s.trim();
            if t.is_empty() {
                Ok(PortField::Single(0))
            } else if let Ok(p) = t.parse::<u16>() {
                Ok(PortField::Single(p))
            } else {
                Ok(PortField::RangeSpec(t.to_string()))
            }
        }
    }
}

fn de_opt_checked_ip<'de, D>(deserializer: D) -> std::result::Result<Option<IpAddr>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    let Some(raw) = opt else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    IpAddr::from_str(trimmed)
        .map(|ip| Some(canonical_ip(ip)))
        .map_err(|_| serde::de::Error::custom(format!("listen is not ip: {trimmed}")))
}

fn de_opt_ipv4<'de, D>(deserializer: D) -> std::result::Result<Option<Ipv4Addr>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    let Some(raw) = opt else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Ok(ip) = IpAddr::from_str(trimmed)
        && let IpAddr::V4(v4) = canonical_ip(ip)
    {
        return Ok(Some(v4));
    }
    Err(serde::de::Error::custom(format!(
        "listen_ipv4 is not ipv4: {trimmed}"
    )))
}

fn de_opt_ipv6<'de, D>(deserializer: D) -> std::result::Result<Option<Ipv6Addr>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    let Some(raw) = opt else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Ok(IpAddr::V6(v6)) = IpAddr::from_str(trimmed)
        && matches!(canonical_ip(IpAddr::V6(v6)), IpAddr::V6(_))
    {
        return Ok(Some(v6));
    }
    Err(serde::de::Error::custom(format!(
        "listen_ipv6 is not ipv6: {trimmed}"
    )))
}

fn de_tcp_proxy_protocol<'de, D>(deserializer: D) -> std::result::Result<u8, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Repr {
        Bool(bool),
        Int(i64),
    }
    match Repr::deserialize(deserializer)? {
        // `soga` ( -> ->) deserializes `bool` and sends PPv2 (`2`) when `true`.
        Repr::Bool(false) => Ok(0),
        Repr::Bool(true) => Ok(2),
        Repr::Int(n @ 0..=2) => Ok(n as u8),
        Repr::Int(other) => Err(serde::de::Error::custom(format!(
            "invalid send_tcp_proxy_protocol version: {other} (expected false/true or 0/1/2)"
        ))),
    }
}

fn de_bool_or_int<'de, D>(deserializer: D) -> std::result::Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Repr {
        Bool(bool),
        Int(i64),
    }
    match Repr::deserialize(deserializer)? {
        Repr::Bool(b) => Ok(b),
        Repr::Int(i) => Ok(i != 0),
    }
}

/// Canonical outbound protocol enumeration ( `0..=11` + `block`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutboundKind {
    Direct,
    Block,
    Vmess,
    Vless,
    Trojan,
    AnyTls,
    Hysteria2,
    Mieru,
    Shadowsocks,
    Ssr,
    Socks5,
    Http,
    Redirect,
}

impl OutboundKind {
    pub fn from_type_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "direct" | "freedom" => Ok(Self::Direct),
            "block" | "blackhole" | "reject" => Ok(Self::Block),
            "vmess" | "v2ray" => Ok(Self::Vmess),
            "vless" => Ok(Self::Vless),
            "trojan" => Ok(Self::Trojan),
            "anytls" => Ok(Self::AnyTls),
            "hysteria2" | "hysteria" | "hy2" => Ok(Self::Hysteria2),
            "mieru" => Ok(Self::Mieru),
            "ss" | "shadowsocks" => Ok(Self::Shadowsocks),
            "ssr" | "shadowsocksr" => Ok(Self::Ssr),
            "socks" | "socks5" => Ok(Self::Socks5),
            "http" | "https" => Ok(Self::Http),
            "redirect" => Ok(Self::Redirect),
            other => bail!("unsupported outbound type '{other}'"),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Block => "block",
            Self::Vmess => "vmess",
            Self::Vless => "vless",
            Self::Trojan => "trojan",
            Self::AnyTls => "anytls",
            Self::Hysteria2 => "hysteria2",
            Self::Mieru => "mieru",
            Self::Shadowsocks => "ss",
            Self::Ssr => "ssr",
            Self::Socks5 => "socks",
            Self::Http => "http",
            Self::Redirect => "redirect",
        }
    }

    #[inline]
    pub const fn supports_udp(self) -> bool {
        !matches!(self, Self::Http)
    }

    #[inline]
    pub const fn is_remote_proxy(self) -> bool {
        !matches!(self, Self::Direct | Self::Block | Self::Redirect)
    }
}

/// Recursively lowercases all TOML table keys at every nesting depth (+).
fn lowercase_toml_keys(val: &mut toml::Value) {
    match val {
        toml::Value::Table(tbl) => {
            let old = std::mem::take(tbl);
            for (k, mut v) in old {
                lowercase_toml_keys(&mut v);
                tbl.insert(k.to_ascii_lowercase(), v);
            }
        }
        toml::Value::Array(arr) => {
            for item in arr {
                lowercase_toml_keys(item);
            }
        }
        _ => {}
    }
}

/// Parses `routes.toml` bytes into a validated [`RoutesConfig`].
pub fn parse_routes_toml(bytes: &[u8]) -> Result<RoutesConfig> {
    let text = std::str::from_utf8(bytes)?.trim();
    if text.is_empty() {
        return Ok(RoutesConfig::default());
    }
    let mut val: toml::Value = toml::from_str(text)?;
    lowercase_toml_keys(&mut val);
    let parsed: RoutesConfig = val.try_into()?;
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_routes_toml_uppercase_outs_skip_cert_verify_and_bool_tcp_pp() {
        // 1. Official documented format (`[[routes]]` + `[[routes.Outs]]`, `skip_cert_verify`, bool `send_tcp_proxy_protocol`)
        let doc = br#"
enable = true

[[routes]]
rules = ["node_id:1, 2, 3"]
  [[routes.Outs]]
  type = "trojan"
  server = "trojan.example.com"
  port = 443
  password = "secret"
  skip_cert_verify = true
  send_tcp_proxy_protocol = true
  send_udp_proxy_protocol = false

[[routes]]
protocol = "tcp,udp"
  [[routes.Outs]]
  type = "direct"
  send_tcp_proxy_protocol = false
"#;
        let cfg = parse_routes_toml(doc).unwrap();
        assert!(cfg.enable);
        assert_eq!(cfg.routes.len(), 2);
        assert_eq!(cfg.routes[0].outs.len(), 1);
        let RouteOutEntry::Inline(ref out0) = cfg.routes[0].outs[0] else {
            panic!("expected inline RawOut");
        };
        assert_eq!(out0.out_type, "trojan");
        assert!(out0.skip_cert_verify);
        assert_eq!(out0.send_tcp_proxy_protocol, 2);
        assert!(!out0.send_udp_proxy_protocol);

        let RouteOutEntry::Inline(ref out1) = cfg.routes[1].outs[0] else {
            panic!("expected inline RawOut");
        };
        assert_eq!(out1.send_tcp_proxy_protocol, 0);

        // 2. Recursive case-insensitive TOML key lowercasing ( +)
        let doc_upper = br#"
Enable = true

[[Routes]]
Rules = ["node_id:10"]
  [[Routes.Outs]]
  Type = "anytls"
  Server = "anytls.example.com"
  Port = 8443
  Password = "pw"
  Skip_Cert_Verify = true
  Send_Tcp_Proxy_Protocol = true
"#;
        let cfg_upper = parse_routes_toml(doc_upper).unwrap();
        assert!(cfg_upper.enable);
        assert_eq!(cfg_upper.routes.len(), 1);
        let RouteOutEntry::Inline(ref out_upper) = cfg_upper.routes[0].outs[0] else {
            panic!("expected inline RawOut");
        };
        assert_eq!(out_upper.out_type, "anytls");
        assert!(out_upper.skip_cert_verify);
        assert_eq!(out_upper.send_tcp_proxy_protocol, 2);

        // 3. Integer `0 / 1 / 2` remains supported for backward compatibility
        let doc_int = br#"
[[routes]]
rules = ["*"]
  [[routes.Outs]]
  type = "direct"
  send_tcp_proxy_protocol = 1
"#;
        let cfg_int = parse_routes_toml(doc_int).unwrap();
        let RouteOutEntry::Inline(ref out_int) = cfg_int.routes[0].outs[0] else {
            panic!("expected inline RawOut");
        };
        assert_eq!(out_int.send_tcp_proxy_protocol, 1);
    }

    #[test]
    fn test_resolve_listen_config_autofill_override_and_single_stack() {
        // 1. `listen` IPv4 auto-fills `listen_ipv4` and forces single-stack `Ipv4Only` even if `listen_strategy = "ipv6_first"`
        let r_v4 = RawOut {
            listen: Some("198.51.100.5".parse().unwrap()),
            listen_strategy: "ipv6_first".to_string(),
            ..RawOut::default()
        };
        let c_v4 = r_v4.resolve_listen_config().unwrap();
        assert_eq!(c_v4.listen_ipv4, Some(Ipv4Addr::new(198, 51, 100, 5)));
        assert_eq!(c_v4.listen_ipv6, None);
        assert_eq!(
            c_v4.configured_ips,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5))]
        );
        assert_eq!(c_v4.dns_strategy, DnsStrategy::Ipv4Only);

        // 2. `listen` IPv6 auto-fills `listen_ipv6` and forces single-stack `Ipv6Only` even if `listen_strategy = "ipv4_first"`
        let r_v6 = RawOut {
            listen: Some("2001:db8::9".parse().unwrap()),
            listen_strategy: "ipv4_first".to_string(),
            ..RawOut::default()
        };
        let c_v6 = r_v6.resolve_listen_config().unwrap();
        assert_eq!(c_v6.listen_ipv4, None);
        assert_eq!(c_v6.listen_ipv6, Some("2001:db8::9".parse().unwrap()));
        assert_eq!(
            c_v6.configured_ips,
            vec![IpAddr::V6("2001:db8::9".parse().unwrap())]
        );
        assert_eq!(c_v6.dns_strategy, DnsStrategy::Ipv6Only);

        // 3. Explicit `listen_ipv4` takes precedence over `listen` of same family
        let r_override = RawOut {
            listen: Some("198.51.100.1".parse().unwrap()),
            listen_ipv4: Some(Ipv4Addr::new(198, 51, 100, 2)),
            listen_ipv6: Some("2001:db8::2".parse().unwrap()),
            listen_strategy: "ipv6_first".to_string(),
            ..RawOut::default()
        };
        let c_override = r_override.resolve_listen_config().unwrap();
        assert_eq!(c_override.listen_ipv4, Some(Ipv4Addr::new(198, 51, 100, 2)));
        assert_eq!(
            c_override.configured_ips,
            vec![
                IpAddr::V6("2001:db8::2".parse().unwrap()),
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            ]
        );
        assert_eq!(c_override.dns_strategy, DnsStrategy::Ipv6First);

        // 4. Invalid `listen_strategy` rejected
        let r_bad = RawOut {
            listen_strategy: "bogus_strategy".to_string(),
            ..RawOut::default()
        };
        assert!(r_bad.resolve_listen_config().is_err());
    }
}
