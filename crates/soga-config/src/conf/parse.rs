use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use anyhow::{Result, bail};
use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use tracing::warn;

use super::Conf;
use super::access_log::AccessLogConf;
use super::log::LogConf;
use super::panel::PanelConf;
use super::raw::{
    DEFAULT_BLOCK_LIST_PATH, DEFAULT_DNS_CONFIG_PATH, DEFAULT_ROUTES_PATH,
    DEFAULT_WHITE_LIST_PATH, RawConf, parse_i64_or_zero, split_comma_trimmed,
};
use super::redis_ip_limit::RedisIpLimitConf;
use super::redis_speed_limit::RedisSpeedLimitConf;
use super::redis_tcp_limit::RedisTcpLimitConf;

/// MiB-based Mbps to bytes/sec conversion used by `soga-core` (`1024 * 1024 / 8 = 131_072`).
pub const BYTES_PER_SEC_PER_MBPS: f64 = 131_072.0;

/// Convert a rate in Mbps to bytes/second (`0` for non-positive or `NaN` values).
pub fn mbps_to_bytes_per_sec(mbps: f64) -> u64 {
    if !mbps.is_finite() || mbps <= 0.0 {
        0
    } else {
        (mbps * BYTES_PER_SEC_PER_MBPS) as u64
    }
}

/// Convert a traffic threshold in KiB (`KB` in `soga.conf`) to bytes (`0` for non-positive or `NaN` values).
pub fn kb_to_bytes(kb: f64) -> u64 {
    if !kb.is_finite() || kb <= 0.0 {
        0
    } else {
        (kb * 1024.0) as u64
    }
}

fn is_ascii_true(opt: Option<&str>) -> bool {
    opt.is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
}

/// Apply all 11 deprecated configuration key migrations in-place (`conf/parse.rs:75..116`).
pub fn migrate_deprecated_keys(raw: &mut RawConf) {
    // 1. webapi_mukey -> webapi_key
    if let Some(mukey) = raw.get_explicit_non_empty("webapi_mukey").map(str::to_owned) {
        warn!("'webapi_mukey' is deprecated, please use 'webapi_key'");
        if raw.get_explicit_non_empty("webapi_key").is_none() {
            raw.set_standard("webapi_key", mukey);
        }
    }

    // 2. v2ray_fallback_addr -> vmess_fallback_addr
    if raw.get_explicit_non_empty("vmess_fallback_addr").is_none()
        && let Some(addr) = raw
            .get_explicit_non_empty("v2ray_fallback_addr")
            .map(str::to_owned)
    {
        raw.set_standard("vmess_fallback_addr", addr);
    }

    // 3. v2ray_fallback_port -> vmess_fallback_port
    let vmess_port_positive = raw
        .get_explicit_non_empty("vmess_fallback_port")
        .map(parse_i64_or_zero)
        .is_some_and(|p| p > 0);
    if !vmess_port_positive
        && let Some(port) = raw
            .get_explicit_non_empty("v2ray_fallback_port")
            .map(str::to_owned)
        && port != "0"
    {
        raw.set_standard("vmess_fallback_port", port);
    }

    // 4. v2ray_reduce_memory == "true" -> unconditionally overwrite vmess_reduce_memory = "true"
    if is_ascii_true(raw.get_explicit_non_empty("v2ray_reduce_memory")) {
        raw.set_standard("vmess_reduce_memory", "true".to_string());
    }

    // 5. force_vmess_aead == "true" -> unconditionally overwrite vmess_auth_mode = "aead"
    if is_ascii_true(raw.get_explicit_non_empty("force_vmess_aead")) {
        warn!("force_vmess_aead is deprecated, please use vmess_auth_mode=aead instead");
        raw.set_standard("vmess_auth_mode", "aead".to_string());
    }

    // 6..11. redis_enable + (redis_addr, redis_password, redis_db, redis_tls, conn_limit_expiry)
    //        -> redis_ip_limit_* (guarded solely by `redis_ip_limit_enable == "true"`)
    if is_ascii_true(raw.get_explicit_non_empty("redis_enable")) {
        if is_ascii_true(raw.get_explicit_non_empty("redis_ip_limit_enable")) {
            warn!(
                "redis_enable and related keys are deprecated and ignored, redis_ip_limit_* is in effect"
            );
        } else {
            warn!("redis_enable and related keys are deprecated, converted to redis_ip_limit_*");
            raw.set_standard("redis_ip_limit_enable", "true".to_string());
            const REDIS_KEY_PAIRS: [(&str, &str); 5] = [
                ("redis_addr", "redis_ip_limit_addr"),
                ("redis_password", "redis_ip_limit_password"),
                ("redis_db", "redis_ip_limit_db"),
                ("redis_tls", "redis_ip_limit_tls"),
                ("conn_limit_expiry", "redis_ip_limit_expiry"),
            ];
            for (old_key, new_key) in REDIS_KEY_PAIRS {
                let val = raw.get(old_key).to_string();
                raw.set_standard(new_key, val);
            }
        }
    }
}

/// SogaPanel remote control-plane telemetry configuration (`soga_panel_url`, `soga_panel_key`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SogaPanelConf {
    pub url: String,
    pub key: String,
}

impl SogaPanelConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        Self {
            url: raw.get("soga_panel_url").to_string(),
            key: raw.get("soga_panel_key").to_string(),
        }
    }

    /// Activated only when both `soga_panel_url` and `soga_panel_key` are non-empty.
    pub fn is_enabled(&self) -> bool {
        !self.url.is_empty() && !self.key.is_empty()
    }

    /// Base URL without trailing `'/'`.
    pub fn base_url(&self) -> &str {
        self.url.trim_end_matches('/')
    }
}

/// Local rule file paths (`-b`/`-w`/`-d`/`-r`) and remote rule subscription URLs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePathsConf {
    pub block_list_file: String,
    pub white_list_file: String,
    pub dns_config_file: String,
    pub routes_file: String,
    pub block_list_url: String,
    pub white_list_url: String,
    pub dns_config_url: String,
    pub routes_url: String,
}

impl Default for RulePathsConf {
    fn default() -> Self {
        Self {
            block_list_file: DEFAULT_BLOCK_LIST_PATH.to_string(),
            white_list_file: DEFAULT_WHITE_LIST_PATH.to_string(),
            dns_config_file: DEFAULT_DNS_CONFIG_PATH.to_string(),
            routes_file: DEFAULT_ROUTES_PATH.to_string(),
            block_list_url: String::new(),
            white_list_url: String::new(),
            dns_config_url: String::new(),
            routes_url: String::new(),
        }
    }
}

impl RulePathsConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        Self {
            block_list_file: DEFAULT_BLOCK_LIST_PATH.to_string(),
            white_list_file: DEFAULT_WHITE_LIST_PATH.to_string(),
            dns_config_file: DEFAULT_DNS_CONFIG_PATH.to_string(),
            routes_file: DEFAULT_ROUTES_PATH.to_string(),
            block_list_url: raw.get("block_list_url").to_string(),
            white_list_url: raw.get("white_list_url").to_string(),
            dns_config_url: raw.get("dns_config_url").to_string(),
            routes_url: raw.get("routes_url").to_string(),
        }
    }
}

/// Dual-stack IP family preference for DNS resolution (`dns_strategy`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsStrategy {
    #[default]
    Ipv4First = 0,
    Ipv4Only = 1,
    Ipv6First = 2,
    Ipv6Only = 3,
}

impl DnsStrategy {
    /// Parse `dns_strategy`, falling back to [`DnsStrategy::Ipv4First`] for unknown values.
    pub fn from_loose_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "ipv4_only" => Self::Ipv4Only,
            "ipv6_first" => Self::Ipv6First,
            "ipv6_only" => Self::Ipv6Only,
            _ => Self::Ipv4First,
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Ipv4First => "ipv4_first",
            Self::Ipv4Only => "ipv4_only",
            Self::Ipv6First => "ipv6_first",
            Self::Ipv6Only => "ipv6_only",
        }
    }
}

impl fmt::Display for DnsStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Global upstream DNS resolver settings (`default_dns`, `dns_cache_time`, `dns_strategy`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsGlobalConf {
    pub default_dns: Vec<String>,
    /// Cache TTL in minutes (`<= 0` falls back to `10`).
    pub dns_cache_time: i64,
    pub dns_strategy: DnsStrategy,
}

impl Default for DnsGlobalConf {
    fn default() -> Self {
        Self {
            default_dns: Vec::new(),
            dns_cache_time: 10,
            dns_strategy: DnsStrategy::Ipv4First,
        }
    }
}

impl DnsGlobalConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        let raw_cache = raw.get_i64("dns_cache_time");
        let dns_cache_time = if raw_cache > 0 { raw_cache } else { 10 };
        let default_dns = raw.get_list("default_dns");
        let dns_strategy = DnsStrategy::from_loose_str(raw.get("dns_strategy"));
        Self {
            default_dns,
            dns_cache_time,
            dns_strategy,
        }
    }
}

/// GeoIP / GeoSite database auto-update configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoConf {
    pub geo_update_enable: bool,
    /// Auto-update interval in hours (`<= 0` falls back to `24`).
    pub geo_update_interval: i64,
    pub geo_site_url: String,
    pub geo_ip_url: String,
}

impl GeoConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        let raw_interval = raw.get_i64("geo_update_interval");
        let geo_update_interval = if raw_interval > 0 { raw_interval } else { 24 };
        Self {
            geo_update_enable: raw.get_bool("geo_update_enable"),
            geo_update_interval,
            geo_site_url: raw.get("geo_site_url").to_string(),
            geo_ip_url: raw.get("geo_ip_url").to_string(),
        }
    }
}

/// Source IP -> User ID authentication cache persistence settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpUserCacheConf {
    /// Cache TTL in hours (`<= 0` falls back to `24`).
    pub time: i64,
    pub save_enable: bool,
    /// Directory path guaranteed to end with `'/'` ( lines 5617..5640).
    pub save_dir: String,
}

impl Default for IpUserCacheConf {
    fn default() -> Self {
        Self {
            time: 24,
            save_enable: true,
            save_dir: "/etc/soga/".to_string(),
        }
    }
}

impl IpUserCacheConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        let raw_time = raw.get_i64("ip_user_cache_time");
        let time = if raw_time > 0 { raw_time } else { 24 };
        let mut save_dir = raw.get("ip_user_cache_save_dir").to_string();
        if !save_dir.ends_with('/') {
            save_dir.push('/');
        }
        let save_enable = raw.get_bool("ip_user_cache_save_enable");
        Self {
            time,
            save_enable,
            save_dir,
        }
    }
}

/// Inbound socket binding, timeouts, outbound source-IP binding, and HAProxy PROXY protocol flags.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenConf {
    pub listen: Vec<String>,
    pub tfo: bool,
    pub mptcp: bool,
    /// TCP idle timeout in seconds (`< 0` falls back to `120`; `0` allowed).
    pub tcp_timeout: i64,
    /// UDP NAT session idle timeout in minutes (`<= 0` falls back to `2`).
    pub udp_timeout: i64,
    pub auto_out_ip: bool,
    pub proxy_protocol: bool,
    pub udp_proxy_protocol: bool,
    pub force_proxy_protocol: bool,
}

impl Default for ListenConf {
    fn default() -> Self {
        Self {
            listen: Vec::new(),
            tfo: false,
            mptcp: false,
            tcp_timeout: 120,
            udp_timeout: 2,
            auto_out_ip: false,
            proxy_protocol: false,
            udp_proxy_protocol: false,
            force_proxy_protocol: false,
        }
    }
}

impl ListenConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        let raw_tcp = raw.get_i64("tcp_timeout");
        let tcp_timeout = if raw_tcp >= 0 { raw_tcp } else { 120 };
        let raw_udp = raw.get_i64("udp_timeout");
        let udp_timeout = if raw_udp > 0 { raw_udp } else { 2 };

        Self {
            listen: raw.get_list("listen"),
            tfo: raw.get_bool("tfo"),
            mptcp: raw.get_bool("mptcp"),
            tcp_timeout,
            udp_timeout,
            auto_out_ip: raw.get_bool("auto_out_ip"),
            proxy_protocol: raw.get_bool("proxy_protocol"),
            udp_proxy_protocol: raw.get_bool("udp_proxy_protocol"),
            force_proxy_protocol: raw.get_bool("force_proxy_protocol"),
        }
    }
}

/// ACME / manual TLS certificate provisioning and dynamic `DNS_*` provider environment credentials.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertConf {
    pub cert_mode: String,
    pub cert_domain: String,
    /// Validated ACME elliptic curve key length: `""`, `"ec-256"`, or `"ec-384"`.
    pub cert_key_length: String,
    pub cert_file: String,
    pub key_file: String,
    pub dns_provider: String,
    /// All non-empty `DNS_*` variables with the 4-byte `"DNS_"` prefix stripped (`"CF_Token"`, etc.).
    pub dns_env: HashMap<String, String>,
}

impl CertConf {
    pub fn from_raw(raw: &RawConf) -> Result<Self> {
        let cert_mode = raw.get("cert_mode").to_ascii_lowercase();
        let cert_domain = raw.get("cert_domain").to_string();
        let cert_key_length = raw.get("cert_key_length").trim().to_ascii_lowercase();
        if !matches!(cert_key_length.as_str(), "" | "ec-256" | "ec-384") {
            bail!(
                "invalid cert_key_length '{}', must be ec-256 or ec-384",
                cert_key_length
            );
        }
        let cert_file = raw.get("cert_file").to_string();
        let key_file = raw.get("key_file").to_string();
        let dns_provider = raw.get("dns_provider").to_string();
        let dns_env = raw.collect_dns_env();

        Ok(Self {
            cert_mode,
            cert_domain,
            cert_key_length,
            cert_file,
            key_file,
            dns_provider,
            dns_env,
        })
    }
}

/// Inbound TLS negotiation parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsConf {
    pub tls_alpn: Vec<String>,
    pub tls_min_version: String,
    pub tls_max_version: String,
    pub tls_prefer_server_cipher_suites: bool,
    pub tls_cipher_suites: String,
    pub force_close_ssl: bool,
}

impl Default for TlsConf {
    fn default() -> Self {
        Self {
            tls_alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            tls_min_version: String::new(),
            tls_max_version: String::new(),
            tls_prefer_server_cipher_suites: true,
            tls_cipher_suites: String::new(),
            force_close_ssl: false,
        }
    }
}

impl TlsConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        Self {
            tls_alpn: raw.get_list("tls_alpn"),
            tls_min_version: raw.get("tls_min_version").to_string(),
            tls_max_version: raw.get("tls_max_version").to_string(),
            tls_prefer_server_cipher_suites: raw.get_bool("tls_prefer_server_cipher_suites"),
            tls_cipher_suites: raw.get("tls_cipher_suites").to_string(),
            force_close_ssl: raw.get_bool("force_close_ssl"),
        }
    }
}

/// Node/user bandwidth, connection, TCP concurrency, CIDR IP aggregation, and traffic submission limits.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LimitConf {
    /// Node total bandwidth limit in Mbps (`< 0.0` or `NaN` clamped to `0.0`).
    pub node_speed_limit: f64,
    /// Per-user default bandwidth limit in Mbps (`< 0.0` or `NaN` clamped to `0.0`).
    pub user_speed_limit: f64,
    /// Per-user online IP/device limit (`< 0` clamped to `0`).
    pub user_conn_limit: i64,
    /// Per-user concurrent TCP connection limit (`< 0` clamped to `0`).
    pub user_tcp_limit: i64,
    /// IPv4 CIDR prefix length for device counting (`0..=32`; out-of-range clamped to `32`).
    pub user_ip_limit_cidr_prefix_v4: u8,
    /// IPv6 CIDR prefix length for device counting (`0..=128`; out-of-range clamped to `128`).
    pub user_ip_limit_cidr_prefix_v6: u8,
    pub submit_real_ip: bool,
    /// Minimum traffic in KB required to report alive IP (`< 0.0` clamped to `0.0`).
    pub submit_alive_ip_min_traffic: f64,
    /// Minimum traffic in KB required to report user traffic (`< 0.0` clamped to `0.0`).
    pub submit_traffic_min_traffic: f64,
}

impl Default for LimitConf {
    fn default() -> Self {
        Self {
            node_speed_limit: 0.0,
            user_speed_limit: 0.0,
            user_conn_limit: 0,
            user_tcp_limit: 0,
            user_ip_limit_cidr_prefix_v4: 32,
            user_ip_limit_cidr_prefix_v6: 128,
            submit_real_ip: false,
            submit_alive_ip_min_traffic: 0.0,
            submit_traffic_min_traffic: 0.0,
        }
    }
}

impl LimitConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        let node_speed_limit = raw.get_f64_opt("node_speed_limit").unwrap_or(0.0).max(0.0);
        let user_speed_limit = raw.get_f64_opt("user_speed_limit").unwrap_or(0.0).max(0.0);
        let user_conn_limit = raw.get_i64("user_conn_limit").max(0);
        let user_tcp_limit = raw.get_i64("user_tcp_limit").max(0);

        let raw_v4 = raw.get_i64("user_ip_limit_cidr_prefix_v4");
        let user_ip_limit_cidr_prefix_v4 = if (0..=32).contains(&raw_v4) {
            raw_v4 as u8
        } else {
            32
        };

        let raw_v6 = raw.get_i64("user_ip_limit_cidr_prefix_v6");
        let user_ip_limit_cidr_prefix_v6 = if (0..=128).contains(&raw_v6) {
            raw_v6 as u8
        } else {
            128
        };

        let submit_real_ip = raw.get_bool("submit_real_ip");
        let submit_alive_ip_min_traffic = raw
            .get_f64_opt("submit_alive_ip_min_traffic")
            .unwrap_or(0.0)
            .max(0.0);
        let submit_traffic_min_traffic = raw
            .get_f64_opt("submit_traffic_min_traffic")
            .unwrap_or(0.0)
            .max(0.0);

        Self {
            node_speed_limit,
            user_speed_limit,
            user_conn_limit,
            user_tcp_limit,
            user_ip_limit_cidr_prefix_v4,
            user_ip_limit_cidr_prefix_v6,
            submit_real_ip,
            submit_alive_ip_min_traffic,
            submit_traffic_min_traffic,
        }
    }

    pub fn node_speed_limit_bps(&self) -> u64 {
        mbps_to_bytes_per_sec(self.node_speed_limit)
    }

    pub fn user_speed_limit_bps(&self) -> u64 {
        mbps_to_bytes_per_sec(self.user_speed_limit)
    }

    /// Mask an [`IpAddr`] to its configured IPv4 (`0..=32`) or IPv6 (`0..=128`) subnet network address.
    pub fn mask_ip(&self, ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V4(v4) => Ipv4Net::new(v4, self.user_ip_limit_cidr_prefix_v4)
                .map(|net| IpAddr::V4(net.network()))
                .unwrap_or(IpAddr::V4(v4)),
            IpAddr::V6(v6) => Ipv6Net::new(v6, self.user_ip_limit_cidr_prefix_v6)
                .map(|net| IpAddr::V6(net.network()))
                .unwrap_or(IpAddr::V6(v6)),
        }
    }
}

/// Time-of-day minute interval `[start_min, end_min)` (`0..=1440`, UTC+8) parsed from `dy_limit_duration`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TimeRange {
    pub start_min: u16,
    pub end_min: u16,
}

impl TimeRange {
    pub fn contains_minute(&self, minute_of_day: u16) -> bool {
        minute_of_day >= self.start_min && minute_of_day < self.end_min
    }
}

impl FromStr for TimeRange {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        let Some((lhs, rhs)) = trimmed.split_once('-') else {
            bail!(
                "invalid dy_limit_duration '{}', expected HH:MM-HH:MM",
                trimmed
            );
        };
        let Some(a) = parse_hh_mm_minutes(lhs) else {
            bail!(
                "invalid dy_limit_duration '{}', expected HH:MM-HH:MM",
                trimmed
            );
        };
        let Some(b) = parse_hh_mm_minutes(rhs) else {
            bail!(
                "invalid dy_limit_duration '{}', expected HH:MM-HH:MM",
                trimmed
            );
        };
        Ok(Self {
            start_min: a.min(b),
            end_min: a.max(b),
        })
    }
}

/// Parse `"HH:MM"` (`00:00..=23:59` or `24:00`) into total minutes (`0..=1440`).
fn parse_hh_mm_minutes(s: &str) -> Option<u16> {
    let trimmed = s.trim();
    let (hh_str, mm_str) = trimmed.split_once(':')?;
    let hh = hh_str.trim().parse::<u16>().ok()?;
    let mm = mm_str.trim().parse::<u16>().ok()?;
    if hh <= 24 && mm <= 59 && (hh != 24 || mm == 0) {
        Some(hh * 60 + mm)
    } else {
        None
    }
}

/// Parse comma-separated `dy_limit_duration` string.
pub fn parse_dy_limit_duration(s: &str) -> Result<Vec<TimeRange>> {
    let mut out = Vec::new();
    for item in split_comma_trimmed(s) {
        out.push(TimeRange::from_str(&item)?);
    }
    Ok(out)
}

/// Dynamic high-bandwidth burst penalty limiter configuration (`dy_limit_*`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DyLimitConf {
    pub enable: bool,
    pub duration: Vec<TimeRange>,
    /// Continuous over-threshold trigger window in seconds (`<= 0` -> `60`; `1..=5` clamped up to `5`).
    pub trigger_time: i64,
    /// Trigger speed threshold in Mbps (`<= 0.0` or invalid falls back to `100.0`).
    pub trigger_speed: f64,
    /// Throttled penalty speed in Mbps (`<= 0.0` or invalid falls back to `30.0`).
    pub speed: f64,
    /// Penalty duration in seconds (`<= 0` falls back to `600`).
    pub time: i64,
    pub white_user_id: Vec<String>,
}

impl Default for DyLimitConf {
    fn default() -> Self {
        Self {
            enable: false,
            duration: Vec::new(),
            trigger_time: 60,
            trigger_speed: 100.0,
            speed: 30.0,
            time: 600,
            white_user_id: Vec::new(),
        }
    }
}

impl DyLimitConf {
    pub fn from_raw(raw: &RawConf) -> Result<Self> {
        let duration = parse_dy_limit_duration(raw.get("dy_limit_duration"))?;
        let raw_trigger_time = raw.get_i64("dy_limit_trigger_time");
        let trigger_time = if raw_trigger_time <= 0 {
            60
        } else {
            raw_trigger_time.max(5)
        };

        let trigger_speed = raw
            .get_f64_opt("dy_limit_trigger_speed")
            .filter(|&v| v > 0.0)
            .unwrap_or(100.0);

        let speed = raw
            .get_f64_opt("dy_limit_speed")
            .filter(|&v| v > 0.0)
            .unwrap_or(30.0);

        let raw_time = raw.get_i64("dy_limit_time");
        let time = if raw_time > 0 { raw_time } else { 600 };

        Ok(Self {
            enable: raw.get_bool("dy_limit_enable"),
            duration,
            trigger_time,
            trigger_speed,
            speed,
            time,
            white_user_id: raw.get_list("dy_limit_white_user_id"),
        })
    }

    pub fn trigger_speed_bps(&self) -> u64 {
        mbps_to_bytes_per_sec(self.trigger_speed)
    }

    pub fn speed_bps(&self) -> u64 {
        mbps_to_bytes_per_sec(self.speed)
    }
}

/// Traffic auditing, BitTorrent/port/private-IP blocking, protocol sniffing, and DPI settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSniffConf {
    pub forbidden_bit_torrent: bool,
    pub forbidden_ports: Vec<String>,
    pub ban_private_ip: bool,
    pub block_list_white_user_id: Vec<String>,
    pub domain_sniff: Vec<String>,
    pub sniff_redirect: bool,
    /// First-packet protocol/domain sniff timeout in milliseconds, default `500`.
    pub sniff_timeout: i64,
    pub detect_packet: bool,
    /// Maximum payload bytes scanned by DPI (`<= 0` falls back to `2048`; default `4096`).
    pub detect_packet_max_len: i64,
}

impl Default for AuditSniffConf {
    fn default() -> Self {
        Self {
            forbidden_bit_torrent: false,
            forbidden_ports: Vec::new(),
            ban_private_ip: false,
            block_list_white_user_id: Vec::new(),
            domain_sniff: vec!["tls".to_string(), "http".to_string(), "quic".to_string()],
            sniff_redirect: false,
            sniff_timeout: 500,
            detect_packet: false,
            detect_packet_max_len: 4096,
        }
    }
}

impl AuditSniffConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        let raw_max_len = raw.get_i64("detect_packet_max_len");
        let detect_packet_max_len = if raw_max_len > 0 { raw_max_len } else { 2048 };
        Self {
            forbidden_bit_torrent: raw.get_bool("forbidden_bit_torrent"),
            forbidden_ports: raw.get_list("forbidden_ports"),
            ban_private_ip: raw.get_bool("ban_private_ip"),
            block_list_white_user_id: raw.get_list("block_list_white_user_id"),
            domain_sniff: raw.get_list("domain_sniff"),
            sniff_redirect: raw.get_bool("sniff_redirect"),
            sniff_timeout: raw.get_i64("sniff_timeout"),
            detect_packet: raw.get_bool("detect_packet"),
            detect_packet_max_len,
        }
    }
}

/// Encrypted relay tunnel inbound settings (`tunnel_*`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelConf {
    pub enable: bool,
    pub password: String,
    pub tunnel_type: String,
    pub mux: bool,
    pub mux_version: String,
    pub method: String,
    pub ws_path: String,
}

impl Default for TunnelConf {
    fn default() -> Self {
        Self {
            enable: false,
            password: String::new(),
            tunnel_type: "ws-tunnel".to_string(),
            mux: false,
            mux_version: "v1".to_string(),
            method: "aes-128-gcm".to_string(),
            ws_path: "/".to_string(),
        }
    }
}

impl TunnelConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        Self {
            enable: raw.get_bool("tunnel_enable"),
            password: raw.get("tunnel_password").to_string(),
            tunnel_type: raw.get("tunnel_type").to_ascii_lowercase(),
            mux: raw.get_bool("tunnel_mux"),
            mux_version: raw.get("tunnel_mux_version").to_ascii_lowercase(),
            method: raw.get("tunnel_method").to_string(),
            ws_path: raw.get("tunnel_ws_path").to_string(),
        }
    }
}

/// Fallback destination `(addr, port)` pair.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackAddr {
    pub addr: String,
    pub port: i64,
}

impl FallbackAddr {
    pub fn from_raw(raw: &RawConf, prefix: &str) -> Self {
        let addr_key = format!("{prefix}_addr");
        let port_key = format!("{prefix}_port");
        Self {
            addr: raw.get(&addr_key).to_string(),
            port: raw.get_i64(&port_key),
        }
    }

    pub fn is_configured(&self) -> bool {
        !self.addr.is_empty() && (1..=65535).contains(&self.port)
    }

    pub fn port_u16(&self) -> Option<u16> {
        u16::try_from(self.port).ok().filter(|&p| p > 0)
    }
}

/// Anti-probing invalid authentication ban window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalidAccessConf {
    pub enable: bool,
    /// Failure threshold within `duration` (`<= 0` falls back to `30`).
    pub count: u32,
    /// Observation window in seconds (`<= 0` falls back to `60`).
    pub duration: i64,
    /// Source IP ban duration in seconds (`<= 0` falls back to `600`).
    pub forbidden_time: i64,
}

impl Default for InvalidAccessConf {
    fn default() -> Self {
        Self {
            enable: false,
            count: 30,
            duration: 60,
            forbidden_time: 600,
        }
    }
}

impl InvalidAccessConf {
    pub fn from_raw(raw: &RawConf, prefix: &str) -> Self {
        let enable_key = format!("{prefix}_enable");
        let count_key = format!("{prefix}_count");
        let duration_key = format!("{prefix}_duration");
        let forbidden_key = format!("{prefix}_forbidden_time");

        let enable = raw.get_bool(&enable_key);
        let raw_count = raw.get_i64(&count_key);
        let count = if raw_count <= 0 {
            30
        } else if raw_count >= i64::from(u32::MAX) {
            u32::MAX
        } else {
            raw_count as u32
        };

        let raw_duration = raw.get_i64(&duration_key);
        let duration = if raw_duration > 0 { raw_duration } else { 60 };

        let raw_forbidden = raw.get_i64(&forbidden_key);
        let forbidden_time = if raw_forbidden > 0 {
            raw_forbidden
        } else {
            600
        };

        Self {
            enable,
            count,
            duration,
            forbidden_time,
        }
    }
}

/// VMess protocol specific options (`vmess_*`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmessConf {
    pub reduce_memory: bool,
    pub fallback: FallbackAddr,
    /// Lowercased authentication mode (`"auto"`, `"aead"`, `"md5"`), default `"auto"`.
    pub auth_mode: String,
    pub aead_invalid_access: InvalidAccessConf,
}

impl Default for VmessConf {
    fn default() -> Self {
        Self {
            reduce_memory: false,
            fallback: FallbackAddr::default(),
            auth_mode: "auto".to_string(),
            aead_invalid_access: InvalidAccessConf::default(),
        }
    }
}

impl VmessConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        Self {
            reduce_memory: raw.get_bool("vmess_reduce_memory"),
            fallback: FallbackAddr::from_raw(raw, "vmess_fallback"),
            auth_mode: raw.get("vmess_auth_mode").to_ascii_lowercase(),
            aead_invalid_access: InvalidAccessConf::from_raw(raw, "vmess_aead_invalid_access"),
        }
    }
}

/// Shadowsocks and ShadowsocksR protocol specific options (`ss_*`, `mu_*`, `ssr_*`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsSsrConf {
    /// Lowercased simple-obfs strictness (`"relaxed"`, `"strict"`, `"strict_path"`, `"strict_host"`).
    pub ss_obfs_mode: String,
    pub ss_invalid_access: InvalidAccessConf,
    pub mu_suffix: String,
    pub mu_regex: String,
    pub ss_obfs_udp: bool,
    pub ssr_cid_limit: bool,
}

impl Default for SsSsrConf {
    fn default() -> Self {
        Self {
            ss_obfs_mode: "relaxed".to_string(),
            ss_invalid_access: InvalidAccessConf::default(),
            mu_suffix: "microsoft.com".to_string(),
            mu_regex: "%5m%id.%suffix".to_string(),
            ss_obfs_udp: false,
            ssr_cid_limit: true,
        }
    }
}

impl SsSsrConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        Self {
            ss_obfs_mode: raw.get("ss_obfs_mode").to_ascii_lowercase(),
            ss_invalid_access: InvalidAccessConf::from_raw(raw, "ss_invalid_access"),
            mu_suffix: raw.get("mu_suffix").to_string(),
            mu_regex: raw.get("mu_regex").to_string(),
            ss_obfs_udp: raw.get_bool("ss_obfs_udp"),
            ssr_cid_limit: raw.get_bool("ssr_cid_limit"),
        }
    }
}

/// Trojan, AnyTLS, VMess fallback endpoints and Mieru protocol option.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackConf {
    pub vmess_fallback: FallbackAddr,
    pub trojan_remote: FallbackAddr,
    pub anytls_fallback: FallbackAddr,
    pub mieru_force_user_hint: bool,
}

impl FallbackConf {
    pub fn from_raw(raw: &RawConf, vmess_fallback: &FallbackAddr) -> Self {
        Self {
            vmess_fallback: vmess_fallback.clone(),
            trojan_remote: FallbackAddr::from_raw(raw, "trojan_remote"),
            anytls_fallback: FallbackAddr::from_raw(raw, "anytls_fallback"),
            mieru_force_user_hint: raw.get_bool("mieru_force_user_hint"),
        }
    }
}

impl Conf {
    /// Parse, normalize, clamp, and validate all 154 active configuration fields from [`RawConf`].
    pub fn from_raw(raw: &RawConf) -> Result<Self> {
        let auto_update = raw.get_bool("auto_update");
        let soga_panel = SogaPanelConf::from_raw(raw);
        let log = LogConf::from_raw(raw);
        let rule_paths = RulePathsConf::from_raw(raw);
        let dns = DnsGlobalConf::from_raw(raw);
        let geo = GeoConf::from_raw(raw);

        let redis_ip_limit = RedisIpLimitConf::from_raw(raw);
        let redis_tcp_limit = RedisTcpLimitConf::from_raw(raw);
        let redis_speed_limit = RedisSpeedLimitConf::from_raw(raw);

        let access_log = AccessLogConf::from_raw(raw);
        let ip_user_cache = IpUserCacheConf::from_raw(raw);

        let (panel, whmcs, nodes) = PanelConf::from_raw(raw)?;

        let listen = ListenConf::from_raw(raw);
        let cert = CertConf::from_raw(raw)?;
        let tls = TlsConf::from_raw(raw);
        let limit = LimitConf::from_raw(raw);
        let dy_limit = DyLimitConf::from_raw(raw)?;
        let audit_sniff = AuditSniffConf::from_raw(raw);
        let tunnel = TunnelConf::from_raw(raw);
        let vmess = VmessConf::from_raw(raw);
        let ss_ssr = SsSsrConf::from_raw(raw);
        let fallback = FallbackConf::from_raw(raw, &vmess.fallback);

        Ok(Self {
            auto_update,
            nodes,
            soga_panel,
            log,
            rule_paths,
            dns,
            geo,
            redis_ip_limit,
            redis_tcp_limit,
            redis_speed_limit,
            access_log,
            ip_user_cache,
            panel,
            whmcs,
            listen,
            cert,
            tls,
            limit,
            dy_limit,
            audit_sniff,
            tunnel,
            vmess,
            ss_ssr,
            fallback,
        })
    }
}
