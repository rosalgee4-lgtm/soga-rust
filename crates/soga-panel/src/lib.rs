pub mod db;
pub mod ppanel;
pub mod proxypanel;
pub mod soga_v1;
pub mod sspanel;
pub mod sync;
pub mod v2board;
pub mod v2raysocks;
pub mod whmcs;
pub mod xboard;
pub mod xiaov2board;

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use dashmap::DashMap;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use soga_common::http::{EtagCache, try_default_client};
use soga_config::{ApiType, Conf, PanelType, ServerType};
use soga_proxy::{PanelCredential, ProxyUser, TlsMode, TransportKind, XhttpConfig};
use url::Url;

pub use db::Db;
pub use sync::{
    filter_alive_ip_records, filter_submit_batch, filter_traffic_records, jitter_duration,
    kb_threshold_to_bytes,
};

/// Exact Mbps -> Bytes/s conversion factor (`1024.0 * 1024.0 * 0.125` = `131_072.0`).
pub const MBPS_TO_BYTES_PER_SEC: f64 = 131_072.0;

/// Saturating conversion from Mbps (`f64`) to Bytes/s (`u64`) matching.
#[inline]
pub fn mbps_to_bps(mbps: f64) -> u64 {
    if !mbps.is_finite() || mbps <= 0.0 {
        return 0;
    }
    let val = mbps * MBPS_TO_BYTES_PER_SEC;
    if val >= u64::MAX as f64 {
        u64::MAX
    } else {
        val as u64
    }
}

/// Saturating clamp from `f64` into `[0, u32::MAX]`.
#[inline]
pub fn clamp_u32_f64(val: f64) -> u32 {
    if !val.is_finite() || val <= 0.0 {
        return 0;
    }
    if val >= u32::MAX as f64 {
        u32::MAX
    } else {
        val as u32
    }
}

/// Shared single-field `uuid` user credential converter ():
/// - Bitmask `0x03` (`{Vmess, Vless}`) -> `PanelCredential::Uuid(uuid)`
/// - Bitmask `0x7C` (`{Trojan, Ss, Ssr, Hysteria, Anytls}`) -> `PanelCredential::Password(uuid)`
/// - Remaining bits (`{Mieru, Socks}`) -> `PanelCredential::UserPass { username: uuid.clone(), password: uuid }`
pub fn uuid_to_credential(server_type: ServerType, uuid: String) -> PanelCredential {
    let bit = 1u16 << (server_type as u8);
    if (bit & 0x0003) != 0 {
        PanelCredential::Uuid(uuid)
    } else if (bit & 0x007C) != 0 {
        PanelCredential::Password(uuid)
    } else {
        PanelCredential::UserPass {
            username: uuid.clone(),
            password: uuid,
        }
    }
}

/// Shadowsocks simple-obfs mode (`0` = None, `1` = HTTP, `2` = TLS).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SimpleObfsMode {
    #[default]
    None = 0,
    Http = 1,
    Tls = 2,
}

/// Mieru underlying transport protocol (`TCP` or `UDP`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MieruTransport {
    #[default]
    Tcp,
    Udp,
}

/// Dynamic DNS split-routing rule pushed by upstream control panels (`xboard`, `v2board`, `xiaov2board`, `ppanel`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelDnsRoute {
    pub dns: String,
    pub domains: Vec<String>,
}

/// Unified inbound node topology and security configuration normalized across all 9 panel families.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PanelNodeConfig {
    pub port: u16,
    pub port_range: Option<(u16, u16)>,
    pub server_type: ServerType,
    pub transport: TransportKind,
    pub tls_mode: TlsMode,
    pub alter_id: u16,
    pub host: String,
    pub path: String,
    pub service_name: String,
    pub cipher: String,
    pub password: String,
    pub method: String,
    pub protocol: String,
    pub obfs: String,
    pub obfs_password: String,
    pub ss_simple_obfs: SimpleObfsMode,
    pub single_port_mode: bool,
    pub flow: String,
    #[serde(default)]
    pub allow_any_vless_flow: bool,
    pub decryption: String,
    pub server_names: Vec<String>,
    pub private_key: String,
    pub short_ids: Vec<String>,
    pub dest: String,
    pub ech_key: String,
    pub xhttp: Option<XhttpConfig>,
    pub up_mbps: f64,
    pub down_mbps: f64,
    pub up_bps: u64,
    pub down_bps: u64,
    pub padding_scheme: Vec<String>,
    pub mieru_transport: MieruTransport,
    pub traffic_pattern: String,
    pub force_user_hint: bool,
    pub speed_limit_bps: u64,
    pub client_limit: u32,
    pub traffic_rate: f64,
    pub forbidden_bit_torrent: bool,
    pub block_rules: Vec<String>,
    pub dns_routes: Vec<PanelDnsRoute>,
    pub panel_cert_pem: Option<String>,
    pub panel_key_pem: Option<String>,
    pub cert_file_override: Option<String>,
    pub key_file_override: Option<String>,
    pub cert_mode_override: Option<String>,
    pub cert_domain_override: Option<String>,
    pub cert_dns_provider: Option<String>,
    pub cert_dns_env: HashMap<String, String>,
    pub cert_http_port: Option<u16>,
    pub base_check_interval_secs: Option<u64>,
    pub base_push_interval_secs: Option<u64>,
}

impl PanelNodeConfig {
    pub fn new(server_type: ServerType, port: u16) -> Self {
        Self {
            port,
            port_range: None,
            server_type,
            transport: if server_type == ServerType::Hysteria {
                TransportKind::Quic
            } else {
                TransportKind::Tcp
            },
            tls_mode: TlsMode::None,
            alter_id: 0,
            host: String::new(),
            path: String::new(),
            service_name: String::new(),
            cipher: String::new(),
            password: String::new(),
            method: String::new(),
            protocol: String::new(),
            obfs: String::new(),
            obfs_password: String::new(),
            ss_simple_obfs: SimpleObfsMode::None,
            single_port_mode: false,
            flow: String::new(),
            allow_any_vless_flow: false,
            decryption: String::new(),
            server_names: Vec::new(),
            private_key: String::new(),
            short_ids: Vec::new(),
            dest: String::new(),
            ech_key: String::new(),
            xhttp: None,
            up_mbps: 0.0,
            down_mbps: 0.0,
            up_bps: 0,
            down_bps: 0,
            padding_scheme: Vec::new(),
            mieru_transport: MieruTransport::Tcp,
            traffic_pattern: String::new(),
            force_user_hint: false,
            speed_limit_bps: 0,
            client_limit: 0,
            traffic_rate: 1.0,
            forbidden_bit_torrent: false,
            block_rules: Vec::new(),
            dns_routes: Vec::new(),
            panel_cert_pem: None,
            panel_key_pem: None,
            cert_file_override: None,
            key_file_override: None,
            cert_mode_override: None,
            cert_domain_override: None,
            cert_dns_provider: None,
            cert_dns_env: HashMap::new(),
            cert_http_port: None,
            base_check_interval_secs: None,
            base_push_interval_secs: None,
        }
    }
}

impl Default for PanelNodeConfig {
    fn default() -> Self {
        Self::new(ServerType::Vmess, 0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelAuditRule {
    pub id: u32,
    pub rule: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PanelData {
    pub node: PanelNodeConfig,
    pub users: Vec<ProxyUser>,
    pub audit_rules: Vec<PanelAuditRule>,
    pub white_list: Vec<String>,
    pub pull_interval_secs: Option<u64>,
    pub push_interval_secs: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficRecord {
    pub user_id: u32,
    pub up: u64,
    pub down: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliveIpRecord {
    pub user_id: u32,
    pub ips: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub user_id: u32,
    pub audit_id: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitBatch {
    pub traffic: Vec<TrafficRecord>,
    pub alive_ips: Vec<AliveIpRecord>,
    pub audit_logs: Vec<AuditLogRecord>,
}

impl SubmitBatch {
    pub fn is_empty(&self) -> bool {
        self.traffic.is_empty() && self.alive_ips.is_empty() && self.audit_logs.is_empty()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NodeStatusReport {
    pub cpu: f64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub mem_used: u64,
    pub mem_total: u64,
    pub swap_used: u64,
    pub swap_total: u64,
    pub disk_used: u64,
    pub disk_total: u64,
    pub uptime: u64,
    pub net_in_bytes: u64,
    pub net_out_bytes: u64,
    pub net_in_speed: u64,
    pub net_out_speed: u64,
    pub tcp_conns: u32,
    pub udp_conns: u32,
    pub online_users: usize,
}

static HOST_SYSINFO: std::sync::LazyLock<parking_lot::Mutex<(Option<sysinfo::System>, bool)>> =
    std::sync::LazyLock::new(|| parking_lot::Mutex::new((None, false)));

impl NodeStatusReport {
    /// Collect live host CPU, load average, memory, swap, root disk, network counters, and uptime
    /// synchronously via a persistent `sysinfo::System` instance.
    pub fn collect_blocking() -> Self {
        use sysinfo::{Disks, Networks, System};

        let (cpu, mem_total, mem_used, swap_total, swap_used) = {
            let mut guard = HOST_SYSINFO.lock();
            let (ref mut sys_opt, ref mut primed) = *guard;
            if sys_opt.is_none() {
                *sys_opt = System::new().ok();
                *primed = false;
            }
            match sys_opt.as_mut() {
                Some(sys) => {
                    sys.refresh_cpu_all();
                    if !*primed {
                        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
                        sys.refresh_cpu_all();
                        *primed = true;
                    }
                    sys.refresh_memory();

                    let cpus = sys.cpus();
                    let cpu = if cpus.is_empty() {
                        0.0
                    } else {
                        let sum: f64 = cpus.iter().map(|c| c.usage() as f64).sum();
                        (sum / cpus.len() as f64).clamp(0.0, 100.0)
                    };
                    (
                        cpu,
                        sys.total_memory(),
                        sys.used_memory(),
                        sys.total_swap(),
                        sys.used_swap(),
                    )
                }
                None => (0.0, 0, 0, 0, 0),
            }
        };

        let (load1, load5, load15) = match System::load_average() {
            Ok(la) => (la.one, la.five, la.fifteen),
            Err(_) => (0.0, 0.0, 0.0),
        };
        let uptime = System::uptime().unwrap_or(0);

        let (disk_used, disk_total) = match Disks::new_with_refreshed_list() {
            Ok(disks) => disks
                .iter()
                .find(|d| d.mount_point() == std::path::Path::new("/"))
                .or_else(|| disks.first())
                .map(|d| {
                    let total = d.total_space();
                    let avail = d.available_space().min(total);
                    (total.saturating_sub(avail), total)
                })
                .unwrap_or((0, 0)),
            Err(_) => (0, 0),
        };

        let mut net_in_bytes = 0u64;
        let mut net_out_bytes = 0u64;
        if let Ok(networks) = Networks::new_with_refreshed_list() {
            for (iface, data) in &networks {
                let lower = iface.to_string_lossy().to_ascii_lowercase();
                if lower == "lo" || lower.starts_with("lo0") {
                    continue;
                }
                net_in_bytes = net_in_bytes.saturating_add(data.total_received());
                net_out_bytes = net_out_bytes.saturating_add(data.total_transmitted());
            }
        }

        Self {
            cpu,
            load1,
            load5,
            load15,
            mem_used,
            mem_total,
            swap_used,
            swap_total,
            disk_used,
            disk_total,
            uptime,
            net_in_bytes,
            net_out_bytes,
            net_in_speed: 0,
            net_out_speed: 0,
            tcp_conns: 0,
            udp_conns: 0,
            online_users: 0,
        }
    }

    /// Collect host status on Tokio's blocking pool with a 10-second timeout.
    pub async fn collect() -> Result<Self> {
        let joined = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::task::spawn_blocking(Self::collect_blocking),
        )
        .await
        .map_err(|_| anyhow::anyhow!("collect status timeout"))?;
        Ok(joined?)
    }
}

/// Per-`(node_id, server_type)` ETag cache table ensuring header-routed panels (such as `soga-v1`
/// where `node-id` and `node-type` live in HTTP headers rather than the URL) isolate cached `304`
/// bodies per logical node.
#[derive(Clone, Debug, Default)]
pub(crate) struct NodeEtagCaches {
    by_node: Arc<DashMap<(u32, ServerType), EtagCache>>,
}

impl NodeEtagCaches {
    pub fn new() -> Self {
        Self {
            by_node: Arc::new(DashMap::new()),
        }
    }

    pub fn for_node(&self, node_id: u32, server_type: ServerType) -> EtagCache {
        self.by_node
            .entry((node_id, server_type))
            .or_default()
            .value()
            .clone()
    }
}

pub(crate) fn validate_webapi_base(conf: &Conf) -> Result<(Client, Url, String)> {
    let raw_url = conf.panel.webapi_url.trim();
    if raw_url.is_empty() {
        bail!("webapi_url is empty");
    }
    let raw_key = conf.panel.webapi_key.trim();
    if raw_key.is_empty() {
        bail!("webapi_key is empty");
    }

    let mut base_url = Url::parse(raw_url).context("invalid webapi_url")?;
    if !base_url.path().ends_with('/') {
        let new_path = format!("{}/", base_url.path());
        base_url.set_path(&new_path);
    }
    let client = try_default_client()?;
    Ok((client, base_url, raw_key.to_owned()))
}

/// Join a relative panel endpoint path onto `base` while preserving any query parameters
/// already present on `base` (unlike RFC 3986 [`Url::join`], which clears `base`'s query).
pub(crate) fn join_panel_endpoint(base: &Url, rel_path: &str) -> Result<Url> {
    let mut url = base.clone();
    if url.cannot_be_a_base() {
        bail!("invalid webapi_url '{}'", base);
    }
    let (rel_no_frag, frag) = match rel_path.split_once('#') {
        Some((r, f)) => (r, Some(f)),
        None => (rel_path, None),
    };
    let (rel_only_path, sub_query) = match rel_no_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (rel_no_frag, None),
    };

    let base_prefix = base.path().trim_end_matches('/');
    let rel_clean = rel_only_path.trim_start_matches('/');
    let new_path = if rel_clean.is_empty() {
        if base_prefix.is_empty() {
            "/".to_owned()
        } else if base.path().ends_with('/') || rel_only_path.ends_with('/') {
            format!("{base_prefix}/")
        } else {
            base_prefix.to_owned()
        }
    } else {
        format!("{base_prefix}/{rel_clean}")
    };
    url.set_path(&new_path);

    if let Some(sq) = sub_query
        && !sq.is_empty()
    {
        let combined = match url.query() {
            Some(existing) if !existing.is_empty() => format!("{existing}&{sq}"),
            _ => sq.to_owned(),
        };
        url.set_query(Some(&combined));
    }
    if let Some(f) = frag {
        url.set_fragment(Some(f));
    }
    Ok(url)
}

/// Permissive JSON deserializers & protocol field normalization helpers shared across panel families.
pub(crate) mod serde_util {
    use std::collections::HashMap;

    use anyhow::{Result, bail};
    use serde::{Deserialize, Deserializer};
    use serde_json::Value;
    use soga_config::ServerType;
    use soga_proxy::{ProxyUser, RangeParam, XhttpExtra};
    use tracing::warn;

    use crate::{
        MieruTransport, SimpleObfsMode, clamp_u32_f64, mbps_to_bps, uuid_to_credential,
    };

    pub fn value_to_f64(val: &Value) -> Option<f64> {
        match val {
            Value::Null => None,
            Value::Number(n) => n.as_f64(),
            Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
            Value::String(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    trimmed.parse::<f64>().ok()
                }
            }
            _ => None,
        }
    }

    pub fn de_f64<'de, D>(deserializer: D) -> std::result::Result<f64, D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = Value::deserialize(deserializer)?;
        Ok(value_to_f64(&v).unwrap_or(0.0))
    }

    pub fn de_opt_f64<'de, D>(deserializer: D) -> std::result::Result<Option<f64>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = Value::deserialize(deserializer)?;
        Ok(value_to_f64(&v))
    }

    pub fn de_i64<'de, D>(deserializer: D) -> std::result::Result<i64, D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = Value::deserialize(deserializer)?;
        match v {
            Value::Null => Ok(0),
            Value::Number(n) => Ok(n
                .as_i64()
                .or_else(|| n.as_u64().map(|u| u.min(i64::MAX as u64) as i64))
                .or_else(|| n.as_f64().map(|f| f as i64))
                .unwrap_or(0)),
            Value::Bool(b) => Ok(i64::from(b)),
            Value::String(s) => {
                let t = s.trim();
                if t.is_empty() {
                    Ok(0)
                } else if let Ok(i) = t.parse::<i64>() {
                    Ok(i)
                } else {
                    Ok(t.parse::<f64>().map(|f| f as i64).unwrap_or(0))
                }
            }
            _ => Ok(0),
        }
    }

    pub fn de_u16<'de, D>(deserializer: D) -> std::result::Result<u16, D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = Value::deserialize(deserializer)?;
        let f = value_to_f64(&v).unwrap_or(0.0);
        if f <= 0.0 {
            Ok(0)
        } else if f >= u16::MAX as f64 {
            Ok(u16::MAX)
        } else {
            Ok(f as u16)
        }
    }

    pub fn de_opt_u32<'de, D>(deserializer: D) -> std::result::Result<Option<u32>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = Value::deserialize(deserializer)?;
        match v {
            Value::Null => Ok(None),
            Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    Ok(u32::try_from(u).ok())
                } else if let Some(i) = n.as_i64() {
                    Ok((i >= 0).then(|| u32::try_from(i as u64).ok()).flatten())
                } else if let Some(f) = n.as_f64() {
                    Ok((f >= 0.0 && f <= u32::MAX as f64).then_some(f as u32))
                } else {
                    Ok(None)
                }
            }
            Value::String(s) => {
                let t = s.trim();
                if t.is_empty() {
                    Ok(None)
                } else {
                    Ok(t.parse::<u32>().ok())
                }
            }
            _ => Ok(None),
        }
    }

    pub fn de_opt_bool<'de, D>(deserializer: D) -> std::result::Result<Option<bool>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = Value::deserialize(deserializer)?;
        match v {
            Value::Null => Ok(None),
            Value::Bool(b) => Ok(Some(b)),
            Value::Number(n) => Ok(Some(n.as_f64().unwrap_or(0.0) != 0.0)),
            Value::String(s) => {
                let t = s.trim().to_ascii_lowercase();
                match t.as_str() {
                    "" => Ok(None),
                    "1" | "true" | "yes" | "on" => Ok(Some(true)),
                    "0" | "false" | "no" | "off" => Ok(Some(false)),
                    _ => Ok(None),
                }
            }
            _ => Ok(None),
        }
    }

    pub fn de_bool<'de, D>(deserializer: D) -> std::result::Result<bool, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(de_opt_bool(deserializer)?.unwrap_or(false))
    }

    pub fn de_opt_str<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = Value::deserialize(deserializer)?;
        match v {
            Value::Null => Ok(None),
            Value::String(s) => Ok(Some(s)),
            Value::Number(n) => Ok(Some(n.to_string())),
            Value::Bool(b) => Ok(Some(b.to_string())),
            _ => Ok(None),
        }
    }

    pub fn de_str<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(de_opt_str(deserializer)?.unwrap_or_default())
    }

    pub fn de_string_vec<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = Value::deserialize(deserializer)?;
        match v {
            Value::Null => Ok(Vec::new()),
            Value::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    match item {
                        Value::String(s) => {
                            let t = s.trim();
                            if !t.is_empty() {
                                out.push(t.to_owned());
                            }
                        }
                        Value::Number(n) => out.push(n.to_string()),
                        _ => {}
                    }
                }
                Ok(out)
            }
            Value::Object(map) => {
                let mut entries: Vec<(Option<u64>, String, Value)> = map
                    .into_iter()
                    .map(|(k, val)| (k.trim().parse::<u64>().ok(), k, val))
                    .collect();
                entries.sort_by(|a, b| match (a.0, b.0) {
                    (Some(ia), Some(ib)) => ia.cmp(&ib),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => a.1.cmp(&b.1),
                });
                let mut out = Vec::with_capacity(entries.len());
                for (_, _, item) in entries {
                    match item {
                        Value::String(s) => {
                            let t = s.trim();
                            if !t.is_empty() {
                                out.push(t.to_owned());
                            }
                        }
                        Value::Number(n) => out.push(n.to_string()),
                        _ => {}
                    }
                }
                Ok(out)
            }
            Value::String(s) => Ok(s
                .lines()
                .flat_map(|line| line.split(','))
                .map(str::trim)
                .filter(|seg| !seg.is_empty())
                .map(str::to_owned)
                .collect()),
            _ => Ok(Vec::new()),
        }
    }

    /// Deserialize a line-oriented string list such as `padding_scheme`,
    /// preserving internal commas inside individual rules (e.g. `"2=400-500,c,500-1000"`).
    pub fn de_lines_vec<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = Value::deserialize(deserializer)?;
        match v {
            Value::Null => Ok(Vec::new()),
            Value::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    match item {
                        Value::String(s) => {
                            let t = s.trim();
                            if !t.is_empty() {
                                out.push(t.to_owned());
                            }
                        }
                        Value::Number(n) => out.push(n.to_string()),
                        _ => {}
                    }
                }
                Ok(out)
            }
            Value::Object(map) => {
                let mut entries: Vec<(Option<u64>, String, Value)> = map
                    .into_iter()
                    .map(|(k, val)| (k.trim().parse::<u64>().ok(), k, val))
                    .collect();
                entries.sort_by(|a, b| match (a.0, b.0) {
                    (Some(ia), Some(ib)) => ia.cmp(&ib),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => a.1.cmp(&b.1),
                });
                let mut out = Vec::with_capacity(entries.len());
                for (_, _, item) in entries {
                    match item {
                        Value::String(s) => {
                            let t = s.trim();
                            if !t.is_empty() {
                                out.push(t.to_owned());
                            }
                        }
                        Value::Number(n) => out.push(n.to_string()),
                        _ => {}
                    }
                }
                Ok(out)
            }
            Value::String(s) => Ok(s
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect()),
            _ => Ok(Vec::new()),
        }
    }

    /// Normalize a regex-oriented panel `detect_list` rule (, `VA:..`):
    /// trims whitespace, returns `None` if empty, preserves explicit rule prefixes
    /// (`ip:`, `geoip:`, `full:`, `port:`, `regexp:`, `domain:`, `keyword:`, `geosite:`),
    pub fn normalize_detect_list_rule(raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some((prefix, _)) = trimmed.split_once(':')
            && matches!(
                prefix,
                "ip" | "geoip" | "full" | "port" | "regexp" | "domain" | "keyword" | "geosite"
            )
        {
            return Some(trimmed.to_owned());
        }
        Some(format!("regexp:{trimmed}"))
    }

    /// Deserialize a `HashMap<String, String>` while tolerating PHP empty arrays `[]` or `null`.
    pub fn de_str_map<'de, D>(
        deserializer: D,
    ) -> std::result::Result<HashMap<String, String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = Value::deserialize(deserializer)?;
        let mut out = HashMap::new();
        if let Value::Object(map) = v {
            for (k, val) in map {
                let val_str = match val {
                    Value::Null => continue,
                    Value::String(s) => s,
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    _ => continue,
                };
                out.insert(k, val_str);
            }
        }
        Ok(out)
    }

    pub fn de_dns_env<'de, D>(
        deserializer: D,
    ) -> std::result::Result<HashMap<String, String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = Value::deserialize(deserializer)?;
        let mut out = HashMap::new();
        match v {
            Value::Null | Value::Array(_) => {}
            Value::Object(map) => {
                for (k, val) in map {
                    let key = k.trim().to_owned();
                    if key.is_empty() {
                        continue;
                    }
                    let val_str = match val {
                        Value::Null => continue,
                        Value::String(s) => s,
                        Value::Number(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        other => other.to_string(),
                    };
                    out.insert(key, val_str);
                }
            }
            Value::String(s) => {
                let trimmed = s.trim();
                if trimmed.starts_with('{')
                    && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed)
                {
                    for (k, val) in map {
                        let key = k.trim().to_owned();
                        if key.is_empty() {
                            continue;
                        }
                        let val_str = match val {
                            Value::Null => continue,
                            Value::String(sv) => sv,
                            Value::Number(n) => n.to_string(),
                            Value::Bool(b) => b.to_string(),
                            other => other.to_string(),
                        };
                        out.insert(key, val_str);
                    }
                } else {
                    for entry in trimmed.lines().flat_map(|line| line.split(',')) {
                        if let Some((k, val)) = entry.split_once('=')
                            && !k.trim().is_empty()
                        {
                            out.insert(k.trim().to_owned(), val.trim().to_owned());
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(out)
    }

    pub fn parse_comma_list(s: &str) -> Vec<String> {
        s.split(',')
            .map(str::trim)
            .filter(|seg| !seg.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// Parse Shadowsocks `obfs` identifier ().
    pub fn parse_ss_simple_obfs(s: &str) -> SimpleObfsMode {
        match s.trim().to_ascii_lowercase().as_str() {
            "http" | "simple_obfs_http" => SimpleObfsMode::Http,
            "tls" | "simple_obfs_tls" => SimpleObfsMode::Tls,
            _ => SimpleObfsMode::None,
        }
    }

    fn extract_obfs_from_map(
        map: &serde_json::Map<String, Value>,
    ) -> (SimpleObfsMode, String, String) {
        let pick = |keys: &[&str]| -> String {
            for key in keys {
                if let Some(val) = map.get(*key) {
                    match val {
                        Value::String(s) if !s.trim().is_empty() => {
                            return s.trim().to_owned();
                        }
                        Value::Number(n) => return n.to_string(),
                        _ => {}
                    }
                }
            }
            String::new()
        };
        let mode_raw = pick(&["mode", "obfs"]);
        let host = pick(&["host", "obfs-host", "obfs_host"]);
        let path = pick(&["path", "obfs-path", "obfs_path", "obfs-uri"]);
        (parse_ss_simple_obfs(&mode_raw), host, path)
    }

    /// Parse SIP003 Shadowsocks `plugin` + `plugin_opts` (`obfs=http;obfs-host=...;obfs-path=...`,
    /// `mode=http;host=...;path=...`, or a JSON-encoded object string).
    pub fn parse_sip003_obfs(
        plugin: &str,
        plugin_opts: &str,
    ) -> Result<(SimpleObfsMode, String, String)> {
        let p = plugin.trim().to_ascii_lowercase();
        if p.is_empty() || p == "none" {
            return Ok((SimpleObfsMode::None, String::new(), String::new()));
        }
        if !matches!(
            p.as_str(),
            "obfs" | "obfs-local" | "simple-obfs" | "simple_obfs"
        ) {
            bail!("unsupported ss plugin '{}'", plugin.trim());
        }

        let trimmed_opts = plugin_opts.trim();
        if trimmed_opts.starts_with('{')
            && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed_opts)
        {
            return Ok(extract_obfs_from_map(&map));
        }

        let mut mode = SimpleObfsMode::None;
        let mut host = String::new();
        let mut path = String::new();

        for part in trimmed_opts.split(';') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                match k.trim().to_ascii_lowercase().as_str() {
                    "obfs" | "mode" => mode = parse_ss_simple_obfs(v),
                    "obfs-host" | "obfs_host" | "host" => host = v.trim().to_owned(),
                    "obfs-path" | "obfs_path" | "obfs-uri" | "path" => path = v.trim().to_owned(),
                    _ => {}
                }
            } else if matches!(trimmed, "http" | "tls") {
                mode = parse_ss_simple_obfs(trimmed);
            }
        }

        Ok((mode, host, path))
    }

    /// Parse Shadowsocks `plugin` + polymorphic `plugin_opts` (`Value::String` or `Value::Object`).
    pub fn parse_sip003_obfs_value(
        plugin: &str,
        plugin_opts: Option<&Value>,
    ) -> Result<(SimpleObfsMode, String, String)> {
        let p = plugin.trim().to_ascii_lowercase();
        if p.is_empty() || p == "none" {
            return Ok((SimpleObfsMode::None, String::new(), String::new()));
        }
        if !matches!(
            p.as_str(),
            "obfs" | "obfs-local" | "simple-obfs" | "simple_obfs"
        ) {
            bail!("unsupported ss plugin '{}'", plugin.trim());
        }
        match plugin_opts {
            Some(Value::String(s)) => parse_sip003_obfs(plugin, s),
            Some(Value::Object(map)) => Ok(extract_obfs_from_map(map)),
            _ => Ok((SimpleObfsMode::None, String::new(), String::new())),
        }
    }

    /// Case-insensitive Mieru transport parser ().
    pub fn parse_mieru_transport(s: &str) -> MieruTransport {
        if s.trim().eq_ignore_ascii_case("udp") {
            MieruTransport::Udp
        } else {
            MieruTransport::Tcp
        }
    }

    fn xhttp_pick_headers(map: &serde_json::Map<String, Value>) -> HashMap<String, String> {
        let mut out = HashMap::new();
        if let Some(Value::Object(hmap)) = map.get("headers") {
            for (k, val) in hmap {
                let val_str = match val {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    _ => continue,
                };
                out.insert(k.clone(), val_str);
            }
        }
        out
    }

    fn xhttp_pick_range(
        map: &serde_json::Map<String, Value>,
        keys: &[&str],
    ) -> Option<RangeParam> {
        for key in keys {
            let Some(val) = map.get(*key) else {
                continue;
            };
            match val {
                Value::Number(n) => {
                    if let Some(u) = n.as_u64() {
                        return Some(RangeParam::fixed(u));
                    }
                    if let Some(i) = n.as_i64()
                        && i >= 0
                    {
                        return Some(RangeParam::fixed(i as u64));
                    }
                }
                Value::String(s) => {
                    if let Ok(rp) = RangeParam::parse_str(s) {
                        return Some(rp);
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn xhttp_pick_bool(map: &serde_json::Map<String, Value>, keys: &[&str]) -> bool {
        for key in keys {
            let Some(val) = map.get(*key) else {
                continue;
            };
            match val {
                Value::Bool(b) => return *b,
                Value::Number(n) => {
                    if let Some(f) = n.as_f64() {
                        return f != 0.0;
                    }
                }
                Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                    "1" | "true" | "yes" | "on" => return true,
                    "0" | "false" | "no" | "off" => return false,
                    _ => {}
                },
                _ => {}
            }
        }
        false
    }

    fn xhttp_pick_i64(map: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<i64> {
        for key in keys {
            let Some(val) = map.get(*key) else {
                continue;
            };
            match val {
                Value::Number(n) => {
                    if let Some(v) = n.as_i64() {
                        return Some(v);
                    }
                }
                Value::String(s) => {
                    if let Ok(v) = s.trim().parse::<i64>() {
                        return Some(v);
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn xhttp_pick_i32(map: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<i32> {
        for key in keys {
            let Some(val) = map.get(*key) else {
                continue;
            };
            match val {
                Value::Number(n) => {
                    if let Some(v) = n.as_i64().and_then(|x| i32::try_from(x).ok()) {
                        return Some(v);
                    }
                }
                Value::String(s) => {
                    if let Ok(v) = s.trim().parse::<i32>() {
                        return Some(v);
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn xhttp_pick_string(map: &serde_json::Map<String, Value>, keys: &[&str]) -> String {
        for key in keys {
            if let Some(Value::String(s)) = map.get(*key)
                && !s.is_empty()
            {
                return s.clone();
            }
        }
        String::new()
    }

    /// Parse `xhttp_settings.extra` field-by-field with fault tolerance so a single invalid field
    /// only falls back to that field's default without discarding sibling fields.
    pub fn parse_xhttp_extra_value(extra_val: Option<&Value>) -> Result<XhttpExtra> {
        let parsed_from_str;
        let map = match extra_val {
            Some(Value::Object(m)) => m,
            Some(Value::String(s)) => {
                let trimmed = s.trim();
                if !trimmed.starts_with('{') {
                    return Ok(XhttpExtra::default());
                }
                match serde_json::from_str::<Value>(trimmed) {
                    Ok(Value::Object(m)) => {
                        parsed_from_str = m;
                        &parsed_from_str
                    }
                    _ => return Ok(XhttpExtra::default()),
                }
            }
            _ => return Ok(XhttpExtra::default()),
        };
        if map.is_empty() {
            return Ok(XhttpExtra::default());
        }

        Ok(XhttpExtra {
            headers: xhttp_pick_headers(map),
            x_padding_bytes: xhttp_pick_range(map, &["xPaddingBytes", "x_padding_bytes"]),
            no_sse_header: xhttp_pick_bool(map, &["noSseHeader", "noSSEHeader", "no_sse_header"]),
            sc_max_each_post_bytes: xhttp_pick_range(
                map,
                &["scMaxEachPostBytes", "sc_max_each_post_bytes"],
            ),
            sc_max_buffered_posts: xhttp_pick_i64(
                map,
                &["scMaxBufferedPosts", "sc_max_buffered_posts"],
            ),
            sc_stream_up_server_secs: xhttp_pick_range(
                map,
                &["scStreamUpServerSecs", "sc_stream_up_server_secs"],
            ),
            x_padding_obfs_mode: xhttp_pick_bool(
                map,
                &["xPaddingObfsMode", "x_padding_obfs_mode"],
            ),
            x_padding_key: xhttp_pick_string(map, &["xPaddingKey", "x_padding_key"]),
            x_padding_header: xhttp_pick_string(map, &["xPaddingHeader", "x_padding_header"]),
            x_padding_placement: xhttp_pick_string(
                map,
                &["xPaddingPlacement", "x_padding_placement"],
            ),
            x_padding_method: xhttp_pick_string(map, &["xPaddingMethod", "x_padding_method"]),
            uplink_http_method: xhttp_pick_string(
                map,
                &["uplinkHttpMethod", "uplinkHTTPMethod", "uplink_http_method"],
            ),
            session_placement: xhttp_pick_string(
                map,
                &[
                    "sessionPlacement",
                    "sessionIDPlacement",
                    "sessionIdPlacement",
                    "session_placement",
                ],
            ),
            session_key: xhttp_pick_string(
                map,
                &["sessionKey", "sessionIDKey", "sessionIdKey", "session_key"],
            ),
            seq_placement: xhttp_pick_string(map, &["seqPlacement", "seq_placement"]),
            seq_key: xhttp_pick_string(map, &["seqKey", "seq_key"]),
            uplink_data_placement: xhttp_pick_string(
                map,
                &["uplinkDataPlacement", "uplink_data_placement"],
            ),
            uplink_data_key: xhttp_pick_string(map, &["uplinkDataKey", "uplink_data_key"]),
            uplink_chunk_size: xhttp_pick_range(map, &["uplinkChunkSize", "uplink_chunk_size"]),
            server_max_header_bytes: xhttp_pick_i32(
                map,
                &["serverMaxHeaderBytes", "server_max_header_bytes"],
            ),
        })
    }

    /// Assemble VLESS post-quantum `mlkem768x25519plus.{mode}.{ticket}.{padding}.{private_key}`
    /// decryption descriptor.
    pub fn assemble_vless_pq_decryption(
        encryption: &str,
        mode: &str,
        ticket: &str,
        server_padding: &str,
        private_key: &str,
    ) -> Result<String> {
        let enc = encryption.trim();
        if enc.is_empty() || enc.eq_ignore_ascii_case("none") {
            return Ok(String::new());
        }
        if enc == "mlkem768x25519plus" {
            let eff_mode = if mode.trim().is_empty() {
                "native"
            } else {
                mode.trim()
            };
            let eff_ticket = if ticket.trim().is_empty() {
                "0rtt"
            } else {
                ticket.trim()
            };
            let eff_padding = server_padding.trim();
            let eff_priv = private_key.trim();
            let parts: Vec<&str> = [
                "mlkem768x25519plus",
                eff_mode,
                eff_ticket,
                eff_padding,
                eff_priv,
            ]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
            return Ok(parts.join("."));
        }
        // Also permit already-assembled `mlkem768x25519plus.*` descriptors
        if enc.starts_with("mlkem768x25519plus.") {
            return Ok(enc.to_owned());
        }
        bail!("unsupported vless encryption '{}'", enc)
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(default)]
    pub struct RawUniProxyUser {
        #[serde(alias = "uid", deserialize_with = "de_opt_u32")]
        pub id: Option<u32>,
        #[serde(deserialize_with = "de_opt_str")]
        pub uuid: Option<String>,
        #[serde(deserialize_with = "de_f64")]
        pub speed_limit: f64,
        #[serde(deserialize_with = "de_f64")]
        pub device_limit: f64,
    }

    pub fn extract_uniproxy_users_list(bytes: &[u8]) -> Result<Vec<RawUniProxyUser>> {
        let val: Value = serde_json::from_slice(bytes)?;
        match val {
            Value::Array(arr) => Ok(serde_json::from_value(Value::Array(arr))?),
            Value::Object(mut map) => {
                if let Some(msg) = map.get("message").and_then(Value::as_str)
                    && !map.contains_key("users")
                    && !map.contains_key("data")
                    && !msg.trim().is_empty()
                {
                    bail!("{}", msg.trim());
                }
                if let Some(users_val) = map.remove("users").or_else(|| map.remove("data")) {
                    Ok(serde_json::from_value(users_val)?)
                } else {
                    bail!("missing users")
                }
            }
            _ => bail!("missing users"),
        }
    }

    pub fn convert_uniproxy_users(
        server_type: ServerType,
        raw_users: Vec<RawUniProxyUser>,
    ) -> Vec<ProxyUser> {
        let mut out = Vec::with_capacity(raw_users.len());
        let mut skipped = 0usize;

        for item in raw_users {
            let Some(id) = item.id else {
                skipped += 1;
                continue;
            };
            let uuid = item.uuid.unwrap_or_default();
            if uuid.trim().is_empty() {
                skipped += 1;
                continue;
            }
            out.push(ProxyUser {
                id,
                speed_limit_bps: mbps_to_bps(item.speed_limit),
                device_limit: clamp_u32_f64(item.device_limit),
                tcp_limit: 0,
                credential: uuid_to_credential(server_type, uuid),
            });
        }

        if skipped > 0 {
            warn!("skip {} users without id or uuid", skipped);
        }

        out
    }
}

/// 11-variant compile-time exhaustively dispatched control panel client.
///
/// Note: `PanelType::Dj` has no runtime variant in `soga v3.1.0` and is unconditionally
/// rejected in [`Panel::new`] with `"panel type dj with this api is not supported"`.
#[derive(Clone, Debug)]
pub enum Panel {
    SspanelWebapi(sspanel::webapi::SspanelWebapiPanel),
    SspanelDb(sspanel::db::SspanelDbPanel),
    V2board(v2board::V2boardPanel),
    Xiaov2board(xiaov2board::Xiaov2boardPanel),
    Xboard(xboard::XboardPanel),
    WhmcsWebapi(whmcs::webapi::WhmcsWebapiPanel),
    WhmcsDb(whmcs::db::WhmcsDbPanel),
    Proxypanel(proxypanel::ProxypanelPanel),
    Ppanel(ppanel::PpanelPanel),
    V2raysocks(v2raysocks::V2raysocksPanel),
    SogaV1(soga_v1::SogaV1Panel),
}

impl Panel {
    /// Construct a shared [`Arc<Panel>`] from resolved global configuration.
    pub fn new(conf: &Conf) -> Result<Arc<Self>> {
        let variant = match (conf.panel.panel_type, conf.panel.api) {
            (PanelType::Dj, _) => {
                bail!("panel type dj with this api is not supported");
            }
            (PanelType::SspanelUim, ApiType::Webapi) => {
                Self::SspanelWebapi(sspanel::webapi::SspanelWebapiPanel::new(conf)?)
            }
            (PanelType::SspanelUim, ApiType::Db) => {
                Self::SspanelDb(sspanel::db::SspanelDbPanel::new(conf)?)
            }
            (PanelType::V2board, ApiType::Webapi) => {
                Self::V2board(v2board::V2boardPanel::new(conf)?)
            }
            (PanelType::Xiaov2board, ApiType::Webapi) => {
                Self::Xiaov2board(xiaov2board::Xiaov2boardPanel::new(conf)?)
            }
            (PanelType::Xboard, ApiType::Webapi) => Self::Xboard(xboard::XboardPanel::new(conf)?),
            (PanelType::Whmcs, ApiType::Webapi) => {
                Self::WhmcsWebapi(whmcs::webapi::WhmcsWebapiPanel::new(conf)?)
            }
            (PanelType::Whmcs, ApiType::Db) => Self::WhmcsDb(whmcs::db::WhmcsDbPanel::new(conf)?),
            (PanelType::Proxypanel, ApiType::Webapi) => {
                Self::Proxypanel(proxypanel::ProxypanelPanel::new(conf)?)
            }
            (PanelType::Ppanel, ApiType::Webapi) => Self::Ppanel(ppanel::PpanelPanel::new(conf)?),
            (PanelType::V2raysocks, ApiType::Webapi) => {
                Self::V2raysocks(v2raysocks::V2raysocksPanel::new(conf)?)
            }
            (PanelType::SogaV1, ApiType::Webapi) => Self::SogaV1(soga_v1::SogaV1Panel::new(conf)?),
            (panel_type, ApiType::Db) => {
                bail!("panel type {} with this api is not supported", panel_type);
            }
        };

        Ok(Arc::new(variant))
    }

    /// Return whether this panel variant supports the given [`ServerType`] according to the
    /// exact `soga v3.1.0Panel × Protocol` 11×9 capability matrix.
    pub const fn supports_protocol(&self, server_type: ServerType) -> bool {
        match self {
            Self::SspanelWebapi(_) => {
                sspanel::webapi::SspanelWebapiPanel::supports_protocol(server_type)
            }
            Self::SspanelDb(_) => sspanel::db::SspanelDbPanel::supports_protocol(server_type),
            Self::V2board(_) => v2board::V2boardPanel::supports_protocol(server_type),
            Self::Xiaov2board(_) => xiaov2board::Xiaov2boardPanel::supports_protocol(server_type),
            Self::Xboard(_) => xboard::XboardPanel::supports_protocol(server_type),
            Self::WhmcsWebapi(_) => whmcs::webapi::WhmcsWebapiPanel::supports_protocol(server_type),
            Self::WhmcsDb(_) => whmcs::db::WhmcsDbPanel::supports_protocol(server_type),
            Self::Proxypanel(_) => proxypanel::ProxypanelPanel::supports_protocol(server_type),
            Self::Ppanel(_) => ppanel::PpanelPanel::supports_protocol(server_type),
            Self::V2raysocks(_) => v2raysocks::V2raysocksPanel::supports_protocol(server_type),
            Self::SogaV1(_) => soga_v1::SogaV1Panel::supports_protocol(server_type),
        }
    }

    /// Pull node configuration, users, audit rules, and whitelist.
    pub async fn pull(&self, node_id: u32, server_type: ServerType) -> Result<PanelData> {
        match self {
            Self::SspanelWebapi(p) => p.pull(node_id, server_type).await,
            Self::SspanelDb(p) => p.pull(node_id, server_type).await,
            Self::V2board(p) => p.pull(node_id, server_type).await,
            Self::Xiaov2board(p) => p.pull(node_id, server_type).await,
            Self::Xboard(p) => p.pull(node_id, server_type).await,
            Self::WhmcsWebapi(p) => p.pull(node_id, server_type).await,
            Self::WhmcsDb(p) => p.pull(node_id, server_type).await,
            Self::Proxypanel(p) => p.pull(node_id, server_type).await,
            Self::Ppanel(p) => p.pull(node_id, server_type).await,
            Self::V2raysocks(p) => p.pull(node_id, server_type).await,
            Self::SogaV1(p) => p.pull(node_id, server_type).await,
        }
    }

    /// Submit accumulated user traffic, alive client IPs, and audit trigger logs.
    pub async fn submit(
        &self,
        node_id: u32,
        server_type: ServerType,
        batch: &SubmitBatch,
    ) -> Result<()> {
        match self {
            Self::SspanelWebapi(p) => p.submit(node_id, server_type, batch).await,
            Self::SspanelDb(p) => p.submit(node_id, server_type, batch).await,
            Self::V2board(p) => p.submit(node_id, server_type, batch).await,
            Self::Xiaov2board(p) => p.submit(node_id, server_type, batch).await,
            Self::Xboard(p) => p.submit(node_id, server_type, batch).await,
            Self::WhmcsWebapi(p) => p.submit(node_id, server_type, batch).await,
            Self::WhmcsDb(p) => p.submit(node_id, server_type, batch).await,
            Self::Proxypanel(p) => p.submit(node_id, server_type, batch).await,
            Self::Ppanel(p) => p.submit(node_id, server_type, batch).await,
            Self::V2raysocks(p) => p.submit(node_id, server_type, batch).await,
            Self::SogaV1(p) => p.submit(node_id, server_type, batch).await,
        }
    }

    /// Submit host CPU, memory, swap, disk, load, and network telemetry.
    pub async fn submit_status(
        &self,
        node_id: u32,
        server_type: ServerType,
        status: &NodeStatusReport,
    ) -> Result<()> {
        match self {
            Self::SspanelWebapi(p) => p.submit_status(node_id, server_type, status).await,
            Self::SspanelDb(p) => p.submit_status(node_id, server_type, status).await,
            Self::V2board(p) => p.submit_status(node_id, server_type, status).await,
            Self::Xiaov2board(p) => p.submit_status(node_id, server_type, status).await,
            Self::Xboard(p) => p.submit_status(node_id, server_type, status).await,
            Self::WhmcsWebapi(p) => p.submit_status(node_id, server_type, status).await,
            Self::WhmcsDb(p) => p.submit_status(node_id, server_type, status).await,
            Self::Proxypanel(p) => p.submit_status(node_id, server_type, status).await,
            Self::Ppanel(p) => p.submit_status(node_id, server_type, status).await,
            Self::V2raysocks(p) => p.submit_status(node_id, server_type, status).await,
            Self::SogaV1(p) => p.submit_status(node_id, server_type, status).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap as StdHashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use parking_lot::Mutex;
    use soga_config::{CliArgs, load_with_env};
    use soga_proxy::RangeParam;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const ALL_PROTOCOLS: [ServerType; 9] = [
        ServerType::Vmess,
        ServerType::Vless,
        ServerType::Trojan,
        ServerType::Ss,
        ServerType::Ssr,
        ServerType::Hysteria,
        ServerType::Anytls,
        ServerType::Mieru,
        ServerType::Socks,
    ];

    fn make_conf(extra_lines: &str) -> Conf {
        let base = format!("node_id=1\n{extra_lines}");
        load_with_env(&CliArgs::default(), Some(&base), &[]).expect("load test conf")
    }

    #[derive(Clone, Debug)]
    struct RecordedReq {
        method: String,
        target: String,
        headers: StdHashMap<String, String>,
        body: String,
    }

    struct MockRouteResp {
        etag: Option<&'static str>,
        body: String,
    }

    async fn read_raw_http_request(stream: &mut TcpStream) -> Option<RecordedReq> {
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 1024];
        let mut expected_total: Option<usize> = None;

        loop {
            let n = match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            buf.extend_from_slice(&chunk[..n]);

            if expected_total.is_none()
                && let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let body_start = hdr_end + 4;
                let hdr_text = String::from_utf8_lossy(&buf[..hdr_end]);
                let clen = hdr_text
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                expected_total = Some(body_start + clen);
            }

            if let Some(tot) = expected_total
                && buf.len() >= tot
            {
                break;
            }
        }

        let hdr_end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
        let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
        let mut lines = hdr_str.lines();
        let req_line = lines.next()?;
        let mut parts = req_line.split_whitespace();
        let method = parts.next()?.to_owned();
        let target = parts.next()?.to_owned();

        let mut headers = StdHashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }

        let body = String::from_utf8_lossy(&buf[hdr_end + 4..]).into_owned();
        Some(RecordedReq {
            method,
            target,
            headers,
            body,
        })
    }

    async fn spawn_etag_mock_server<F>(
        handler: F,
    ) -> (
        String,
        Arc<Mutex<Vec<RecordedReq>>>,
        Arc<AtomicUsize>,
        tokio::sync::oneshot::Sender<()>,
    )
    where
        F: Fn(&RecordedReq) -> MockRouteResp + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock server");
        let addr = listener.local_addr().expect("mock local_addr");
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let count_304 = Arc::new(AtomicUsize::new(0));
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

        let rec_clone = Arc::clone(&recorded);
        let c304_clone = Arc::clone(&count_304);
        let handler = Arc::new(handler);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut sock, _)) = accepted else { break };
                        let rec = Arc::clone(&rec_clone);
                        let c304 = Arc::clone(&c304_clone);
                        let h = Arc::clone(&handler);
                        tokio::spawn(async move {
                            if let Some(req) = read_raw_http_request(&mut sock).await {
                                rec.lock().push(req.clone());
                                let route_resp = h(&req);
                                let resp_bytes = if req.method == "GET"
                                    && let Some(etag) = route_resp.etag
                                    && req.headers.get("if-none-match").map(String::as_str) == Some(etag)
                                {
                                    c304.fetch_add(1, Ordering::SeqCst);
                                    format!(
                                        "HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    ).into_bytes()
                                } else if let Some(etag) = route_resp.etag {
                                    format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: {etag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                        route_resp.body.len(),
                                        route_resp.body
                                    ).into_bytes()
                                } else {
                                    format!(
                                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                        route_resp.body.len(),
                                        route_resp.body
                                    ).into_bytes()
                                };
                                let _ = sock.write_all(&resp_bytes).await;
                                let _ = sock.shutdown().await;
                            }
                        });
                    }
                }
            }
        });

        (format!("http://{addr}/"), recorded, count_304, stop_tx)
    }

    #[test]
    fn test_uuid_to_credential_3_bitmasks_and_mbps_conversion() {
        let u = "b831381d-6324-4d53-ad4f-8cda48b30811".to_owned();

        // Bitmask 0x03 -> Uuid
        assert_eq!(
            uuid_to_credential(ServerType::Vmess, u.clone()),
            PanelCredential::Uuid(u.clone())
        );
        assert_eq!(
            uuid_to_credential(ServerType::Vless, u.clone()),
            PanelCredential::Uuid(u.clone())
        );

        // Bitmask 0x7C -> Password
        for st in [
            ServerType::Trojan,
            ServerType::Ss,
            ServerType::Ssr,
            ServerType::Hysteria,
            ServerType::Anytls,
        ] {
            assert_eq!(
                uuid_to_credential(st, u.clone()),
                PanelCredential::Password(u.clone()),
                "expected Password for {st}"
            );
        }

        // Mieru & Socks -> UserPass { username: uuid, password: uuid }
        for st in [ServerType::Mieru, ServerType::Socks] {
            assert_eq!(
                uuid_to_credential(st, u.clone()),
                PanelCredential::UserPass {
                    username: u.clone(),
                    password: u.clone(),
                },
                "expected UserPass for {st}"
            );
        }

        assert_eq!(mbps_to_bps(0.0), 0);
        assert_eq!(mbps_to_bps(-15.0), 0);
        assert_eq!(mbps_to_bps(1.0), 131_072);
        assert_eq!(mbps_to_bps(100.0), 13_107_200);
    }

    #[tokio::test]
    async fn test_exact_11x9_panel_protocol_matrix_and_dj_rejection() {
        // 1. `PanelType::Dj` unconditionally rejected for both webapi and db
        let dj_web = make_conf("type=dj\napi=webapi\nwebapi_url=http://127.0.0.1/\nwebapi_key=k");
        assert_eq!(
            Panel::new(&dj_web).unwrap_err().to_string(),
            "panel type dj with this api is not supported"
        );
        let dj_db = make_conf("type=dj\napi=db\ndb_host=127.0.0.1\ndb_name=d\ndb_user=u");
        assert_eq!(
            Panel::new(&dj_db).unwrap_err().to_string(),
            "panel type dj with this api is not supported"
        );

        // 2. WebAPI-only panels reject `api=db`
        for ptype in [
            "v2board",
            "xiaov2board",
            "xboard",
            "proxypanel",
            "ppanel",
            "v2raysocks",
            "soga-v1",
        ] {
            let c = make_conf(&format!(
                "type={ptype}\napi=db\ndb_host=127.0.0.1\ndb_name=soga\ndb_user=root"
            ));
            assert_eq!(
                Panel::new(&c).unwrap_err().to_string(),
                format!("panel type {ptype} with this api is not supported")
            );
        }

        // 3. Exact 11 × 9 Matrix:
        // Columns: [vmess, vless, trojan, ss, ssr, hysteria, anytls, mieru, socks]
        struct MatrixRow<'a> {
            label: &'a str,
            conf_str: &'a str,
            expected: [bool; 9],
            err_prefix: &'a str,
        }

        let rows = [
            MatrixRow {
                label: "soga-v1",
                conf_str: "type=soga-v1\napi=webapi\nwebapi_url=http://127.0.0.1:9/\nwebapi_key=k",
                expected: [true, true, true, true, true, true, true, true, true],
                err_prefix: "",
            },
            MatrixRow {
                label: "xboard",
                conf_str: "type=xboard\napi=webapi\nwebapi_url=http://127.0.0.1:9/\nwebapi_key=k",
                expected: [true, true, true, true, false, true, true, true, true],
                err_prefix: "xboard does not support ",
            },
            MatrixRow {
                label: "ppanel",
                conf_str: "type=ppanel\napi=webapi\nwebapi_url=http://127.0.0.1:9/\nwebapi_key=k",
                expected: [true, true, true, true, true, true, true, true, false],
                err_prefix: "ppanel does not support ",
            },
            MatrixRow {
                label: "xiaov2board",
                conf_str: "type=xiaov2board\napi=webapi\nwebapi_url=http://127.0.0.1:9/\nwebapi_key=k",
                expected: [true, true, true, true, false, true, true, false, false],
                err_prefix: "xiaov2board does not support ",
            },
            MatrixRow {
                label: "xiaov2board(v2node)",
                conf_str: "type=xiaov2board\nsub_type=v2node\napi=webapi\nwebapi_url=http://127.0.0.1:9/\nwebapi_key=k",
                expected: [true, true, true, true, false, true, true, false, false],
                err_prefix: "xiaov2board does not support ",
            },
            MatrixRow {
                label: "v2board",
                conf_str: "type=v2board\napi=webapi\nwebapi_url=http://127.0.0.1:9/\nwebapi_key=k",
                expected: [true, false, true, true, false, false, false, false, false],
                err_prefix: "v2board does not support ",
            },
            MatrixRow {
                label: "sspanel-webapi",
                conf_str: "type=sspanel-uim\napi=webapi\nwebapi_url=http://127.0.0.1:9/\nwebapi_key=k",
                expected: [true, false, true, true, true, false, false, false, false],
                err_prefix: "sspanel-uim does not support ",
            },
            MatrixRow {
                label: "sspanel-db",
                conf_str: "type=sspanel-uim\napi=db\ndb_host=127.0.0.1\ndb_name=sspanel\ndb_user=root",
                expected: [true, false, true, true, true, false, false, false, false],
                err_prefix: "sspanel-uim does not support ",
            },
            MatrixRow {
                label: "proxypanel",
                conf_str: "type=proxypanel\napi=webapi\nwebapi_url=http://127.0.0.1:9/\nwebapi_key=k",
                expected: [true, false, true, false, true, false, false, false, false],
                err_prefix: "proxypanel does not support ",
            },
            MatrixRow {
                label: "v2raysocks",
                conf_str: "type=v2raysocks\napi=webapi\nwebapi_url=http://127.0.0.1:9/\nwebapi_key=k",
                expected: [true, true, true, true, false, false, false, false, false],
                err_prefix: "v2raysocks does not support ",
            },
            MatrixRow {
                label: "whmcs-webapi",
                conf_str: "type=whmcs\napi=webapi\nwebapi_url=http://127.0.0.1:9/\nwebapi_key=k",
                expected: [true, false, true, true, false, false, false, false, false],
                err_prefix: "whmcs webapi does not support ",
            },
            MatrixRow {
                label: "whmcs-db",
                conf_str: "type=whmcs\napi=db\ndb_host=127.0.0.1\ndb_name=whmcs\ndb_user=root",
                expected: [true, false, true, true, true, false, false, false, false],
                err_prefix: "whmcs does not support ",
            },
        ];

        for row in rows {
            let conf = make_conf(row.conf_str);
            let panel = Panel::new(&conf).unwrap_or_else(|e| panic!("init {}: {e}", row.label));
            for (idx, &proto) in ALL_PROTOCOLS.iter().enumerate() {
                assert_eq!(
                    panel.supports_protocol(proto),
                    row.expected[idx],
                    "matrix mismatch for {} × {}",
                    row.label,
                    proto
                );
                if !row.expected[idx] {
                    let pull_err = panel.pull(1, proto).await.unwrap_err().to_string();
                    let expected_msg = format!("{}{}", row.err_prefix, proto);
                    assert_eq!(
                        pull_err, expected_msg,
                        "unexpected rejection message for {} × {}",
                        row.label, proto
                    );
                }
            }
        }
    }

    #[test]
    fn test_soga_v1_tls_type_truth_table_all_9_protocols() {
        use crate::soga_v1::user::resolve_tls_and_ech;

        // Vmess & Socks: only explicit "tls" activates TLS (+ ech_key)
        for proto in [ServerType::Vmess, ServerType::Socks] {
            assert_eq!(resolve_tls_and_ech(proto, "", "ECH"), (TlsMode::None, "".into()));
            assert_eq!(resolve_tls_and_ech(proto, "none", "ECH"), (TlsMode::None, "".into()));
            assert_eq!(resolve_tls_and_ech(proto, "reality", "ECH"), (TlsMode::None, "".into()));
            assert_eq!(resolve_tls_and_ech(proto, "tls", "ECH"), (TlsMode::Tls, "ECH".into()));
        }

        // Vless: "tls" -> Tls+ECH, "reality" -> Reality+ECH, ""/"none" -> None
        assert_eq!(
            resolve_tls_and_ech(ServerType::Vless, "", "ECH"),
            (TlsMode::None, "".into())
        );
        assert_eq!(
            resolve_tls_and_ech(ServerType::Vless, "tls", "ECH"),
            (TlsMode::Tls, "ECH".into())
        );
        assert_eq!(
            resolve_tls_and_ech(ServerType::Vless, "reality", "ECH"),
            (TlsMode::Reality, "ECH".into())
        );

        // Trojan & Anytls: default "" -> Tls+ECH, "none" -> None, "reality" -> Reality
        for proto in [ServerType::Trojan, ServerType::Anytls] {
            assert_eq!(resolve_tls_and_ech(proto, "", "ECH"), (TlsMode::Tls, "ECH".into()));
            assert_eq!(resolve_tls_and_ech(proto, "tls", "ECH"), (TlsMode::Tls, "ECH".into()));
            assert_eq!(resolve_tls_and_ech(proto, "none", "ECH"), (TlsMode::None, "".into()));
            assert_eq!(
                resolve_tls_and_ech(proto, "reality", "ECH"),
                (TlsMode::Reality, "".into())
            );
        }

        // Hysteria: always Tls+ECH
        for t in ["", "none", "tls", "reality"] {
            assert_eq!(
                resolve_tls_and_ech(ServerType::Hysteria, t, "ECH"),
                (TlsMode::Tls, "ECH".into())
            );
        }

        // Ss, Ssr, Mieru: always None
        for proto in [ServerType::Ss, ServerType::Ssr, ServerType::Mieru] {
            assert_eq!(resolve_tls_and_ech(proto, "tls", "ECH"), (TlsMode::None, "".into()));
        }
    }

    #[tokio::test]
    async fn test_soga_v1_etag_200_304_xhttp_ech_socks_and_submit() {
        let (base_url, recorded, count_304, stop_tx) = spawn_etag_mock_server(|req| {
            let node_type = req
                .headers
                .get("node-type")
                .map(String::as_str)
                .unwrap_or("");

            match (req.method.as_str(), req.target.as_str()) {
                ("GET", "/api/v1/node") => {
                    if node_type == "socks" {
                        MockRouteResp {
                            etag: Some("\"node-socks-v1\""),
                            body: r#"{"code":0,"message":"ok","data":{"basic":{"pull_interval":45,"push_interval":30,"speed_limit":10},"config":{"port":1080,"tls_type":"tls","ech_key":"SOCKS_ECH_PEM"}}}"#.into(),
                        }
                    } else {
                        MockRouteResp {
                            etag: Some("\"node-vless-v1\""),
                            body: r#"{"code":0,"message":"ok","data":{"basic":{"pull_interval":60,"push_interval":60,"speed_limit":50},"config":{"port":443,"stream_type":"xhttp","tls_type":"tls","ech_key":"VLESS_ECH_KEY","flow":"xtls-rprx-vision","decryption":"mlkem768x25519plus.native.0rtt.100-200.PRIV","xhttp_settings":{"path":"/xh","host":"cdn.example.com","mode":"packet-up","extra":{"xPaddingBytes":"100-1000","noSSEHeader":true}}}}}"#.into(),
                        }
                    }
                }
                ("GET", "/api/v1/users") => {
                    if node_type == "socks" {
                        MockRouteResp {
                            etag: Some("\"users-socks-v1\""),
                            body: r#"{"code":0,"message":"ok","data":[{"id":101,"username":"alice","password":"secret","speed_limit":20,"device_limit":2,"tcp_limit":32},{"id":102,"username":"missing_pass","password":""}]}"#.into(),
                        }
                    } else {
                        MockRouteResp {
                            etag: Some("\"users-vless-v1\""),
                            body: r#"{"code":0,"message":"ok","data":[{"id":1001,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","speed_limit":100,"device_limit":3,"tcp_limit":64}]}"#.into(),
                        }
                    }
                }
                ("GET", "/api/v1/audit_rules") => MockRouteResp {
                    etag: Some("\"rules-v1\""),
                    body: r#"{"code":0,"message":"ok","data":[{"id":7,"rule":"(?i)torrent"}]}"#.into(),
                },
                ("GET", "/api/v1/white_list") => MockRouteResp {
                    etag: Some("\"wl-v1\""),
                    body: r#"{"code":0,"message":"ok","data":["microsoft.com","apple.com"]}"#.into(),
                },
                ("POST", _) => MockRouteResp {
                    etag: None,
                    body: r#"{"code":0,"message":"ok"}"#.into(),
                },
                _ => MockRouteResp {
                    etag: None,
                    body: r#"{"code":404,"message":"not found"}"#.into(),
                },
            }
        })
        .await;

        let conf = make_conf(&format!(
            "type=soga-v1\napi=webapi\nwebapi_url={base_url}\nwebapi_key=soga_secret_key"
        ));
        let panel = Panel::new(&conf).expect("init soga-v1");

        // Pull #1 (VLESS node 1) -> 200 OK
        let data1 = panel.pull(1, ServerType::Vless).await.expect("vless pull 1");
        assert_eq!(data1.node.port, 443);
        assert_eq!(data1.node.transport, TransportKind::Xhttp);
        assert_eq!(data1.node.tls_mode, TlsMode::Tls);
        assert_eq!(data1.node.ech_key, "VLESS_ECH_KEY");
        assert_eq!(data1.node.flow, "xtls-rprx-vision");
        assert_eq!(
            data1.node.decryption,
            "mlkem768x25519plus.native.0rtt.100-200.PRIV"
        );
        let xh = data1.node.xhttp.as_ref().expect("xhttp config");
        assert_eq!(xh.path, "/xh");
        assert_eq!(xh.host, "cdn.example.com");
        assert_eq!(xh.mode, "packet-up");
        assert_eq!(xh.extra.x_padding_bytes, Some(RangeParam::range(100, 1000)));
        assert!(xh.extra.no_sse_header);
        assert_eq!(data1.users.len(), 1);
        assert_eq!(data1.users[0].tcp_limit, 64);
        assert_eq!(data1.audit_rules.len(), 1);
        assert_eq!(data1.white_list, vec!["microsoft.com", "apple.com"]);
        assert_eq!(count_304.load(Ordering::SeqCst), 0);

        // Pull #2 (VLESS node 1) -> all 4 GETs hit 304 Not Modified!
        let data2 = panel.pull(1, ServerType::Vless).await.expect("vless pull 2");
        assert_eq!(data1, data2);
        assert_eq!(count_304.load(Ordering::SeqCst), 4);

        // Pull SOCKS5 on same node_id=1 -> isolated ETag cache, does NOT collide with VLESS!
        let socks_data = panel.pull(1, ServerType::Socks).await.expect("socks pull");
        assert_eq!(socks_data.node.port, 1080);
        assert_eq!(socks_data.node.tls_mode, TlsMode::Tls);
        assert_eq!(socks_data.node.ech_key, "SOCKS_ECH_PEM");
        assert_eq!(socks_data.pull_interval_secs, Some(45));
        assert_eq!(socks_data.push_interval_secs, Some(30));
        // User 102 without password was strictly rejected!
        assert_eq!(socks_data.users.len(), 1);
        assert_eq!(
            socks_data.users[0].credential,
            PanelCredential::UserPass {
                username: "alice".into(),
                password: "secret".into(),
            }
        );

        // Submit traffic, alive_ip, audit_log & status
        let batch = SubmitBatch {
            traffic: vec![TrafficRecord {
                user_id: 1001,
                up: 1024,
                down: 4096,
            }],
            alive_ips: vec![AliveIpRecord {
                user_id: 1001,
                ips: vec!["203.0.113.1".into()],
            }],
            audit_logs: vec![AuditLogRecord {
                user_id: 1001,
                audit_id: 7,
            }],
        };
        panel
            .submit(1, ServerType::Vless, &batch)
            .await
            .expect("submit batch");
        let status = NodeStatusReport {
            cpu: 25.5,
            mem_used: 1024,
            mem_total: 4096,
            swap_used: 0,
            swap_total: 1024,
            disk_used: 2048,
            disk_total: 8192,
            uptime: 9999,
            ..Default::default()
        };
        panel
            .submit_status(1, ServerType::Vless, &status)
            .await
            .expect("submit status");

        let reqs = recorded.lock();
        let traffic_req = reqs
            .iter()
            .find(|r| r.target == "/api/v1/traffic")
            .expect("traffic POST");
        assert_eq!(
            traffic_req.headers.get("api-key").map(String::as_str),
            Some("soga_secret_key")
        );
        assert_eq!(
            traffic_req.headers.get("node-id").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            traffic_req.headers.get("node-type").map(String::as_str),
            Some("vless")
        );
        assert_eq!(traffic_req.body, r#"[{"id":1001,"u":1024,"d":4096}]"#);

        let status_req = reqs
            .iter()
            .find(|r| r.target == "/api/v1/status")
            .expect("status POST");
        let status_json: serde_json::Value = serde_json::from_str(&status_req.body).unwrap();
        assert_eq!(status_json["uptime"], 9999);
        assert_eq!(status_json["mem"]["used"], 1024);

        let _ = stop_tx.send(());
    }

    #[tokio::test]
    async fn test_xboard_etag_cert_config_ech_socks_and_status() {
        let (base_url, recorded, count_304, stop_tx) = spawn_etag_mock_server(|req| {
            if req.target.starts_with("/api/v1/server/UniProxy/config") {
                MockRouteResp {
                    etag: Some("\"xb-cfg-1\""),
                    body: r#"{
                        "server_port": 1443,
                        "tls": 1,
                        "server_name": "socks.example.com",
                        "tls_settings": {
                            "ech": { "enabled": true, "key": "XB_ECH_KEY" }
                        },
                        "cert_config": {
                            "cert_mode": "content",
                            "domain": "socks.example.com",
                            "cert_content": "-----BEGIN CERTIFICATE-----\nMIIB...",
                            "key_content": "-----BEGIN PRIVATE KEY-----\nMIGH..."
                        },
                        "base_config": { "pull_interval": 90, "push_interval": 75 },
                        "routes": [
                            { "id": 3, "match": ["protocol:bittorrent", "keyword:casino"], "action": "block" },
                            { "id": 4, "match": ["openai.com"], "action": "dns", "action_value": "1.1.1.1" }
                        ]
                    }"#.into(),
                }
            } else if req.target.starts_with("/api/v1/server/UniProxy/user") {
                MockRouteResp {
                    etag: Some("\"xb-usr-1\""),
                    body: r#"{"users":[{"id":88,"uuid":"socks-token-88","speed_limit":50,"device_limit":4}]}"#.into(),
                }
            } else {
                MockRouteResp {
                    etag: None,
                    body: r#"{"data":true}"#.into(),
                }
            }
        })
        .await;

        let conf = make_conf(&format!(
            "type=xboard\napi=webapi\nwebapi_url={base_url}\nwebapi_key=xb_tok"
        ));
        let panel = Panel::new(&conf).expect("init xboard");

        let d1 = panel.pull(5, ServerType::Socks).await.expect("xboard pull 1");
        assert_eq!(d1.node.port, 1443);
        assert_eq!(d1.node.tls_mode, TlsMode::Tls);
        assert_eq!(d1.node.ech_key, "XB_ECH_KEY");
        assert_eq!(d1.node.cert_mode_override.as_deref(), Some("content"));
        assert!(d1.node.panel_cert_pem.as_deref().unwrap().contains("BEGIN CERTIFICATE"));
        assert!(d1.node.forbidden_bit_torrent);
        assert_eq!(d1.node.dns_routes.len(), 1);
        assert_eq!(d1.node.dns_routes[0].dns, "1.1.1.1");
        assert_eq!(
            d1.users[0].credential,
            PanelCredential::UserPass {
                username: "socks-token-88".into(),
                password: "socks-token-88".into(),
            }
        );

        // Second pull hits 304 on both config & user
        let d2 = panel.pull(5, ServerType::Socks).await.expect("xboard pull 2");
        assert_eq!(d1, d2);
        assert_eq!(count_304.load(Ordering::SeqCst), 2);

        let batch = SubmitBatch {
            traffic: vec![TrafficRecord {
                user_id: 88,
                up: 100,
                down: 200,
            }],
            alive_ips: vec![AliveIpRecord {
                user_id: 88,
                ips: vec!["198.51.100.9".into()],
            }],
            audit_logs: Vec::new(),
        };
        panel.submit(5, ServerType::Socks, &batch).await.unwrap();
        panel
            .submit_status(
                5,
                ServerType::Socks,
                &NodeStatusReport {
                    cpu: 10.0,
                    mem_used: 512,
                    mem_total: 1024,
                    uptime: 12345,
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let reqs = recorded.lock();
        let push_req = reqs
            .iter()
            .find(|r| r.target.contains("/UniProxy/push?"))
            .expect("push req");
        assert!(push_req.target.contains("node_type=socks"));
        assert_eq!(push_req.body, r#"{"88":[100,200]}"#);

        let status_req = reqs
            .iter()
            .find(|r| r.target.contains("/UniProxy/status?"))
            .expect("status req");
        let sjson: serde_json::Value = serde_json::from_str(&status_req.body).unwrap();
        // Xboard status explicitly omits `uptime`
        assert!(sjson.get("uptime").is_none());
        assert_eq!(sjson["mem"]["total"], 1024);

        let _ = stop_tx.send(());
    }

    #[tokio::test]
    async fn test_ppanel_v3_hybrid_v2_config_v1_user_etag_and_ms_status() {
        let (base_url, recorded, count_304, stop_tx) = spawn_etag_mock_server(|req| {
            if req.target.starts_with("/v2/server/9?") {
                MockRouteResp {
                    etag: Some("\"pp-v2-cfg\""),
                    body: r#"{
                        "code": 200,
                        "message": "ok",
                        "data": {
                            "basic": { "pull_interval": 40, "push_interval": 50 },
                            "rules": [
                                { "type": "block", "regex": ["(?i)spam"], "protocols": ["bittorrent"] }
                            ],
                            "protocols": [
                                {
                                    "protocol": "vless",
                                    "enable": true,
                                    "port": 8443,
                                    "transport": "xhttp",
                                    "path": "/pp",
                                    "host": "pp.example.com",
                                    "xhttp_mode": "auto",
                                    "xhttp_extra": "{\"xPaddingBytes\":\"50-200\"}",
                                    "security": "reality",
                                    "sni": "www.microsoft.com",
                                    "reality_server_addr": "www.microsoft.com",
                                    "reality_server_port": 443,
                                    "reality_private_key": "PP_REALITY_PRIV",
                                    "reality_short_id": "abcd1234",
                                    "flow": "xtls-rprx-vision",
                                    "encryption": "mlkem768x25519plus",
                                    "encryption_mode": "native",
                                    "encryption_ticket": "0rtt",
                                    "encryption_server_padding": "100-500",
                                    "encryption_private_key": "PP_MLKEM_PRIV"
                                },
                                {
                                    "protocol": "mieru",
                                    "enable": true,
                                    "port": 2099,
                                    "transport": "UDP",
                                    "security": "none",
                                    "traffic_pattern": "CAESBAgBEAI="
                                },
                                {
                                    "protocol": "anytls",
                                    "enable": false,
                                    "port": 9443
                                }
                            ]
                        }
                    }"#.into(),
                }
            } else if req.target.starts_with("/v1/server/user?") {
                MockRouteResp {
                    etag: Some("\"pp-v1-usr\""),
                    body: r#"{"code":200,"data":{"users":[{"id":77,"uuid":"pp-uuid-77","speed_limit":80,"device_limit":2}]}}"#.into(),
                }
            } else {
                MockRouteResp {
                    etag: None,
                    body: r#"{"code":200,"message":"ok"}"#.into(),
                }
            }
        })
        .await;

        let conf = make_conf(&format!(
            "type=ppanel\napi=webapi\nwebapi_url={base_url}\nwebapi_key=pp_secret"
        ));
        let panel = Panel::new(&conf).expect("init ppanel");

        // 1. VLESS pull via `/v2/server/9` + `/v1/server/user`
        let vless = panel.pull(9, ServerType::Vless).await.expect("ppanel vless");
        assert_eq!(vless.node.port, 8443);
        assert_eq!(vless.node.transport, TransportKind::Xhttp);
        assert_eq!(vless.node.tls_mode, TlsMode::Reality);
        assert_eq!(vless.node.dest, "www.microsoft.com:443");
        assert_eq!(vless.node.private_key, "PP_REALITY_PRIV");
        assert_eq!(
            vless.node.decryption,
            "mlkem768x25519plus.native.0rtt.100-500.PP_MLKEM_PRIV"
        );
        assert!(vless.node.forbidden_bit_torrent);
        assert_eq!(vless.audit_rules.len(), 1);

        // Second pull hits 304
        let vless2 = panel.pull(9, ServerType::Vless).await.expect("ppanel vless 304");
        assert_eq!(vless, vless2);
        assert_eq!(count_304.load(Ordering::SeqCst), 2);

        // 2. Mieru UDP support (v3.1.0 new!)
        let mieru = panel.pull(9, ServerType::Mieru).await.expect("ppanel mieru");
        assert_eq!(mieru.node.port, 2099);
        assert_eq!(mieru.node.mieru_transport, MieruTransport::Udp);
        assert_eq!(mieru.node.traffic_pattern, "CAESBAgBEAI=");
        assert_eq!(
            mieru.users[0].credential,
            PanelCredential::UserPass {
                username: "pp-uuid-77".into(),
                password: "pp-uuid-77".into(),
            }
        );

        // 3. Disabled protocol returns `"anytls is not enabled on the server"`
        let disabled_err = panel.pull(9, ServerType::Anytls).await.unwrap_err().to_string();
        assert_eq!(disabled_err, "anytls is not enabled on the server");

        // 4. Hysteria query parameter uses `"hysteria2"` (with trailing 2)
        if let Panel::Ppanel(ref pp) = *panel {
            let hy_url = pp
                .build_v1_url(9, ServerType::Hysteria, "user")
                .unwrap()
                .to_string();
            assert!(hy_url.contains("protocol=hysteria2"));
        }

        // 5. Submit & millisecond `updated_at` status
        panel
            .submit(
                9,
                ServerType::Vless,
                &SubmitBatch {
                    traffic: vec![TrafficRecord {
                        user_id: 77,
                        up: 500,
                        down: 1500,
                    }],
                    alive_ips: vec![AliveIpRecord {
                        user_id: 77,
                        ips: vec!["203.0.113.77".into()],
                    }],
                    audit_logs: Vec::new(),
                },
            )
            .await
            .expect("ppanel submit");

        panel
            .submit_status(
                9,
                ServerType::Vless,
                &NodeStatusReport {
                    cpu: 12.5,
                    mem_used: 256,
                    mem_total: 1024,
                    disk_used: 100,
                    disk_total: 500,
                    ..Default::default()
                },
            )
            .await
            .expect("ppanel status");

        let reqs = recorded.lock();
        let v2_req = reqs
            .iter()
            .find(|r| r.target.starts_with("/v2/server/9?"))
            .expect("v2 req");
        assert_eq!(v2_req.target, "/v2/server/9?secret_key=pp_secret");

        let st_req = reqs
            .iter()
            .find(|r| r.target.starts_with("/v1/server/status?"))
            .expect("ppanel status req");
        let st_json: serde_json::Value = serde_json::from_str(&st_req.body).unwrap();
        assert_eq!(st_json["mem"], 25.0);
        assert_eq!(st_json["disk"], 20.0);
        // Millisecond timestamp > 1_700_000_000_000
        assert!(st_json["updated_at"].as_u64().unwrap() > 1_700_000_000_000);

        let _ = stop_tx.send(());
    }

    #[tokio::test]
    async fn test_xiaov2board_v2node_mlkem_assembly_and_protocol_crosscheck() {
        let (base_url, recorded, count_304, stop_tx) = spawn_etag_mock_server(|req| {
            if req.target.starts_with("/api/v2/server/config?") {
                MockRouteResp {
                    etag: Some("\"xiao-v2-cfg\""),
                    body: r#"{
                        "protocol": "vless",
                        "server_port": 443,
                        "network": "splithttp",
                        "network_settings": { "path": "/split", "host": "xiao.example.com" },
                        "tls": 1,
                        "ech": "custom",
                        "ech_key": "XIAO_CUSTOM_ECH",
                        "tls_settings": {
                            "server_name": "xiao.example.com",
                            "cert_mode": "remote",
                            "tls_cert": "CERT_PEM_DATA",
                            "tls_key": "KEY_PEM_DATA"
                        },
                        "encryption": "mlkem768x25519plus",
                        "encryption_settings": {
                            "mode": "",
                            "ticket": "",
                            "server_padding": "64-256",
                            "private_key": "XIAO_PQ_KEY"
                        }
                    }"#.into(),
                }
            } else if req.target.starts_with("/api/v1/server/UniProxy/user?") {
                MockRouteResp {
                    etag: Some("\"xiao-usr\""),
                    body: r#"{"users":[{"id":9,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","speed_limit":0,"device_limit":0}]}"#.into(),
                }
            } else {
                MockRouteResp {
                    etag: None,
                    body: r#"{"data":true}"#.into(),
                }
            }
        })
        .await;

        let conf = make_conf(&format!(
            "type=xiaov2board\nsub_type=v2node\napi=webapi\nwebapi_url={base_url}\nwebapi_key=xk"
        ));
        let panel = Panel::new(&conf).expect("init xiaov2board v2node");

        let d1 = panel.pull(3, ServerType::Vless).await.expect("xiao vless pull");
        assert_eq!(d1.node.transport, TransportKind::Xhttp);
        assert_eq!(d1.node.ech_key, "XIAO_CUSTOM_ECH");
        assert_eq!(d1.node.cert_mode_override.as_deref(), Some("content"));
        assert_eq!(d1.node.panel_cert_pem.as_deref(), Some("CERT_PEM_DATA"));
        assert_eq!(
            d1.node.decryption,
            "mlkem768x25519plus.native.0rtt.64-256.XIAO_PQ_KEY"
        );

        // Second pull hits 304
        let _ = panel.pull(3, ServerType::Vless).await.expect("xiao 304");
        assert_eq!(count_304.load(Ordering::SeqCst), 2);

        // Mismatched `server_type = Trojan` against `"protocol": "vless"` fails cross-check!
        let mismatch = panel.pull(3, ServerType::Trojan).await.unwrap_err().to_string();
        assert_eq!(
            mismatch,
            "v2node protocol 'vless' does not match server_type trojan"
        );

        let reqs = recorded.lock();
        assert!(
            reqs.iter()
                .any(|r| r.target == "/api/v2/server/config?token=xk&node_id=3&node_type=v2node")
        );
        assert!(reqs.iter().any(
            |r| r.target == "/api/v1/server/UniProxy/user?token=xk&node_id=3&node_type=v2node"
        ));

        let _ = stop_tx.send(());
    }

    #[tokio::test]
    async fn test_sspanel_dual_node_parser_webapi_etag_and_uuid_v3_derivation() {
        let (base_url, recorded, count_304, stop_tx) = spawn_etag_mock_server(|req| {
            if req.target.starts_with("/mod_mu/nodes/1/info?") && req.method == "GET" {
                MockRouteResp {
                    etag: Some("\"ssp-node-1\""),
                    body: r#"{"ret":1,"data":{"server":"hk.example.com;443;0;tls;ws;path=/v2|host=cdn.hk.example.com|inside_port=10443","node_speedlimit":200,"traffic_rate":1.5}}"#.into(),
                }
            } else if req.target.starts_with("/mod_mu/nodes/2/info?") && req.method == "GET" {
                MockRouteResp {
                    etag: Some("\"ssp-node-2\""),
                    body: r#"{"ret":1,"data":{"server":"ss.example.com","custom_config":{"offset_port_node":"8388","method":"2022-blake3-aes-128-gcm","server_key":"SERVER_PSK_B64","obfs":"simple_obfs_http","host":"bing.com","path":"/"},"node_speedlimit":0,"traffic_rate":1.0}}"#.into(),
                }
            } else if req.target.starts_with("/mod_mu/users?") {
                MockRouteResp {
                    etag: Some("\"ssp-users\""),
                    body: r#"{"ret":1,"data":[{"id":10,"passwd":"legacy_password","uuid":"","port":10010,"method":"aes-256-gcm","protocol":"origin","obfs":"plain","is_multi_user":0,"node_speedlimit":50,"node_connector":3}]}"#.into(),
                }
            } else if req.target.starts_with("/mod_mu/func/detect_rules?") {
                MockRouteResp {
                    etag: Some("\"ssp-rules\""),
                    body: r#"{"ret":1,"data":[{"id":2,"regex":"(?i)mining","type":1}]}"#.into(),
                }
            } else {
                MockRouteResp {
                    etag: None,
                    body: r#"{"ret":1,"data":"ok"}"#.into(),
                }
            }
        })
        .await;

        let conf = make_conf(&format!(
            "type=sspanel-uim\napi=webapi\nwebapi_url={base_url}\nwebapi_key=mu_secret"
        ));
        let panel = Panel::new(&conf).expect("init sspanel webapi");

        // 1. Semicolon `server` string with `inside_port=10443` + legacy MD5 UUID v3 derivation
        let vm = panel.pull(1, ServerType::Vmess).await.expect("ssp vmess");
        assert_eq!(vm.node.port, 10443);
        assert_eq!(vm.node.transport, TransportKind::Ws);
        assert_eq!(vm.node.tls_mode, TlsMode::Tls);
        assert_eq!(vm.node.path, "/v2");
        assert_eq!(vm.node.host, "cdn.hk.example.com");
        assert_eq!(vm.node.speed_limit_bps, mbps_to_bps(200.0));
        assert_eq!(vm.users.len(), 1);
        if let PanelCredential::Uuid(ref derived) = vm.users[0].credential {
            assert!(uuid::Uuid::parse_str(derived).is_ok());
            assert_eq!(
                derived,
                &crate::sspanel::user::derive_sspanel_uuid_v3(10, "legacy_password")
            );
        } else {
            panic!("expected Uuid credential");
        }

        // ETag 304 on second pull
        let _ = panel.pull(1, ServerType::Vmess).await.expect("ssp vmess 304");
        assert_eq!(count_304.load(Ordering::SeqCst), 3);

        // 2. `custom_config` JSON for SS-2022 + Simple-Obfs
        let ss = panel.pull(2, ServerType::Ss).await.expect("ssp ss2022");
        assert_eq!(ss.node.port, 8388);
        assert_eq!(ss.node.cipher, "2022-blake3-aes-128-gcm");
        assert_eq!(ss.node.password, "SERVER_PSK_B64");
        assert_eq!(ss.node.ss_simple_obfs, SimpleObfsMode::Http);
        assert_eq!(ss.node.host, "bing.com");

        // 3. `mu_regex` expansion check
        let expanded = crate::sspanel::user::expand_mu_obfs_host(
            "%5m%id.%suffix",
            "microsoft.com",
            10,
            "legacy_password",
        );
        assert!(expanded.ends_with("10.microsoft.com"));
        assert_eq!(expanded.len(), 5 + 2 + 1 + "microsoft.com".len());

        // 4. Submit traffic, aliveip, detectlog & status
        panel
            .submit(
                1,
                ServerType::Vmess,
                &SubmitBatch {
                    traffic: vec![TrafficRecord {
                        user_id: 10,
                        up: 111,
                        down: 222,
                    }],
                    alive_ips: vec![AliveIpRecord {
                        user_id: 10,
                        ips: vec!["192.0.2.1".into()],
                    }],
                    audit_logs: vec![AuditLogRecord {
                        user_id: 10,
                        audit_id: 2,
                    }],
                },
            )
            .await
            .expect("ssp submit");
        panel
            .submit_status(
                1,
                ServerType::Vmess,
                &NodeStatusReport {
                    load1: 0.15,
                    load5: 0.10,
                    load15: 0.05,
                    uptime: 3600,
                    ..Default::default()
                },
            )
            .await
            .expect("ssp status");

        let reqs = recorded.lock();
        // ALL mod_mu requests carry `?key=mu_secret&node_id={id}`.
        let mod_mu_reqs: Vec<_> = reqs
            .iter()
            .filter(|r| r.target.starts_with("/mod_mu/"))
            .collect();
        assert!(!mod_mu_reqs.is_empty());
        for r in &mod_mu_reqs {
            assert!(
                r.target.contains("key=mu_secret") && r.target.contains("node_id="),
                "missing key or node_id query param on {}",
                r.target
            );
        }
        assert!(reqs.iter().any(|r| {
            r.method == "GET" && r.target == "/mod_mu/nodes/1/info?key=mu_secret&node_id=1"
        }));
        assert!(reqs.iter().any(|r| {
            r.method == "GET" && r.target == "/mod_mu/func/detect_rules?key=mu_secret&node_id=1"
        }));
        assert!(reqs.iter().any(|r| {
            r.method == "POST" && r.target == "/mod_mu/users/traffic?key=mu_secret&node_id=1"
        }));
        assert!(reqs.iter().any(|r| {
            r.method == "POST" && r.target == "/mod_mu/users/aliveip?key=mu_secret&node_id=1"
        }));
        assert!(reqs.iter().any(|r| {
            r.method == "POST" && r.target == "/mod_mu/users/detectlog?key=mu_secret&node_id=1"
        }));
        let status_post = reqs
            .iter()
            .find(|r| {
                r.method == "POST" && r.target == "/mod_mu/nodes/1/info?key=mu_secret&node_id=1"
            })
            .expect("ssp status POST");
        assert_eq!(status_post.body, r#"{"load":"0.15 0.10 0.05","uptime":3600}"#);

        let _ = stop_tx.send(());
    }

    #[tokio::test]
    async fn test_xiaov2board_alive_toleration_and_sspanel_ssr_nodes_and_status_toleration() {
        let (base_url, recorded, _count_304, stop_tx) = spawn_etag_mock_server(|req| {
            if req.target.starts_with("/mod_mu/nodes/5/info?") && req.method == "GET" {
                MockRouteResp {
                    etag: Some("\"ssr-info\""),
                    body: r#"{"ret":1,"data":{"server":"","node_speedlimit":100,"traffic_rate":1.0}}"#.into(),
                }
            } else if req.target.starts_with("/mod_mu/nodes?") && req.method == "GET" {
                MockRouteResp {
                    etag: Some("\"ssr-nodes\""),
                    body: r#"{"ret":1,"data":[{"id":5,"server":"ssr.hk.example.com;18389","sort":9}]}"#.into(),
                }
            } else if req.target.starts_with("/mod_mu/users?") {
                MockRouteResp {
                    etag: Some("\"ssr-users\""),
                    body: r#"{"ret":1,"data":[{"id":1,"passwd":"bad_carrier_no_port","port":0,"method":"aes-256-cfb","protocol":"origin","obfs":"http_simple","is_multi_user":1},{"id":2,"passwd":"carrier_pw","port":18389,"method":"aes-256-cfb","protocol":"auth_aes128_md5","obfs":"http_simple","is_multi_user":1},{"id":10,"passwd":"user10_pw","port":10010,"method":"aes-256-cfb","protocol":"auth_aes128_md5","obfs":"http_simple","is_multi_user":0,"node_speedlimit":20,"node_connector":2}]}"#.into(),
                }
            } else if req.target.starts_with("/mod_mu/func/detect_rules?") {
                MockRouteResp {
                    etag: Some("\"ssr-rules\""),
                    body: r#"{"ret":1,"data":[]}"#.into(),
                }
            } else if req.target.starts_with("/mod_mu/nodes/5/info?") && req.method == "POST" {
                // Simulate unsupported SSPanel status endpoint returning ret=0
                MockRouteResp {
                    etag: None,
                    body: r#"{"ret":0,"msg":"not implemented"}"#.into(),
                }
            } else if req.target.starts_with("/api/v1/server/UniProxy/push?") {
                MockRouteResp {
                    etag: None,
                    body: r#"{"data":true}"#.into(),
                }
            } else if req.target.starts_with("/api/v1/server/UniProxy/alive?") {
                // Simulate missing /alive endpoint via invalid body or status -> test against unreachable port below too
                MockRouteResp {
                    etag: None,
                    body: r#"{"data":true}"#.into(),
                }
            } else {
                MockRouteResp {
                    etag: None,
                    body: r#"{"ret":0}"#.into(),
                }
            }
        })
        .await;

        let ssp_conf = make_conf(&format!(
            "type=sspanel-uim\napi=webapi\nwebapi_url={base_url}\nwebapi_key=mu_k\nmu_suffix=cdn.test\nmu_regex=%5m%id.%suffix"
        ));
        let ssp = Panel::new(&ssp_conf).expect("init sspanel");
        let ssr_data = ssp.pull(5, ServerType::Ssr).await.expect("pull ssr");
        // Invalid carrier user 1 (port=0) skipped; valid carrier user 2 (port=18389) selected!
        assert_eq!(ssr_data.node.port, 18389);
        assert_eq!(ssr_data.node.method, "aes-256-cfb");
        assert!(ssr_data.node.host.ends_with("2.cdn.test"));
        assert!(ssr_data.node.server_names.is_empty());
        assert_eq!(ssr_data.users.len(), 1);
        assert_eq!(ssr_data.users[0].id, 10);

        // `submit_status` failure (`ret: 0`) must degrade to DEBUG and return `Ok(())`
        ssp.submit_status(5, ServerType::Ssr, &NodeStatusReport::default())
            .await
            .expect("sspanel submit_status tolerates failure");

        {
            let reqs = recorded.lock();
            assert!(
                reqs.iter()
                    .any(|r| r.method == "GET" && r.target == "/mod_mu/nodes?key=mu_k&node_id=5"),
                "expected GET /mod_mu/nodes in SSR mode"
            );
        }
        let _ = stop_tx.send(());

        // XiaoV2Board `alive` 404 failure must degrade to DEBUG and return `Ok(())`
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let xiao_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                if let Some(req) = read_raw_http_request(&mut sock).await {
                    let resp = if req.target.contains("/UniProxy/push") {
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"data\":true}"
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found"
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            }
        });

        let xiao_conf = make_conf(&format!(
            "type=xiaov2board\napi=webapi\nwebapi_url=http://{xiao_addr}/\nwebapi_key=xk"
        ));
        let xiao = Panel::new(&xiao_conf).expect("init xiaov2board");
        xiao.submit(
            7,
            ServerType::Vless,
            &SubmitBatch {
                traffic: vec![TrafficRecord {
                    user_id: 1,
                    up: 100,
                    down: 200,
                }],
                alive_ips: vec![AliveIpRecord {
                    user_id: 1,
                    ips: vec!["198.51.100.1".into()],
                }],
                audit_logs: Vec::new(),
            },
        )
        .await
        .expect("xiaov2board submit must ignore /alive 404");
    }

    #[tokio::test]
    async fn test_proxypanel_v2raysocks_and_whmcs_webapi_formats_and_etag() {
        let (base_url, recorded, count_304, stop_tx) = spawn_etag_mock_server(|req| {
            if req.target == "/api/vnet/v2/node/4" {
                MockRouteResp {
                    etag: Some("\"ppn-node\""),
                    body: r#"{"code":200,"data":{"port":8389,"method":"aes-256-cfb","protocol":"auth_aes128_md5","obfs":"tls1.2_ticket_auth","passwd":"node_shared_pwd","single":1,"client_limit":3}}"#.into(),
                }
            } else if req.target == "/api/vnet/v2/node/99" {
                MockRouteResp {
                    etag: None,
                    body: r#"{"code":200,"data":{"port":8389,"single":0}}"#.into(),
                }
            } else if req.target == "/api/vnet/v2/userList/4" || req.target == "/api/vnet/v2/userList/99" {
                MockRouteResp {
                    etag: Some("\"ppn-users\""),
                    body: r#"{"code":200,"data":[{"uid":5,"passwd":"u5pwd","speed_limit":10,"enable":1}]}"#.into(),
                }
            } else if req.target == "/api/vnet/v2/nodeRule/4" || req.target == "/api/vnet/v2/nodeRule/99" {
                MockRouteResp {
                    etag: Some("\"ppn-rules\""),
                    body: r#"{"code":200,"data":{"mode":"reject","rules":[{"id":1,"type":"protocol","pattern":"bittorrent"},{"id":2,"type":"domain","pattern":"ads.test"}]}}"#.into(),
                }
            } else if req.target.contains("v2raysocks_nodes/web_api.php/") && req.target.contains("act=config") {
                MockRouteResp {
                    etag: Some("\"v2s-cfg\""),
                    body: r#"{"inbounds":[{"tag":"api","port":10085},{"tag":"proxy","port":443,"protocol":"vless","settings":{"decryption":"none"},"streamSettings":{"network":"grpc","security":"reality","grpcSettings":{"serviceName":"gun"},"realitySettings":{"dest":"www.apple.com:443","serverNames":["www.apple.com"],"privateKey":"V2S_PRIV","shortIds":["0102"]}}}]}"#.into(),
                }
            } else if req.target.contains("v2raysocks_nodes/web_api.php/") && req.target.contains("act=user") {
                MockRouteResp {
                    etag: Some("\"v2s-usr\""),
                    body: r#"{"data":[{"uid":31,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","speedlimit":30,"iplimit":2}]}"#.into(),
                }
            } else if req.target.starts_with("/web_api/?") && req.target.contains("act=config") {
                MockRouteResp {
                    etag: Some("\"whmcs-cfg\""),
                    body: r#"{"port":8443,"settings":{"method":"aes-256-gcm"},"streamingSettings":{"network":"ws","security":"tls","wsSettings":{"path":"/whmcs","host":"w.example.com"}},"routing":{"rules":[{"outboundTag":"block","protocol":["bittorrent"],"domain":["spam.org"]}]}}"#.into(),
                }
            } else if req.target.starts_with("/web_api/?") && req.target.contains("act=user") {
                MockRouteResp {
                    etag: Some("\"whmcs-usr\""),
                    body: r#"{"users":[{"uid":41,"passwd":"whmcs_pass","speedlimit":25,"iplimit":5}]}"#.into(),
                }
            } else {
                MockRouteResp {
                    etag: None,
                    body: r#"{"code":200,"message":"ok"}"#.into(),
                }
            }
        })
        .await;

        // A. ProxyPanel single-port SSR (`single != 0` enforced, headers `key`+`timestamp`, GB↑/GB↓ status)
        let ppn_conf = make_conf(&format!(
            "type=proxypanel\napi=webapi\nwebapi_url={base_url}\nwebapi_key=ppn_k"
        ));
        let ppn = Panel::new(&ppn_conf).unwrap();
        let d_ppn = ppn.pull(4, ServerType::Ssr).await.expect("proxypanel ssr");
        assert!(d_ppn.node.single_port_mode);
        assert!(d_ppn.node.forbidden_bit_torrent);
        assert_eq!(d_ppn.users[0].device_limit, 3);
        let _ = ppn.pull(4, ServerType::Ssr).await.expect("proxypanel 304");
        assert_eq!(count_304.load(Ordering::SeqCst), 3);

        // `single == 0` rejected
        assert!(
            ppn.pull(99, ServerType::Ssr)
                .await
                .unwrap_err()
                .to_string()
                .contains("ssr node is not single port")
        );

        let gib = 1024u64 * 1024 * 1024;
        ppn.submit_status(
            4,
            ServerType::Ssr,
            &NodeStatusReport {
                cpu: 12.45,
                mem_used: 2604,
                mem_total: 10000,
                disk_used: 2000,
                disk_total: 10000,
                net_out_bytes: (12.34 * gib as f64) as u64,
                net_in_bytes: (56.78 * gib as f64) as u64,
                uptime: 864210,
                ..Default::default()
            },
        )
        .await
        .expect("proxypanel status");

        ppn.submit(
            4,
            ServerType::Ssr,
            &SubmitBatch {
                traffic: Vec::new(),
                alive_ips: Vec::new(),
                audit_logs: vec![
                    AuditLogRecord {
                        user_id: 5,
                        audit_id: 1,
                    },
                    AuditLogRecord {
                        user_id: 5,
                        audit_id: 2,
                    },
                ],
            },
        )
        .await
        .expect("proxypanel trigger submit");

        // B. V2RaySocks (`tag == "proxy"` + `Vless` mapped to `node_type=v2ray` + `act=user` + 0-decimal status)
        let v2s_conf = make_conf(&format!(
            "type=v2raysocks\napi=webapi\nwebapi_url={base_url}\nwebapi_key=v2s_k"
        ));
        let v2s = Panel::new(&v2s_conf).unwrap();
        let d_v2s = v2s.pull(2, ServerType::Vless).await.expect("v2raysocks vless");
        assert_eq!(d_v2s.node.port, 443);
        assert_eq!(d_v2s.node.transport, TransportKind::Grpc);
        assert_eq!(d_v2s.node.tls_mode, TlsMode::Reality);
        assert_eq!(d_v2s.node.service_name, "gun");
        v2s.submit_status(
            2,
            ServerType::Vless,
            &NodeStatusReport {
                cpu: 0.67,
                mem_used: 287,
                mem_total: 1000,
                disk_used: 8426,
                disk_total: 10000,
                uptime: 123,
                ..Default::default()
            },
        )
        .await
        .expect("v2raysocks status");
        v2s.submit(
            2,
            ServerType::Vless,
            &SubmitBatch {
                traffic: vec![TrafficRecord {
                    user_id: 31,
                    up: 10,
                    down: 20,
                }],
                alive_ips: Vec::new(),
                audit_logs: vec![AuditLogRecord {
                    user_id: 31,
                    audit_id: 1,
                }],
            },
        )
        .await
        .expect("v2raysocks submit");

        // C. WHMCS WebAPI (`streamingSettings` + `routing.rulesoutboundTag == "block"` + ETag + `act=user` + 0-decimal status)
        let whm_conf = make_conf(&format!(
            "type=whmcs\napi=webapi\nwebapi_url={base_url}\nwebapi_key=whm_k"
        ));
        let whm = Panel::new(&whm_conf).unwrap();
        let d_whm = whm.pull(7, ServerType::Ss).await.expect("whmcs ss");
        assert_eq!(d_whm.node.port, 8443);
        assert_eq!(d_whm.node.cipher, "aes-256-gcm");
        assert!(d_whm.node.forbidden_bit_torrent);
        assert_eq!(d_whm.node.block_rules, vec!["spam.org"]);
        let _ = whm.pull(7, ServerType::Ss).await.expect("whmcs 304");
        assert_eq!(count_304.load(Ordering::SeqCst), 5);
        whm.submit_status(
            7,
            ServerType::Ss,
            &NodeStatusReport {
                cpu: 0.67,
                mem_used: 299,
                mem_total: 1000,
                disk_used: 8426,
                disk_total: 10000,
                uptime: 456,
                ..Default::default()
            },
        )
        .await
        .expect("whmcs status");

        let reqs = recorded.lock();
        let ppn_st = reqs
            .iter()
            .find(|r| r.target == "/api/vnet/v2/nodeStatus/4")
            .expect("proxypanel nodeStatus");
        assert_eq!(ppn_st.headers.get("key").map(String::as_str), Some("ppn_k"));
        assert!(ppn_st.headers.contains_key("timestamp"));
        let ppn_json: serde_json::Value = serde_json::from_str(&ppn_st.body).unwrap();
        assert_eq!(ppn_json["cpu"], "12.45%");
        assert_eq!(ppn_json["net"], "12.34GB↑ 56.78GB↓");

        let trigger_reqs: Vec<_> = reqs
            .iter()
            .filter(|r| r.method == "POST" && r.target == "/api/vnet/v2/trigger/4")
            .collect();
        assert_eq!(
            trigger_reqs.len(),
            2,
            "proxypanel trigger must send one POST per audit record"
        );
        assert_eq!(
            trigger_reqs[0].body,
            r#"{"uid":5,"rule_id":1,"reason":"无"}"#
        );
        assert_eq!(
            trigger_reqs[1].body,
            r#"{"uid":5,"rule_id":2,"reason":"无"}"#
        );

        let v2s_st = reqs
            .iter()
            .find(|r| r.target.contains("v2raysocks_nodes/web_api.php/") && r.target.contains("act=nodestatus"))
            .expect("v2raysocks nodestatus");
        assert_eq!(
            v2s_st.body,
            r#"{"cpu":"1%","mem":"29%","net":"","disk":"84%","uptime":123}"#
        );
        assert!(
            !reqs
                .iter()
                .any(|r| r.target.contains("v2raysocks_nodes/web_api.php/") && r.target.contains("act=illegal")),
            "v2raysocks does not send act=illegal"
        );
        let whm_st = reqs
            .iter()
            .find(|r| r.target.starts_with("/web_api/?") && r.target.contains("act=nodestatus"))
            .expect("whmcs nodestatus");
        assert_eq!(
            whm_st.body,
            r#"{"cpu":"1%","mem":"30%","net":"","disk":"84%","uptime":456}"#
        );

        let _ = stop_tx.send(());
    }

    #[test]
    fn test_all_12_sspanel_sql_statements_and_whmcs_db_sql() {
        use crate::sspanel::db::*;
        use crate::whmcs::db::*;

        // 1..5 SSPanel Pull SQLs
        assert_eq!(
            sql_select_node(42),
            "select server, node_speedlimit, node_bandwidth_limit, node_bandwidth, node_group, node_class from ss_node where id = 42"
        );
        assert_eq!(
            sql_update_heartbeat(42, 1700000000),
            "update ss_node set node_heartbeat = 1700000000 where id = 42"
        );
        assert_eq!(
            sql_probe_user_uuid_column(),
            "select 1 from information_schema.columns where table_schema = database() and table_name = 'user' and column_name = 'uuid'"
        );
        assert_eq!(
            sql_select_users(true, 2, 1, "2026-12-24 08:00:00"),
            "select id, passwd, uuid, node_speedlimit, node_connector, port, method, protocol, obfs, is_multi_user, u + d, transfer_enable from user where enable = 1 and expire_in > '2026-12-24 08:00:00' and u + d < transfer_enable and ((class >= 1 and node_group = 2) or is_admin = 1)"
        );
        assert_eq!(
            sql_select_users(false, 0, 3, "2026-12-24 08:00:00"),
            "select id, passwd, '', node_speedlimit, node_connector, port, method, protocol, obfs, is_multi_user, u + d, transfer_enable from user where enable = 1 and expire_in > '2026-12-24 08:00:00' and u + d < transfer_enable and (class >= 3 or is_admin = 1)"
        );
        assert_eq!(sql_select_detect_list(), "select id, regex from detect_list");

        // 6..11 SSPanel Submit SQLs
        assert_eq!(
            sql_select_traffic_rate(42),
            "select traffic_rate from ss_node where id = 42"
        );
        let traffic = vec![
            TrafficRecord {
                user_id: 1001,
                up: 1000,
                down: 2000,
            },
            TrafficRecord {
                user_id: 1002,
                up: 1024,
                down: 1024,
            },
        ];
        assert_eq!(
            sql_batch_update_user_traffic(&traffic, 1.5, 1700000100).unwrap(),
            "update user set u = case id when 1001 then u + 1500 when 1002 then u + 1536 end, d = case id when 1001 then d + 3000 when 1002 then d + 1536 end, t = 1700000100 where id in (1001,1002)"
        );
        assert_eq!(
            sql_update_node_bandwidth(42, 5048),
            "update ss_node set node_bandwidth = node_bandwidth + 5048 where id = 42"
        );
        assert_eq!(
            sql_probe_traffic_log_table(),
            "select 1 from information_schema.tables where table_schema = database() and table_name = 'user_traffic_log'"
        );
        assert_eq!(format_human_traffic(512.0), "512.00B");
        assert_eq!(format_human_traffic(2048.0), "2.00KB");
        assert_eq!(format_human_traffic(5.0 * 1024.0 * 1024.0), "5.00MB");
        assert_eq!(
            sql_insert_user_traffic_log(42, &traffic[..1], 1.5, 1700000100).unwrap(),
            "insert into user_traffic_log(user_id, u, d, node_id, rate, traffic, log_time) values (1001,1000,2000,42,1.5,'4.39KB',1700000100)"
        );

        let alive = vec![AliveIpRecord {
            user_id: 1001,
            ips: vec!["203.0.113.1".into(), "2001:db8::1".into()],
        }];
        assert_eq!(
            sql_insert_alive_ip(42, &alive, 1700000100).unwrap(),
            "insert into alive_ip(nodeid, userid, ip, datetime) values (42,1001,'203.0.113.1',1700000100),(42,1001,'2001:db8::1',1700000100)"
        );
        assert_eq!(
            sql_insert_node_online_log(42, 1, 1700000100),
            "insert into ss_node_online_log(node_id, online_user, log_time) values (42, 1, 1700000100)"
        );

        let logs = vec![AuditLogRecord {
            user_id: 1001,
            audit_id: 7,
        }];
        assert_eq!(
            sql_insert_detect_log_4col(42, &logs, 1700000100).unwrap(),
            "insert into detect_log(user_id, list_id, datetime, node_id) values (1001,7,1700000100,42)"
        );
        assert_eq!(
            sql_insert_detect_log_5col(42, &logs, 1700000100).unwrap(),
            "insert into detect_log(user_id, list_id, datetime, node_id, status) values (1001,7,1700000100,42,0)"
        );

        // 12. SSPanel Status SQL
        assert_eq!(
            sql_insert_node_info(42, 86400, 0.15, 0.1, 0.05, 1700000100),
            "insert into ss_node_info(node_id, uptime, `load`, log_time) values (42, 86400, '0.15 0.10 0.05', 1700000100)"
        );

        // WHMCS DB SQLs & `whmcs_*` validation ( &)
        assert_eq!(
            sql_select_whmcs_users(ServerType::Vmess).unwrap(),
            "select id, uuid, null, null, u, d, transfer_enable from user where enable = 1 and u + d < transfer_enable"
        );
        assert_eq!(
            sql_select_whmcs_users(ServerType::Trojan).unwrap(),
            "select id, uuid, null, null, u, d, transfer_enable from user where enable = 1 and u + d < transfer_enable"
        );
        assert_eq!(
            sql_select_whmcs_users(ServerType::Ss).unwrap(),
            "select id, uuid, speedlimitss, null, u, d, transfer_enable from user where enable = 1 and u + d < transfer_enable"
        );
        assert_eq!(
            sql_select_whmcs_users(ServerType::Ssr).unwrap(),
            "select pid, passwd, null, port, u, d, transfer_enable from user where enable = 1 and u + d < transfer_enable"
        );
        assert_eq!(
            sql_select_whmcs_users(ServerType::Vless).unwrap_err().to_string(),
            "whmcs does not support vless"
        );
        assert_eq!(
            sql_batch_update_whmcs_traffic(ServerType::Vmess, &traffic[..1], 2.0, 1700000200)
                .unwrap()
                .unwrap(),
            "update user set u = case id when 1001 then u + 2000 end, d = case id when 1001 then d + 4000 end, t = 1700000200 where id in (1001)"
        );
        assert_eq!(
            sql_batch_update_whmcs_traffic(ServerType::Ssr, &traffic[..1], 2.0, 1700000200)
                .unwrap()
                .unwrap(),
            "update user set u = case pid when 1001 then u + 2000 end, d = case pid when 1001 then d + 4000 end, t = 1700000200 where pid in (1001)"
        );

        let bad_whmcs_conf = make_conf("whmcs_port=443\nwhmcs_method=");
        assert_eq!(
            build_whmcs_db_node_config(&bad_whmcs_conf.whmcs, ServerType::Ss)
                .unwrap_err()
                .to_string(),
            "whmcs_method is empty"
        );
    }

    #[test]
    fn test_threshold_cross_filtering_and_jitter() {
        // 1. Threshold cross-filtering (`submit_traffic_min_traffic` = 4 KiB, `submit_alive_ip_min_traffic` = 2 KiB)
        // User 1: 3 KiB -> dropped from traffic (< 4 KiB), KEPT in alive_ips (>= 2 KiB via pre-filtered raw traffic!)
        // User 2: 1 KiB -> dropped from traffic (< 4 KiB), DROPPED from alive_ips (< 2 KiB)
        // User 3: 8 KiB -> KEPT in both
        // User 4: 0 B (zombie probe) -> DROPPED from alive_ips
        let raw_batch = SubmitBatch {
            traffic: vec![
                TrafficRecord {
                    user_id: 1,
                    up: 1024,
                    down: 2048,
                },
                TrafficRecord {
                    user_id: 2,
                    up: 512,
                    down: 512,
                },
                TrafficRecord {
                    user_id: 3,
                    up: 4096,
                    down: 4096,
                },
            ],
            alive_ips: vec![
                AliveIpRecord {
                    user_id: 1,
                    ips: vec!["10.0.0.1".into()],
                },
                AliveIpRecord {
                    user_id: 2,
                    ips: vec!["10.0.0.2".into()],
                },
                AliveIpRecord {
                    user_id: 3,
                    ips: vec!["10.0.0.3".into()],
                },
                AliveIpRecord {
                    user_id: 4,
                    ips: vec!["10.0.0.4".into()],
                },
            ],
            audit_logs: vec![AuditLogRecord {
                user_id: 2,
                audit_id: 99,
            }],
        };

        let filtered = filter_submit_batch(&raw_batch, 4.0, 2.0);
        assert_eq!(filtered.traffic.len(), 1);
        assert_eq!(filtered.traffic[0].user_id, 3);
        assert_eq!(
            filtered
                .alive_ips
                .iter()
                .map(|r| r.user_id)
                .collect::<Vec<_>>(),
            vec![1, 3]
        );
        assert_eq!(filtered.audit_logs.len(), 1);

        // 2. Millisecond-precision jitter bounds
        assert_eq!(jitter_duration(60, 0), Duration::from_secs(60));
        for _ in 0..64 {
            let d = jitter_duration(60, 10);
            assert!(
                d >= Duration::from_secs(50) && d <= Duration::from_secs(70),
                "jitter out of range: {d:?}"
            );
        }
        // Underflow clamp when range > base
        let clamped = jitter_duration(2, 10);
        assert!(clamped <= Duration::from_secs(12));
    }

    #[tokio::test]
    async fn test_v2board_etag_sspanel_carrier_fallback_and_db_timeout() {
        // 1. V2Board ETag 200 -> 304 + no-op submit_status
        let (base_url, _recorded, count_304, stop_tx) = spawn_etag_mock_server(|req| {
            if req.target.starts_with("/api/v1/server/UniProxy/config?") {
                MockRouteResp {
                    etag: Some("\"v2b-cfg\""),
                    body: r#"{"server_port":8388,"cipher":"aes-256-gcm","obfs":"http","obfs_settings":{"path":"/v2b","host":"v2b.example.com"},"base_config":{"pull_interval":60,"push_interval":60}}"#.into(),
                }
            } else if req.target.starts_with("/api/v1/server/UniProxy/user?") {
                MockRouteResp {
                    etag: Some("\"v2b-usr\""),
                    body: r#"{"users":[{"id":1,"uuid":"ss-user-pw","speed_limit":10,"device_limit":2}]}"#.into(),
                }
            } else {
                MockRouteResp {
                    etag: None,
                    body: r#"{"data":true}"#.into(),
                }
            }
        })
        .await;

        let v2b_conf = make_conf(&format!(
            "type=v2board\napi=webapi\nwebapi_url={base_url}\nwebapi_key=v2b_key"
        ));
        let v2b = Panel::new(&v2b_conf).expect("init v2board");
        let d1 = v2b.pull(1, ServerType::Ss).await.expect("v2board pull 1");
        assert_eq!(d1.node.port, 8388);
        assert_eq!(d1.node.cipher, "aes-256-gcm");
        assert_eq!(d1.node.ss_simple_obfs, SimpleObfsMode::Http);
        assert_eq!(d1.node.host, "v2b.example.com");
        let d2 = v2b.pull(1, ServerType::Ss).await.expect("v2board pull 304");
        assert_eq!(d1, d2);
        assert_eq!(count_304.load(Ordering::SeqCst), 2);
        v2b.submit_status(1, ServerType::Ss, &NodeStatusReport::default())
            .await
            .expect("v2board status noop");
        let _ = stop_tx.send(());

        // 2. SSPanel single-port SS & SSR carrier user fallback (`is_multi_user != 0`)
        let carrier_users = vec![
            crate::sspanel::user::RawSspanelUser {
                id: Some(1),
                passwd: "carrier_shared_secret".into(),
                uuid: String::new(),
                port: 18388,
                method: "chacha20-ietf-poly1305".into(),
                protocol: "origin".into(),
                obfs: "plain".into(),
                is_multi_user: 1,
                node_speedlimit: 0.0,
                node_connector: 0.0,
            },
            crate::sspanel::user::RawSspanelUser {
                id: Some(2),
                passwd: "real_user_password".into(),
                uuid: String::new(),
                port: 10002,
                method: "chacha20-ietf-poly1305".into(),
                protocol: "origin".into(),
                obfs: "plain".into(),
                is_multi_user: 0,
                node_speedlimit: 25.0,
                node_connector: 2.0,
            },
        ];
        let ss_node = crate::sspanel::node::parse_sspanel_node(
            ServerType::Ss,
            "ss.node.local",
            None,
            0.0,
            1.0,
            &carrier_users,
        )
        .expect("carrier ss node");
        assert_eq!(ss_node.port, 18388);
        assert_eq!(ss_node.cipher, "chacha20-ietf-poly1305");
        assert_eq!(ss_node.password, "carrier_shared_secret");
        // Carrier user (id=1) is filtered out from regular proxy users
        let proxy_users =
            crate::sspanel::user::convert_sspanel_users(ServerType::Ss, carrier_users);
        assert_eq!(proxy_users.len(), 1);
        assert_eq!(proxy_users[0].id, 2);

        // 3. `Db` validation & `"database timeout"` enforcement against blackholed socket
        let empty_host = make_conf("type=sspanel-uim\napi=db\ndb_host=\ndb_name=a\ndb_user=b");
        assert_eq!(
            Db::new(&empty_host.panel).unwrap_err().to_string(),
            "db_host is empty"
        );

        let hung_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hung_port = hung_listener.local_addr().unwrap().port();
        let db_conf = make_conf(&format!(
            "type=sspanel-uim\napi=db\ndb_host=127.0.0.1\ndb_port={hung_port}\ndb_name=ss\ndb_user=root\ndb_max_conn=2"
        ));
        let db = Db::with_timeout(&db_conf.panel, Duration::from_millis(80)).unwrap();
        assert_eq!(db.available_permits(), 2);
        let timeout_err = db.query_rows("select 1").await.unwrap_err().to_string();
        assert_eq!(timeout_err, "database timeout");
    }

    #[tokio::test]
    async fn test_db_fallback_dns_and_sysinfo_primed_cpu() {
        // 1. Verify `Db::acquire_conn` invokes `soga_common::http::resolve_host_with_fallback`
        //    when OS lookup fails on a non-literal `db_host`.
        struct DummyReqwestResolver;
        impl reqwest::dns::Resolve for DummyReqwestResolver {
            fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
                Box::pin(async {
                    let addrs: Vec<std::net::SocketAddr> =
                        vec!["127.0.0.1:0".parse().unwrap()];
                    let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
                    Ok(iter)
                })
            }
        }

        let fallback_host = format!("{}.soga.invalid", "d".repeat(64));
        let expected_host = fallback_host.clone();
        soga_common::http::install_default_dns_resolver(
            Arc::new(DummyReqwestResolver),
            Arc::new(move |host: String| {
                let expected = expected_host.clone();
                Box::pin(async move {
                    if host == expected {
                        Ok(vec!["127.0.0.1".parse().unwrap()])
                    } else {
                        anyhow::bail!("unexpected fallback host {host}")
                    }
                })
            }),
        );

        let db_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let db_port = db_listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_srv = Arc::clone(&accepted);
        let accept_task = tokio::spawn(async move {
            if let Ok((sock, _)) = db_listener.accept().await {
                accepted_srv.fetch_add(1, Ordering::SeqCst);
                drop(sock);
            }
        });

        let fb_db_conf = make_conf(&format!(
            "type=sspanel-uim\napi=db\ndb_host={fallback_host}\ndb_port={db_port}\ndb_name=ss\ndb_user=root\ndb_max_conn=2"
        ));
        let fb_db = Db::with_timeout(&fb_db_conf.panel, Duration::from_secs(2)).unwrap();
        // Handshake fails cleanly on closed mock socket, after proving fallback DNS connected to 127.0.0.1:db_port
        let _ = fb_db.query_rows("select 1").await;
        let _ = accept_task.await;
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "Db fallback DNS must resolve {fallback_host} -> 127.0.0.1 and connect to mock listener"
        );

        // 2. Verify `NodeStatusReport::collect_blocking` primes `HOST_SYSINFO` once and reuses it
        //    with zero sleep delay on subsequent ticks.
        let r1 = tokio::task::spawn_blocking(NodeStatusReport::collect_blocking)
            .await
            .unwrap();
        assert!(r1.mem_total > 0);
        assert!((0.0..=100.0).contains(&r1.cpu));

        let t0 = std::time::Instant::now();
        let r2 = tokio::task::spawn_blocking(NodeStatusReport::collect_blocking)
            .await
            .unwrap();
        let elapsed = t0.elapsed();
        assert!(r2.mem_total > 0);
        assert!((0.0..=100.0).contains(&r2.cpu));
        assert!(
            elapsed < sysinfo::MINIMUM_CPU_UPDATE_INTERVAL,
            "subsequent sysinfo ticks must reuse HOST_SYSINFO without sleeping (took {elapsed:?})"
        );
    }

    #[test]
    fn test_panel_edge_cases_proxypanel_client_limit_ppanel_ipv6_ssr_and_query_url() {
        // 1. Query-preserving webapi_url slash normalization (`PanelConf` & `validate_webapi_base`)
        let conf_q = make_conf(
            "type=soga-v1\napi=webapi\nwebapi_url=https://panel.example.com/api/v1?gw_token=abc123\nwebapi_key=k",
        );
        assert_eq!(
            conf_q.panel.webapi_url,
            "https://panel.example.com/api/v1/?gw_token=abc123"
        );
        let (_, parsed_url, _) = validate_webapi_base(&conf_q).unwrap();
        assert_eq!(parsed_url.path(), "/api/v1/");
        assert_eq!(parsed_url.query(), Some("gw_token=abc123"));

        // 2. TimeRange half-open `[start_min, end_min)`
        let tr: soga_config::TimeRange = "01:00-02:00".parse().unwrap();
        assert!(tr.contains_minute(60));
        assert!(tr.contains_minute(119));
        assert!(!tr.contains_minute(120));

        // 3. ProxyPanel `client_limit` sets per-user `device_limit` without locking `node.client_limit`
        let pp_data = crate::proxypanel::user::parse_full_pull(
            ServerType::Trojan,
            br#"{"code":200,"data":{"port":443,"client_limit":3,"speed_limit":0}}"#,
            br#"{"code":200,"data":[{"uid":9,"passwd":"secret","speed_limit":0}]}"#,
            br#"{"code":200,"data":[]}"#,
        )
        .unwrap();
        assert_eq!(pp_data.node.client_limit, 0);
        assert_eq!(pp_data.users[0].device_limit, 3);

        // 4. PPanel bare IPv6 `reality_server_addr` bracketed, flat wrong-protocol SSR rejected, & `de_dns_env` stringified JSON numbers/bools
        let ppanel_v6 = crate::ppanel::user::parse_v2_server_config(
            ServerType::Vless,
            "vless",
            false,
            br#"{"code":200,"data":{"protocol":"vless","enable":true,"port":443,"transport":"tcp","security":"reality","reality_server_addr":"2606:4700::1","reality_server_port":443,"reality_private_key":"pk"}}"#,
        )
        .unwrap();
        assert_eq!(ppanel_v6.0.dest, "[2606:4700::1]:443");

        let flat_wrong_ssr = crate::ppanel::user::parse_v2_server_config(
            ServerType::Ssr,
            "shadowsocksr",
            false,
            br#"{"code":200,"data":{"protocol":"vless","enable":true,"port":443}}"#,
        );
        assert!(flat_wrong_ssr.is_err());

        let ppanel_env = crate::ppanel::user::parse_v2_server_config(
            ServerType::Trojan,
            "trojan",
            false,
            br#"{"code":200,"data":{"protocol":"trojan","enable":true,"port":443,"transport":"tcp","security":"tls","sni":"a.example.com","cert_mode":"dns","cert_dns_provider":"cloudflare","cert_dns_env":"{\"CF_PORT\": 443, \"CF_PROXY\": false, \"CF_KEY\": \"tok\"}"}}"#,
        )
        .unwrap();
        assert_eq!(ppanel_env.0.cert_dns_env.get("CF_PORT").map(String::as_str), Some("443"));
        assert_eq!(ppanel_env.0.cert_dns_env.get("CF_PROXY").map(String::as_str), Some("false"));
        assert_eq!(ppanel_env.0.cert_dns_env.get("CF_KEY").map(String::as_str), Some("tok"));
    }

    #[test]
    fn test_d22_soga_v1_json_arrays_and_padding_scheme_comma_preservation_all_panels() {
        // 1. soga-v1 REALITY with official JSON string arrays ( &)
        let v1_reality = crate::soga_v1::user::parse_full_pull(
            ServerType::Vless,
            false,
            br#"{
                "code": 0,
                "data": {
                    "basic": { "pull_interval": 60, "push_interval": 60, "speed_limit": 0 },
                    "config": {
                        "port": 443,
                        "stream_type": "tcp",
                        "tls_type": "reality",
                        "dest": "www.microsoft.com:443",
                        "server_names": ["www.microsoft.com", "learn.microsoft.com"],
                        "private_key": "REALITY_PRIV_KEY",
                        "short_ids": ["0123", "abcd"]
                    }
                }
            }"#,
            br#"{"code":0,"data":[]}"#,
            br#"{"code":0,"data":[]}"#,
            br#"{"code":0,"data":[]}"#,
        )
        .expect("soga-v1 reality json arrays");
        assert_eq!(
            v1_reality.node.server_names,
            vec!["www.microsoft.com", "learn.microsoft.com"]
        );
        assert_eq!(v1_reality.node.short_ids, vec!["0123", "abcd"]);

        // Backward compatibility with comma-delimited string format
        let v1_reality_str = crate::soga_v1::user::parse_full_pull(
            ServerType::Vless,
            false,
            br#"{
                "code": 0,
                "data": {
                    "basic": {},
                    "config": {
                        "port": 443,
                        "tls_type": "reality",
                        "dest": "a.com:443",
                        "server_names": "a.com, b.com",
                        "private_key": "PK",
                        "short_ids": "01, 02"
                    }
                }
            }"#,
            br#"[]"#,
            br#"[]"#,
            br#"[]"#,
        )
        .expect("soga-v1 reality string compat");
        assert_eq!(v1_reality_str.node.server_names, vec!["a.com", "b.com"]);
        assert_eq!(v1_reality_str.node.short_ids, vec!["01", "02"]);

        let expected_scheme = vec![
            "stop=8".to_owned(),
            "0=30-30".to_owned(),
            "1=100-400".to_owned(),
            "2=400-500,c,500-1000,c,500-1000".to_owned(),
            "3=9-9,500-1000".to_owned(),
        ];

        // 2. soga-v1 AnyTLS `padding_scheme` JSON array & multi-line string (commas MUST NOT split!)
        let v1_anytls_arr = crate::soga_v1::user::parse_full_pull(
            ServerType::Anytls,
            false,
            br#"{
                "code": 0,
                "data": {
                    "basic": {},
                    "config": {
                        "port": 443,
                        "tls_type": "tls",
                        "padding_scheme": [
                            "stop=8",
                            "0=30-30",
                            "1=100-400",
                            "2=400-500,c,500-1000,c,500-1000",
                            "3=9-9,500-1000"
                        ]
                    }
                }
            }"#,
            br#"[]"#,
            br#"[]"#,
            br#"[]"#,
        )
        .expect("soga-v1 anytls array padding_scheme");
        assert_eq!(v1_anytls_arr.node.padding_scheme, expected_scheme);

        let v1_anytls_str = crate::soga_v1::user::parse_full_pull(
            ServerType::Anytls,
            false,
            br#"{
                "code": 0,
                "data": {
                    "basic": {},
                    "config": {
                        "port": 443,
                        "tls_type": "tls",
                        "padding_scheme": "stop=8\n0=30-30\r\n1=100-400\n2=400-500,c,500-1000,c,500-1000\n3=9-9,500-1000"
                    }
                }
            }"#,
            br#"[]"#,
            br#"[]"#,
            br#"[]"#,
        )
        .expect("soga-v1 anytls string padding_scheme");
        assert_eq!(v1_anytls_str.node.padding_scheme, expected_scheme);

        // 3. Xboard, XiaoV2Board, and PPanel `padding_scheme` comma preservation
        let xb_anytls = crate::xboard::user::parse_config_and_users(
            ServerType::Anytls,
            false,
            br#"{"server_port":443,"tls":1,"padding_scheme":["stop=8","0=30-30","1=100-400","2=400-500,c,500-1000,c,500-1000","3=9-9,500-1000"]}"#,
            br#"{"users":[]}"#,
        )
        .expect("xboard anytls array");
        assert_eq!(xb_anytls.node.padding_scheme, expected_scheme);

        let xb_anytls_str = crate::xboard::user::parse_config_and_users(
            ServerType::Anytls,
            false,
            br#"{"server_port":443,"tls":1,"padding_scheme":"stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000\n3=9-9,500-1000"}"#,
            br#"{"users":[]}"#,
        )
        .expect("xboard anytls multiline string");
        assert_eq!(xb_anytls_str.node.padding_scheme, expected_scheme);

        let xiao_anytls = crate::xiaov2board::user::parse_config_and_users(
            ServerType::Anytls,
            false,
            br#"{"server_port":443,"tls":1,"padding_scheme":["stop=8","0=30-30","1=100-400","2=400-500,c,500-1000,c,500-1000","3=9-9,500-1000"]}"#,
            br#"{"users":[]}"#,
        )
        .expect("xiaov2board anytls array");
        assert_eq!(xiao_anytls.node.padding_scheme, expected_scheme);

        // PPanel native sends `padding_scheme` as a multi-line JSON String!
        let pp_anytls_str = crate::ppanel::user::parse_v2_server_config(
            ServerType::Anytls,
            "anytls",
            false,
            br#"{"code":200,"data":{"protocol":"anytls","enable":true,"port":443,"security":"tls","sni":"a.com","padding_scheme":"stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000\n3=9-9,500-1000"}}"#,
        )
        .expect("ppanel anytls multiline string");
        assert_eq!(pp_anytls_str.0.padding_scheme, expected_scheme);
    }

    #[test]
    fn test_d23_soga_v1_ssr_single_port_type_obfs_and_ss_ssr_obfs_ciphers() {
        for (sp_type, expected_mode) in [
            ("obfs", true),
            ("protocol", false),
            ("", false),
            ("user", false),
        ] {
            let body = format!(
                r#"{{"code":0,"data":{{"basic":{{}},"config":{{"port":8388,"method":"chacha20-ietf-poly1305","protocol":"origin","obfs":"tls1.2_ticket_fastauth","password":"pw","single_port_type":"{sp_type}"}}}}}}"#
            );
            let parsed = crate::soga_v1::user::parse_full_pull(
                ServerType::Ssr,
                false,
                body.as_bytes(),
                br#"[]"#,
                br#"[]"#,
                br#"[]"#,
            )
            .unwrap();
            assert_eq!(
                parsed.node.single_port_mode, expected_mode,
                "single_port_type={sp_type}"
            );
            assert_eq!(parsed.node.method, "chacha20-ietf-poly1305");
            assert_eq!(parsed.node.obfs, "tls1.2_ticket_fastauth");
        }

        // 2. ServerType::Ss accepts both short and `simple_obfs_*` names
        for (obfs_in, exp_enum, exp_str) in [
            ("http", SimpleObfsMode::Http, "http"),
            ("simple_obfs_http", SimpleObfsMode::Http, "http"),
            ("tls", SimpleObfsMode::Tls, "tls"),
            ("simple_obfs_tls", SimpleObfsMode::Tls, "tls"),
            ("none", SimpleObfsMode::None, ""),
        ] {
            let body = format!(
                r#"{{"code":0,"data":{{"basic":{{}},"config":{{"port":8388,"cipher":"aes-256-gcm","password":"pw","obfs":"{obfs_in}","host":"bing.com","path":"/"}}}}}}"#
            );
            let parsed = crate::soga_v1::user::parse_full_pull(
                ServerType::Ss,
                false,
                body.as_bytes(),
                br#"[]"#,
                br#"[]"#,
                br#"[]"#,
            )
            .unwrap();
            assert_eq!(parsed.node.ss_simple_obfs, exp_enum);
            assert_eq!(parsed.node.obfs, exp_str);
        }

        // 3. All 29 SSR ciphers (4 AEAD + "none" + 24 stream) & SSR obfs modes (`simple_obfs_http`,
        //    `simple_obfs_tls`, `tls1.2_ticket_fastauth`) accepted by SSPanel carrier validator
        let all_29_ssr_methods = [
            "aes-128-gcm",
            "aes-192-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
            "none",
            "rc4",
            "rc4-md5",
            "rc4-md5-6",
            "aes-128-ctr",
            "aes-192-ctr",
            "aes-256-ctr",
            "aes-128-cfb",
            "aes-192-cfb",
            "aes-256-cfb",
            "aes-128-ofb",
            "aes-192-ofb",
            "aes-256-ofb",
            "des-cfb",
            "bf-cfb",
            "cast5-cfb",
            "rc2-cfb",
            "camellia-128-cfb",
            "camellia-192-cfb",
            "camellia-256-cfb",
            "idea-cfb",
            "salsa20",
            "chacha20",
            "chacha20-ietf",
            "xchacha20",
        ];
        for method in all_29_ssr_methods {
            for obfs in [
                "http_simple",
                "http_post",
                "tls1.2_ticket_auth",
                "tls1.2_ticket_fastauth",
                "simple_obfs_http",
                "simple_obfs_tls",
            ] {
                let carrier = crate::sspanel::user::RawSspanelUser {
                    id: Some(1),
                    passwd: "pw".into(),
                    uuid: String::new(),
                    port: 18388,
                    method: method.into(),
                    protocol: "auth_aes128_sha1".into(),
                    obfs: obfs.into(),
                    is_multi_user: 1,
                    node_speedlimit: 0.0,
                    node_connector: 0.0,
                };
                assert_eq!(
                    crate::sspanel::node::validate_ssr_carrier_user(&carrier, false),
                    Ok(Some(true)),
                    "failed for method={method}, obfs={obfs}"
                );
            }
        }
    }

    #[test]
    fn test_d24_sspanel_offset_port_hash_syntax_and_multi_carrier_ssr_fallback() {
        use crate::sspanel::node::parse_sspanel_node;
        use crate::sspanel::user::RawSspanelUser;

        // 1. Trojan `port=443#12345` offset port syntax ( `..`)
        let tr_hash = parse_sspanel_node(
            ServerType::Trojan,
            "trojan.example.com;port=443#12345|host=sni.example.com",
            None,
            0.0,
            1.0,
            &[],
        )
        .expect("trojan hash port");
        assert_eq!(tr_hash.port, 12345);
        assert_eq!(tr_hash.server_names, vec!["sni.example.com"]);

        // Trojan default port 443 when `port=` is omitted
        let tr_default = parse_sspanel_node(
            ServerType::Trojan,
            "trojan.example.com;host=sni.example.com",
            None,
            0.0,
            1.0,
            &[],
        )
        .expect("trojan default 443");
        assert_eq!(tr_default.port, 443);

        // Trojan `custom_configtrojan_port` & `offset_port_user`
        let cc_tr: serde_json::Value = serde_json::json!({ "trojan_port": "24443" });
        let tr_cc = parse_sspanel_node(
            ServerType::Trojan,
            "trojan.example.com;port=443#12345",
            Some(&cc_tr),
            0.0,
            1.0,
            &[],
        )
        .expect("trojan_port override");
        assert_eq!(tr_cc.port, 24443);

        // Malformed `#` port rejected
        assert!(
            parse_sspanel_node(
                ServerType::Trojan,
                "trojan.example.com;port=443#abc",
                None,
                0.0,
                1.0,
                &[],
            )
            .is_err()
        );

        // SS & VMess `#` offset port support
        let vm_hash = parse_sspanel_node(
            ServerType::Vmess,
            "vmess.example.com;443#20443;0;tls;ws;path=/ws|host=vm.example.com",
            None,
            0.0,
            1.0,
            &[],
        )
        .expect("vmess hash port");
        assert_eq!(vm_hash.port, 20443);

        // 2. Multi-carrier SSR fallback skipping invalid carriers ( +)
        let candidates = vec![
            // Invalid candidate #1: `is_multi_user == 1` (obfs carrier) with `obfs = "plain"`
            RawSspanelUser {
                id: Some(101),
                passwd: "pw1".into(),
                uuid: String::new(),
                port: 10001,
                method: "aes-256-cfb".into(),
                protocol: "origin".into(),
                obfs: "plain".into(),
                is_multi_user: 1,
                node_speedlimit: 0.0,
                node_connector: 0.0,
            },
            // Invalid candidate #2: `is_multi_user == 2` (protocol carrier) with `protocol = "origin"`
            RawSspanelUser {
                id: Some(102),
                passwd: "pw2".into(),
                uuid: String::new(),
                port: 10002,
                method: "aes-256-cfb".into(),
                protocol: "origin".into(),
                obfs: "plain".into(),
                is_multi_user: 2,
                node_speedlimit: 0.0,
                node_connector: 0.0,
            },
            // Invalid candidate #3: unsupported SSR cipher (`2022-blake3-aes-128-gcm`)
            RawSspanelUser {
                id: Some(103),
                passwd: "pw3".into(),
                uuid: String::new(),
                port: 10003,
                method: "2022-blake3-aes-128-gcm".into(),
                protocol: "auth_aes128_md5".into(),
                obfs: "http_simple".into(),
                is_multi_user: 1,
                node_speedlimit: 0.0,
                node_connector: 0.0,
            },
            // Valid candidate #4: `is_multi_user == 2` (protocol single-port -> `single_port_mode = false`)
            RawSspanelUser {
                id: Some(104),
                passwd: "valid_proto_carrier_pw".into(),
                uuid: String::new(),
                port: 28388,
                method: "chacha20-ietf-poly1305".into(),
                protocol: "auth_chain_a".into(),
                obfs: "tls1.2_ticket_fastauth".into(),
                is_multi_user: 2,
                node_speedlimit: 0.0,
                node_connector: 0.0,
            },
        ];

        let ssr_node = parse_sspanel_node(
            ServerType::Ssr,
            "ssr.example.com",
            None,
            0.0,
            1.0,
            &candidates,
        )
        .expect("select 4th valid ssr carrier");
        assert_eq!(ssr_node.port, 28388);
        assert_eq!(ssr_node.password, "valid_proto_carrier_pw");
        assert_eq!(ssr_node.method, "chacha20-ietf-poly1305");
        assert_eq!(ssr_node.protocol, "auth_chain_a");
        assert_eq!(ssr_node.obfs, "tls1.2_ticket_fastauth");
        assert!(!ssr_node.single_port_mode);

        // When all carrier candidates are invalid -> `"no ssr single port user"`
        let err = parse_sspanel_node(
            ServerType::Ssr,
            "ssr.example.com",
            None,
            0.0,
            1.0,
            &candidates[..3],
        )
        .unwrap_err()
        .to_string();
        assert_eq!(err, "no ssr single port user");
    }

    #[test]
    fn test_d25_php_empty_array_headers_and_whmcs_db_trojan_default_tls() {
        use crate::whmcs::db::build_whmcs_db_node_config;

        // 1. Xboard / XiaoV2Board / V2Board `UniNetworkSettings` with PHP `"headers": []`
        let xb = crate::xboard::user::parse_config_and_users(
            ServerType::Vless,
            false,
            br#"{
                "server_port": 443,
                "network": "xhttp",
                "networkSettings": {
                    "path": "/xhttp",
                    "Host": "pascal.example.com",
                    "headers": [],
                    "mode": "packet-up",
                    "extra": {
                        "headers": [],
                        "noSSEHeader": true,
                        "xPaddingBytes": "120-800",
                        "scMaxEachPostBytes": 1000000
                    }
                },
                "tls": 1
            }"#,
            br#"{"users":[]}"#,
        )
        .expect("xboard php empty headers array");
        assert_eq!(xb.node.transport, TransportKind::Xhttp);
        assert_eq!(xb.node.host, "pascal.example.com");
        let xh = xb.node.xhttp.as_ref().expect("xhttp cfg");
        assert!(xh.extra.no_sse_header);
        assert_eq!(xh.extra.x_padding_bytes, Some(RangeParam::range(120, 800)));
        assert_eq!(
            xh.extra.sc_max_each_post_bytes,
            Some(RangeParam::fixed(1_000_000))
        );
        assert!(xh.extra.headers.is_empty());

        let v2b = crate::v2board::user::parse_config_and_users(
            ServerType::Vmess,
            br#"{"server_port":80,"network":"ws","networkSettings":{"path":"/v2b","host":"v2b.test","headers":[]}}"#,
            br#"{"users":[]}"#,
        )
        .expect("v2board php empty headers array");
        assert_eq!(v2b.node.transport, TransportKind::Ws);
        assert_eq!(v2b.node.path, "/v2b");
        assert_eq!(v2b.node.host, "v2b.test");

        // 2. V2RaySocks & WHMCS WebAPI `XrayWsSettings` with PHP `"headers": []`
        let v2s = crate::v2raysocks::user::parse_full_pull(
            ServerType::Vmess,
            br#"{"inbounds":[{"tag":"proxy","port":443,"protocol":"vmess","streamSettings":{"network":"ws","security":"tls","wsSettings":{"path":"/v2s","host":"v2s.test","headers":[]}}}]}"#,
            br#"{"users":[]}"#,
        )
        .expect("v2raysocks php empty headers array");
        assert_eq!(v2s.node.transport, TransportKind::Ws);
        assert_eq!(v2s.node.path, "/v2s");
        assert_eq!(v2s.node.host, "v2s.test");

        let whm_web = crate::whmcs::user::parse_webapi_pull(
            ServerType::Trojan,
            br#"{"port":443,"streamingSettings":{"network":"ws","security":"tls","wsSettings":{"path":"/whm","host":"whm.test","headers":[]}}}"#,
            br#"{"users":[]}"#,
        )
        .expect("whmcs webapi php empty headers array");
        assert_eq!(whm_web.node.transport, TransportKind::Ws);
        assert_eq!(whm_web.node.host, "whm.test");

        // 3. WHMCS `api=db` Trojan unconditionally defaults to `TlsMode::Tls` & `TransportKind::Tcp`
        //    even when `whmcs_tls` is unset (`false` in `default.conf`) ( L17268).
        let whm_default_conf = make_conf("whmcs_port=443");
        assert!(!whm_default_conf.whmcs.tls);
        let tr_db_node =
            build_whmcs_db_node_config(&whm_default_conf.whmcs, ServerType::Trojan).unwrap();
        assert_eq!(tr_db_node.port, 443);
        assert_eq!(tr_db_node.transport, TransportKind::Tcp);
        assert_eq!(tr_db_node.tls_mode, TlsMode::Tls);

        let vm_db_node =
            build_whmcs_db_node_config(&whm_default_conf.whmcs, ServerType::Vmess).unwrap();
        assert_eq!(vm_db_node.tls_mode, TlsMode::None);
    }

    #[test]
    fn test_audit_rule_normalization_ppanel_uniproxy_whmcs_soga_v1() {
        use crate::serde_util::normalize_detect_list_rule;

        // 1. Normalize detect list rules:
        //    8 preserved prefixes vs automatic `"regexp:"` prefixing (including non-prefix `:` like `(?:...)`)
        assert_eq!(normalize_detect_list_rule("   "), None);
        for kept in [
            "ip:1.2.3.0/24",
            "geoip:cn",
            "full:exact.example.com",
            "port:25",
            "regexp:(?i)torrent",
            "domain:ads.example.com",
            "keyword:casino",
            "geosite:category-ads-all",
        ] {
            assert_eq!(
                normalize_detect_list_rule(&format!("  {kept}  ")),
                Some(kept.to_owned())
            );
        }
        assert_eq!(
            normalize_detect_list_rule(" (?i)mining "),
            Some("regexp:(?i)mining".to_owned())
        );
        assert_eq!(
            normalize_detect_list_rule("(?:Subject|HELO)"),
            Some("regexp:(?:Subject|HELO)".to_owned())
        );
        assert_eq!(
            normalize_detect_list_rule("http://phish.test"),
            Some("regexp:http://phish.test".to_owned())
        );

        // 2. `soga-v1` does NOT call: bare rules stay unprefixed (`Keyword`)
        let sv1 = crate::soga_v1::user::parse_full_pull(
            ServerType::Vless,
            false,
            br#"{"code":0,"data":{"config":{"port":443}}}"#,
            br#"{"code":0,"data":[]}"#,
            br#"{"code":0,"data":[{"id":1,"rule":"sina.com"},{"id":2,"rule":"regexp:(?i)spam"}]}"#,
            br#"{"code":0,"data":[]}"#,
        )
        .unwrap();
        assert_eq!(sv1.audit_rules[0].rule, "sina.com");
        assert_eq!(sv1.audit_rules[1].rule, "regexp:(?i)spam");

        // 3. ProxyPanel: `"reg"` -> `"regexp:<pat>"`, `"domain"` -> `"domain:<pat>"`
        let ppn = crate::proxypanel::user::parse_full_pull(
            ServerType::Vmess,
            br#"{"code":200,"data":{"v2_port":443,"v2_tls":0,"v2_net":"tcp"}}"#,
            br#"{"code":200,"data":[]}"#,
            br#"{"code":200,"data":{"mode":"reject","rules":[{"id":11,"type":"reg","pattern":"(?i)bt"},{"id":12,"type":"domain","pattern":"ads.test"}]}}"#,
        )
        .unwrap();
        assert_eq!(ppn.audit_rules.len(), 2);
        assert_eq!(ppn.audit_rules[0].id, 11);
        assert_eq!(ppn.audit_rules[0].rule, "regexp:(?i)bt");
        assert_eq!(ppn.audit_rules[1].id, 12);
        assert_eq!(ppn.audit_rules[1].rule, "domain:ads.test");

        // 4. PPanel + +: `data.block` & `data.dns`
        let pp = crate::ppanel::user::parse_full_pull(
            ServerType::Vless,
            "vless",
            false,
            br#"{
                "code": 200,
                "data": {
                    "pull_interval": 35,
                    "push_interval": 45,
                    "dns": [
                        { "proto": "https", "address": "1.1.1.1/dns-query", "domains": ["suffix:openai.com", "chatgpt.com", "regex:^api\\..*"] }
                    ],
                    "block": ["regex:(?i)spam", "suffix:tracker.test", "exact.bad.test", "keyword:casino"],
                    "protocols": [{ "protocol": "vless", "enable": true, "port": 443, "transport": "tcp", "security": "none" }]
                }
            }"#,
            br#"{"code":200,"data":{"users":[]}}"#,
        )
        .unwrap();
        assert_eq!(pp.pull_interval_secs, Some(35));
        assert_eq!(pp.push_interval_secs, Some(45));
        assert_eq!(pp.node.dns_routes.len(), 1);
        assert_eq!(pp.node.dns_routes[0].dns, "https://1.1.1.1/dns-query");
        assert_eq!(
            pp.node.dns_routes[0].domains,
            vec!["domain:openai.com", "full:chatgpt.com", "regexp:^api\\..*"]
        );
        let pp_rules: Vec<&str> = pp.audit_rules.iter().map(|r| r.rule.as_str()).collect();
        assert_eq!(
            pp_rules,
            vec![
                "regexp:(?i)spam",
                "domain:tracker.test",
                "full:exact.bad.test",
                "keyword:casino"
            ]
        );

        // 5. UniProxy (` -> `: XBoard / XiaoV2Board / V2Board) preserves prefixes verbatim
        let xb = crate::xboard::user::parse_config_and_users(
            ServerType::Vless,
            false,
            br#"{
                "server_port": 443,
                "network": "tcp",
                "routes": [
                    { "id": 9, "action": "block", "match": ["baidu.com", "domain:ads.com", "regexp:(?i)torrent", "keyword:casino"] }
                ]
            }"#,
            br#"{"users":[]}"#,
        )
        .unwrap();
        assert_eq!(xb.audit_rules.len(), 4);
        assert!(xb.audit_rules.iter().all(|r| r.id == 9));
        let xb_rules: Vec<&str> = xb.audit_rules.iter().map(|r| r.rule.as_str()).collect();
        assert_eq!(
            xb_rules,
            vec![
                "baidu.com",
                "domain:ads.com",
                "regexp:(?i)torrent",
                "keyword:casino"
            ]
        );

        // 6. WHMCS WebAPI preserves `regexp:` / `domain:` / bare keywords verbatim
        let whm = crate::whmcs::user::parse_webapi_pull(
            ServerType::Trojan,
            br#"{"port":443,"routing":{"rules":[{"outboundTag":"block","domain":["spam.org","regexp:(?i)torrent","domain:ads.org"]}]}}"#,
            br#"{"users":[]}"#,
        )
        .unwrap();
        let whm_rules: Vec<&str> = whm.audit_rules.iter().map(|r| r.rule.as_str()).collect();
        assert_eq!(
            whm_rules,
            vec!["spam.org", "regexp:(?i)torrent", "domain:ads.org"]
        );
    }

    #[test]
    fn test_ppanel_ss2022_server_key_ssr_type_conflict_online_flatten_and_plugin_opts() {
        use base64::Engine;
        use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
        use sha2::{Digest, Sha256};

        // 1. `#7`: PPanel plaintext UUID `server_key` on `2022-blake3-*` encodes full UTF-8 bytes
        //    to Base64 so downstream `decode_ss2022_psk` derives `SHA-256(raw)[..key_len]`.
        let uuid_raw = b"b831381d-6324-4d53-ad4f-8cda48b30811";
        let uuid_sha256 = Sha256::digest(uuid_raw);

        let pp_ss128 = crate::ppanel::user::parse_v2_server_config(
            ServerType::Ss,
            "shadowsocks",
            false,
            br#"{
                "code": 200,
                "data": {
                    "protocols": [
                        {
                            "type": "shadowsocks",
                            "enable": true,
                            "port": 8388,
                            "cipher": "2022-blake3-aes-128-gcm",
                            "server_key": "b831381d-6324-4d53-ad4f-8cda48b30811"
                        }
                    ]
                }
            }"#,
        )
        .expect("ppanel ss2022-128 plaintext server_key");
        assert_eq!(pp_ss128.0.password, STANDARD.encode(uuid_raw));
        let psk128 =
            soga_proxy::protocol::shadowsocks::decode_ss2022_psk(&pp_ss128.0.password, 16)
                .expect("decode_ss2022_psk 16B");
        assert_eq!(AsRef::<[u8]>::as_ref(&psk128), &uuid_sha256[..16]);

        let pp_ss256 = crate::ppanel::user::parse_v2_server_config(
            ServerType::Ss,
            "shadowsocks",
            false,
            br#"{
                "code": 200,
                "data": {
                    "protocols": [
                        {
                            "type": "shadowsocks",
                            "enable": true,
                            "port": 8389,
                            "cipher": "2022-blake3-aes-256-gcm",
                            "server_key": "b831381d-6324-4d53-ad4f-8cda48b30811"
                        }
                    ]
                }
            }"#,
        )
        .expect("ppanel ss2022-256 plaintext server_key");
        assert_eq!(pp_ss256.0.password, STANDARD.encode(uuid_raw));
        let psk256 =
            soga_proxy::protocol::shadowsocks::decode_ss2022_psk(&pp_ss256.0.password, 32)
                .expect("decode_ss2022_psk 32B");
        assert_eq!(AsRef::<[u8]>::as_ref(&psk256), &uuid_sha256[..32]);

        // Exact 16-byte plaintext (whose accidental Base64 decode would only be 12B < 16B) encodes full 16B
        let exact_plain_16 = crate::ppanel::user::normalize_ppanel_ss_server_key(
            "2022-blake3-aes-128-gcm",
            "0123456789abcdef",
        );
        assert_eq!(exact_plain_16, STANDARD.encode(b"0123456789abcdef"));
        let psk_exact_16 =
            soga_proxy::protocol::shadowsocks::decode_ss2022_psk(&exact_plain_16, 16)
                .expect("decode_ss2022_psk exact 16B");
        assert_eq!(AsRef::<[u8]>::as_ref(&psk_exact_16), b"0123456789abcdef");

        // Already-valid 16B AND 32B Base64 `server_key` on 16B `2022-blake3-aes-128-gcm` are preserved verbatim
        let valid_b64_16 = STANDARD.encode([0x42u8; 16]);
        let pp_b64_kept = crate::ppanel::user::normalize_ppanel_ss_server_key(
            "2022-blake3-aes-128-gcm",
            &valid_b64_16,
        );
        assert_eq!(pp_b64_kept, valid_b64_16);

        let raw_32 = [0x55u8; 32];
        let valid_b64_32 = STANDARD.encode(raw_32);
        let valid_b64_32_nopad = STANDARD_NO_PAD.encode(raw_32);
        assert_eq!(
            crate::ppanel::user::normalize_ppanel_ss_server_key(
                "2022-blake3-aes-128-gcm",
                &valid_b64_32,
            ),
            valid_b64_32
        );
        assert_eq!(
            crate::ppanel::user::normalize_ppanel_ss_server_key(
                "2022-blake3-aes-128-gcm",
                &valid_b64_32_nopad,
            ),
            valid_b64_32_nopad
        );
        let psk_from_32b_b64 =
            soga_proxy::protocol::shadowsocks::decode_ss2022_psk(&valid_b64_32, 16)
                .expect("decode_ss2022_psk 32B b64 on 16B cipher");
        assert_eq!(
            AsRef::<[u8]>::as_ref(&psk_from_32b_b64),
            &Sha256::digest(raw_32)[..16]
        );

        // 2. `#9` & `#123`: PPanel SSR `type` + `protocol` coexistence at index 0 MUST NOT error
        //    nor block subsequent VLESS / Hysteria2 (`obfs-password` alias) / SS protocols!
        let multi_proto_json = br#"{
            "code": 200,
            "data": {
                "dns": [
                    {
                        "proto": "https",
                        "address": "1.1.1.1/dns-query",
                        "domains": { "0": "suffix:alpha.test", "2": "suffix:beta.test", "10": "suffix:gamma.test" }
                    }
                ],
                "protocols": [
                    {
                        "type": "shadowsocksr",
                        "enable": true,
                        "port": 18388,
                        "cipher": "aes-256-cfb",
                        "protocol": "auth_aes128_md5",
                        "obfs": "tls1.2_ticket_auth",
                        "server_key": "ssr_shared_pw"
                    },
                    {
                        "type": "unknown_future_proto",
                        "enable": ["malformed_non_matching_entry_ignored"]
                    },
                    {
                        "type": "hysteria2",
                        "enable": true,
                        "port": 2443,
                        "security": "tls",
                        "sni": "hy2.example.com",
                        "obfs": "salamander",
                        "obfs-password": "hy2-salamander-secret",
                        "up_mbps": 100,
                        "down_mbps": 200
                    },
                    {
                        "type": "vless",
                        "enable": true,
                        "port": 443,
                        "transport": "tcp",
                        "security": "none"
                    }
                ]
            }
        }"#;

        let (ssr_node, _, _, _) = crate::ppanel::user::parse_v2_server_config(
            ServerType::Ssr,
            "shadowsocksr",
            false,
            multi_proto_json,
        )
        .expect("ppanel ssr with coexisting type and protocol");
        assert_eq!(ssr_node.port, 18388);
        assert_eq!(ssr_node.method, "aes-256-cfb");
        assert_eq!(ssr_node.protocol, "auth_aes128_md5");
        assert_eq!(ssr_node.obfs, "tls1.2_ticket_auth");
        assert_eq!(
            ssr_node.dns_routes[0].domains,
            vec!["domain:alpha.test", "domain:beta.test", "domain:gamma.test"]
        );

        let (hy2_node, _, _, _) = crate::ppanel::user::parse_v2_server_config(
            ServerType::Hysteria,
            "hysteria2",
            false,
            multi_proto_json,
        )
        .expect("ppanel hysteria2 after ssr entry");
        assert_eq!(hy2_node.obfs, "salamander");
        assert_eq!(hy2_node.obfs_password, "hy2-salamander-secret");

        let (vless_node, _, _, _) = crate::ppanel::user::parse_v2_server_config(
            ServerType::Vless,
            "vless",
            false,
            multi_proto_json,
        )
        .expect("ppanel vless after ssr entry");
        assert_eq!(vless_node.port, 443);

        // 3. `#68`: `/v1/server/online` flattens `(uid, ip)` into single-string `"ip"` entries
        let online_records = [AliveIpRecord {
            user_id: 1001,
            ips: vec!["1.2.3.4".into(), "5.6.7.8".into()],
        }];
        let online_payload = crate::ppanel::user::build_ppanel_online_payload(&online_records);
        assert_eq!(
            serde_json::to_string(&online_payload).unwrap(),
            r#"{"users":[{"uid":1001,"ip":"1.2.3.4"},{"uid":1001,"ip":"5.6.7.8"}]}"#
        );

        // 4. `#123`: `plugin_opts` JSON object, SIP003 `mode=http;host=...`, and `plugin="none"` fallback
        let (ss_obj_opts, _, _, _) = crate::ppanel::user::parse_v2_server_config(
            ServerType::Ss,
            "shadowsocks",
            false,
            br#"{
                "code": 200,
                "data": {
                    "type": "shadowsocks",
                    "enable": true,
                    "port": 8388,
                    "cipher": "aes-256-gcm",
                    "plugin": "simple-obfs",
                    "plugin_opts": { "mode": "http", "host": "obj.example.com", "path": "/obj" }
                }
            }"#,
        )
        .expect("ppanel plugin_opts json object");
        assert_eq!(ss_obj_opts.ss_simple_obfs, SimpleObfsMode::Http);
        assert_eq!(ss_obj_opts.host, "obj.example.com");
        assert_eq!(ss_obj_opts.path, "/obj");

        let (ss_str_opts, _, _, _) = crate::ppanel::user::parse_v2_server_config(
            ServerType::Ss,
            "shadowsocks",
            false,
            br#"{
                "code": 200,
                "data": {
                    "type": "shadowsocks",
                    "enable": true,
                    "port": 8388,
                    "cipher": "aes-256-gcm",
                    "plugin": "obfs-local",
                    "plugin_opts": "mode=tls;host=sip.example.com"
                }
            }"#,
        )
        .expect("ppanel plugin_opts mode=... string");
        assert_eq!(ss_str_opts.ss_simple_obfs, SimpleObfsMode::Tls);
        assert_eq!(ss_str_opts.host, "sip.example.com");

        let (ss_none_fallback, _, _, _) = crate::ppanel::user::parse_v2_server_config(
            ServerType::Ss,
            "shadowsocks",
            false,
            br#"{
                "code": 200,
                "data": {
                    "type": "shadowsocks",
                    "enable": true,
                    "port": 8388,
                    "cipher": "aes-256-gcm",
                    "plugin": "None",
                    "obfs": "http",
                    "obfs_host": "fallback.example.com",
                    "obfs_path": "/fb"
                }
            }"#,
        )
        .expect("ppanel plugin=none fallback to obfs");
        assert_eq!(ss_none_fallback.ss_simple_obfs, SimpleObfsMode::Http);
        assert_eq!(ss_none_fallback.host, "fallback.example.com");
        assert_eq!(ss_none_fallback.path, "/fb");
    }

    #[test]
    fn test_sspanel_coexisting_custom_config_vmess_segments_zero_rate_and_uuid_v3_pipe() {
        use md5::{Digest, Md5};

        use crate::sspanel::db::{sql_batch_update_user_traffic, sql_insert_user_traffic_log};
        use crate::sspanel::node::parse_sspanel_node;
        use crate::sspanel::user::derive_sspanel_uuid_v3;
        use crate::whmcs::db::{build_whmcs_db_node_config, sql_batch_update_whmcs_traffic};

        // 1. `#8`: Coexisting synonymous keys in official SSPanel `custom_config` templates
        let coexisting_cc = serde_json::json!({
            "offset_port_node": "18443",
            "offset_port_user": "443",
            "v2_port": "9443",
            "host": "ws.cdn.example.com",
            "sni": "sni.tls.example.com",
            "v2_host": "legacy.example.com",
            "obfs_host": "obfs.example.com",
            "path": "/ws-main",
            "v2_path": "/ws-legacy",
            "obfs_path": "/obfs",
            "servicename": "grpc-main",
            "service_name": "grpc-alt",
            "method": "2022-blake3-aes-128-gcm",
            "cipher": "aes-256-gcm",
            "encryption": "aes-128-gcm",
            "server_key": "MAIN_SERVER_KEY",
            "password": "ALT_PASSWORD",
            "network": "ws",
            "security": "tls"
        });
        let vm_cc = parse_sspanel_node(
            ServerType::Vmess,
            "node.example.com",
            Some(&coexisting_cc),
            0.0,
            1.0,
            &[],
        )
        .expect("coexisting custom_config vmess");
        assert_eq!(vm_cc.port, 18443);
        assert_eq!(vm_cc.transport, TransportKind::Ws);
        assert_eq!(vm_cc.tls_mode, TlsMode::Tls);
        assert_eq!(vm_cc.host, "ws.cdn.example.com");
        assert_eq!(vm_cc.path, "/ws-main");
        assert_eq!(vm_cc.server_names, vec!["sni.tls.example.com"]);

        let ss_cc = parse_sspanel_node(
            ServerType::Ss,
            "node.example.com",
            Some(&coexisting_cc),
            0.0,
            1.0,
            &[],
        )
        .expect("coexisting custom_config ss");
        assert_eq!(ss_cc.port, 18443);
        assert_eq!(ss_cc.cipher, "2022-blake3-aes-128-gcm");
        assert_eq!(ss_cc.password, "MAIN_SERVER_KEY");

        // Empty `offset_port_node` falls back to `offset_port_user` without duplicate field error
        let empty_node_port_cc = serde_json::json!({
            "offset_port_node": "",
            "offset_port_user": "20443",
            "host": "",
            "sni": "fallback-sni.example.com"
        });
        let tr_cc = parse_sspanel_node(
            ServerType::Trojan,
            "trojan.example.com",
            Some(&empty_node_port_cc),
            0.0,
            1.0,
            &[],
        )
        .expect("empty offset_port_node fallback");
        assert_eq!(tr_cc.port, 20443);
        assert_eq!(tr_cc.server_names, vec!["fallback-sni.example.com"]);

        // 2. `#67`: SSPanel VMess `server` segment order auto-detection (`;ws;tls`, 4-seg `;ws`, `;http`, `;grpc;tls`)
        let vm_ws_tls = parse_sspanel_node(
            ServerType::Vmess,
            "hk.example.com;443;0;ws;tls;path=/v2|host=cdn.hk.example.com",
            None,
            0.0,
            1.0,
            &[],
        )
        .expect("vmess 6-seg ;ws;tls;opts");
        assert_eq!(vm_ws_tls.transport, TransportKind::Ws);
        assert_eq!(vm_ws_tls.tls_mode, TlsMode::Tls);
        assert_eq!(vm_ws_tls.path, "/v2");
        assert_eq!(vm_ws_tls.host, "cdn.hk.example.com");

        let vm_5seg = parse_sspanel_node(
            ServerType::Vmess,
            "hk.example.com;443;0;ws;tls",
            None,
            0.0,
            1.0,
            &[],
        )
        .expect("vmess 5-seg ;ws;tls");
        assert_eq!(vm_5seg.transport, TransportKind::Ws);
        assert_eq!(vm_5seg.tls_mode, TlsMode::Tls);

        let vm_4seg = parse_sspanel_node(
            ServerType::Vmess,
            "hk.example.com;80;0;ws",
            None,
            0.0,
            1.0,
            &[],
        )
        .expect("vmess 4-seg ;ws");
        assert_eq!(vm_4seg.transport, TransportKind::Ws);
        assert_eq!(vm_4seg.tls_mode, TlsMode::None);

        let vm_http = parse_sspanel_node(
            ServerType::Vmess,
            "hk.example.com;8080;0;http",
            None,
            0.0,
            1.0,
            &[],
        )
        .expect("vmess 4-seg ;http");
        assert_eq!(vm_http.transport, TransportKind::Http);
        assert_eq!(vm_http.tls_mode, TlsMode::None);

        let vm_grpc_tls = parse_sspanel_node(
            ServerType::Vmess,
            "hk.example.com;443;0;grpc;tls;servicename=gun",
            None,
            0.0,
            1.0,
            &[],
        )
        .expect("vmess ;grpc;tls");
        assert_eq!(vm_grpc_tls.transport, TransportKind::Grpc);
        assert_eq!(vm_grpc_tls.tls_mode, TlsMode::Tls);
        assert_eq!(vm_grpc_tls.service_name, "gun");

        // `N11`: `host;443;0;tcp;<ws|h2|http|grpc>;...` where 4th segment `"tcp"` denotes non-TLS
        let vm_tcp_ws = parse_sspanel_node(
            ServerType::Vmess,
            "host.example.com;443;0;tcp;ws;path=/ws|host=ws.example.com",
            None,
            0.0,
            1.0,
            &[],
        )
        .expect("vmess ;tcp;ws;path=/ws");
        assert_eq!(vm_tcp_ws.port, 443);
        assert_eq!(vm_tcp_ws.transport, TransportKind::Ws);
        assert_eq!(vm_tcp_ws.tls_mode, TlsMode::None);
        assert_eq!(vm_tcp_ws.path, "/ws");
        assert_eq!(vm_tcp_ws.host, "ws.example.com");

        let vm_tcp_h2 = parse_sspanel_node(
            ServerType::Vmess,
            "host.example.com;8080;0;tcp;h2;path=/h2",
            None,
            0.0,
            1.0,
            &[],
        )
        .expect("vmess ;tcp;h2");
        assert_eq!(vm_tcp_h2.transport, TransportKind::H2);
        assert_eq!(vm_tcp_h2.tls_mode, TlsMode::None);
        assert_eq!(vm_tcp_h2.path, "/h2");

        let vm_tcp_grpc = parse_sspanel_node(
            ServerType::Vmess,
            "host.example.com;8081;0;tcp;grpc;servicename=plain_gun",
            None,
            0.0,
            1.0,
            &[],
        )
        .expect("vmess ;tcp;grpc");
        assert_eq!(vm_tcp_grpc.transport, TransportKind::Grpc);
        assert_eq!(vm_tcp_grpc.tls_mode, TlsMode::None);
        assert_eq!(vm_tcp_grpc.service_name, "plain_gun");

        let vm_plain_tcp = parse_sspanel_node(
            ServerType::Vmess,
            "host.example.com;80;0;tcp",
            None,
            0.0,
            1.0,
            &[],
        )
        .expect("vmess 4-seg ;tcp");
        assert_eq!(vm_plain_tcp.transport, TransportKind::Tcp);
        assert_eq!(vm_plain_tcp.tls_mode, TlsMode::None);

        // 3. `#62`: Explicit `0.0` traffic rate preserved as free (`0`), while SQL `NULL` / `< 0` / `NaN` -> `1.0`
        let sample_traffic = vec![TrafficRecord {
            user_id: 1001,
            up: 1000,
            down: 2000,
        }];
        assert_eq!(
            sql_batch_update_user_traffic(&sample_traffic, 0.0, 1700000100).unwrap(),
            "update user set u = case id when 1001 then u + 0 end, d = case id when 1001 then d + 0 end, t = 1700000100 where id in (1001)"
        );
        assert_eq!(
            sql_insert_user_traffic_log(42, &sample_traffic, 0.0, 1700000100).unwrap(),
            "insert into user_traffic_log(user_id, u, d, node_id, rate, traffic, log_time) values (1001,1000,2000,42,0,'0.00B',1700000100)"
        );
        assert_eq!(
            sql_batch_update_user_traffic(&sample_traffic, -1.0, 1700000100).unwrap(),
            "update user set u = case id when 1001 then u + 1000 end, d = case id when 1001 then d + 2000 end, t = 1700000100 where id in (1001)"
        );
        assert_eq!(
            sql_batch_update_user_traffic(&sample_traffic, f64::NAN, 1700000100).unwrap(),
            "update user set u = case id when 1001 then u + 1000 end, d = case id when 1001 then d + 2000 end, t = 1700000100 where id in (1001)"
        );
        assert_eq!(
            crate::db::mysql_value_to_opt_f64(&mysql_async::Value::NULL).unwrap(),
            None
        );
        assert_eq!(
            crate::db::mysql_value_to_opt_f64(&mysql_async::Value::Double(0.0)).unwrap(),
            Some(0.0)
        );
        assert_eq!(
            sql_batch_update_whmcs_traffic(ServerType::Vmess, &sample_traffic, 0.0, 1700000200)
                .unwrap()
                .unwrap(),
            "update user set u = case id when 1001 then u + 0 end, d = case id when 1001 then d + 0 end, t = 1700000200 where id in (1001)"
        );
        let free_whmcs = make_conf("whmcs_port=443\nwhmcs_rate=0");
        assert_eq!(
            build_whmcs_db_node_config(&free_whmcs.whmcs, ServerType::Trojan)
                .unwrap()
                .traffic_rate,
            0.0
        );
        let neg_whmcs = make_conf("whmcs_port=443\nwhmcs_rate=-2");
        assert_eq!(
            build_whmcs_db_node_config(&neg_whmcs.whmcs, ServerType::Trojan)
                .unwrap()
                .traffic_rate,
            1.0
        );

        // 4. `#69`: `derive_sspanel_uuid_v3` uses `"{user_id}|{passwd}"` pipe delimiter
        let dns_ns: [u8; 16] = [
            0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4,
            0x30, 0xc8,
        ];
        let mut pipe_md5 = Md5::new();
        pipe_md5.update(dns_ns);
        pipe_md5.update(b"10|legacy_password");
        let mut expected_bytes: [u8; 16] = pipe_md5.finalize().into();
        expected_bytes[6] = (expected_bytes[6] & 0x0f) | 0x30;
        expected_bytes[8] = (expected_bytes[8] & 0x3f) | 0x80;
        let expected_uuid = uuid::Uuid::from_bytes(expected_bytes).hyphenated().to_string();

        let mut dash_md5 = Md5::new();
        dash_md5.update(dns_ns);
        dash_md5.update(b"10-legacy_password");
        let mut old_dash_bytes: [u8; 16] = dash_md5.finalize().into();
        old_dash_bytes[6] = (old_dash_bytes[6] & 0x0f) | 0x30;
        old_dash_bytes[8] = (old_dash_bytes[8] & 0x3f) | 0x80;
        let old_dash_uuid = uuid::Uuid::from_bytes(old_dash_bytes).hyphenated().to_string();

        let got_uuid = derive_sspanel_uuid_v3(10, "legacy_password");
        assert_eq!(got_uuid, expected_uuid);
        assert_ne!(got_uuid, old_dash_uuid);
    }

    #[test]
    fn test_xiaov2board_v2node_cert_compat_comma_dns_env_and_fault_tolerant_xhttp_extra() {
        // 1. `#71`: `xiaov2board` `v2node` `"provider"` alias + comma-separated `dns_env`
        let xiao_dns = crate::xiaov2board::user::parse_config_and_users(
            ServerType::Vless,
            true,
            br#"{
                "protocol": "vless",
                "server_port": 443,
                "network": "tcp",
                "tls": 1,
                "tls_settings": {
                    "server_name": "v2node.example.com",
                    "cert_mode": "dns",
                    "provider": "cloudflare",
                    "dns_env": "CF_API_EMAIL=ops@example.com,CF_DNS_API_TOKEN=cf_tok_999\nCF_ZONE_ID=zone_1"
                }
            }"#,
            br#"{"users":[]}"#,
        )
        .expect("xiaov2board v2node dns provider + comma dns_env");
        assert_eq!(xiao_dns.node.cert_mode_override.as_deref(), Some("dns"));
        assert_eq!(
            xiao_dns.node.cert_dns_provider.as_deref(),
            Some("cloudflare")
        );
        assert_eq!(
            xiao_dns
                .node
                .cert_dns_env
                .get("CF_API_EMAIL")
                .map(String::as_str),
            Some("ops@example.com")
        );
        assert_eq!(
            xiao_dns
                .node
                .cert_dns_env
                .get("CF_DNS_API_TOKEN")
                .map(String::as_str),
            Some("cf_tok_999")
        );
        assert_eq!(
            xiao_dns
                .node
                .cert_dns_env
                .get("CF_ZONE_ID")
                .map(String::as_str),
            Some("zone_1")
        );

        // `cert_mode` `"none"` or unlisted values fall back to local `soga.conf` (`cert_mode_override = None`),
        // whereas `"file"` / `"manual"` set `cert_mode_override = Some("file")` across all 3 panels (`#71`).
        for mode in ["none", "local_custom"] {
            let body = format!(
                r#"{{"protocol":"trojan","server_port":443,"tls":1,"tls_settings":{{"server_name":"a.example.com","cert_mode":"{mode}"}}}}"#
            );
            let parsed = crate::xiaov2board::user::parse_config_and_users(
                ServerType::Trojan,
                true,
                body.as_bytes(),
                br#"{"users":[]}"#,
            )
            .unwrap_or_else(|e| panic!("cert_mode={mode} should not bail: {e}"));
            assert_eq!(parsed.node.cert_mode_override, None);
            assert_eq!(parsed.node.cert_file_override, None);
            assert_eq!(parsed.node.key_file_override, None);
        }

        for mode in ["file", "manual"] {
            // XiaoV2Board without paths -> cert_mode_override=None so local ACME/self applies (`P5`)
            let xiao_no_path = crate::xiaov2board::user::parse_config_and_users(
                ServerType::Trojan,
                true,
                format!(
                    r#"{{"protocol":"trojan","server_port":443,"tls":1,"tls_settings":{{"server_name":"a.example.com","cert_mode":"{mode}"}}}}"#
                )
                .as_bytes(),
                br#"{"users":[]}"#,
            )
            .unwrap();
            assert_eq!(xiao_no_path.node.cert_mode_override, None);
            assert_eq!(xiao_no_path.node.cert_file_override, None);
            assert_eq!(xiao_no_path.node.key_file_override, None);

            // XiaoV2Board with certFile / keyFile aliases
            let xiao_with_path = crate::xiaov2board::user::parse_config_and_users(
                ServerType::Trojan,
                true,
                format!(
                    r#"{{"protocol":"trojan","server_port":443,"tls":1,"tls_settings":{{"server_name":"a.example.com","cert_mode":"{mode}","certFile":"/etc/soga/xiao.crt","keyFile":"/etc/soga/xiao.key"}}}}"#
                )
                .as_bytes(),
                br#"{"users":[]}"#,
            )
            .unwrap();
            assert_eq!(
                xiao_with_path.node.cert_mode_override.as_deref(),
                Some("file")
            );
            assert_eq!(
                xiao_with_path.node.cert_file_override.as_deref(),
                Some("/etc/soga/xiao.crt")
            );
            assert_eq!(
                xiao_with_path.node.key_file_override.as_deref(),
                Some("/etc/soga/xiao.key")
            );

            // Xboard with cert_path / key_path aliases and without paths
            let xb_no_path = crate::xboard::user::parse_config_and_users(
                ServerType::Trojan,
                false,
                format!(
                    r#"{{"server_port":443,"tls":1,"cert_config":{{"cert_mode":"{mode}"}}}}"#
                )
                .as_bytes(),
                br#"{"users":[]}"#,
            )
            .unwrap();
            assert_eq!(xb_no_path.node.cert_mode_override.as_deref(), Some("file"));
            assert_eq!(xb_no_path.node.cert_file_override, None);
            assert_eq!(xb_no_path.node.key_file_override, None);

            let xb_with_path = crate::xboard::user::parse_config_and_users(
                ServerType::Trojan,
                false,
                format!(
                    r#"{{"server_port":443,"tls":1,"cert_config":{{"cert_mode":"{mode}","cert_path":"/etc/soga/xb.pem","key_path":"/etc/soga/xb.key"}}}}"#
                )
                .as_bytes(),
                br#"{"users":[]}"#,
            )
            .unwrap();
            assert_eq!(
                xb_with_path.node.cert_mode_override.as_deref(),
                Some("file")
            );
            assert_eq!(
                xb_with_path.node.cert_file_override.as_deref(),
                Some("/etc/soga/xb.pem")
            );
            assert_eq!(
                xb_with_path.node.key_file_override.as_deref(),
                Some("/etc/soga/xb.key")
            );

            // PPanel with cert_file / key_file and without paths
            let (pp_no_path, _, _, _) = crate::ppanel::user::parse_v2_server_config(
                ServerType::Trojan,
                "trojan",
                false,
                format!(
                    r#"{{"code":200,"data":{{"protocol":"trojan","enable":true,"port":443,"security":"tls","sni":"pp.example.com","cert_mode":"{mode}"}}}}"#
                )
                .as_bytes(),
            )
            .unwrap();
            assert_eq!(pp_no_path.cert_mode_override.as_deref(), Some("file"));
            assert_eq!(pp_no_path.cert_file_override, None);
            assert_eq!(pp_no_path.key_file_override, None);

            let (pp_with_path, _, _, _) = crate::ppanel::user::parse_v2_server_config(
                ServerType::Trojan,
                "trojan",
                false,
                format!(
                    r#"{{"code":200,"data":{{"protocol":"trojan","enable":true,"port":443,"security":"tls","sni":"pp.example.com","cert_mode":"{mode}","cert_file":"/etc/soga/pp.crt","key_file":"/etc/soga/pp.key"}}}}"#
                )
                .as_bytes(),
            )
            .unwrap();
            assert_eq!(pp_with_path.cert_mode_override.as_deref(), Some("file"));
            assert_eq!(
                pp_with_path.cert_file_override.as_deref(),
                Some("/etc/soga/pp.crt")
            );
            assert_eq!(
                pp_with_path.key_file_override.as_deref(),
                Some("/etc/soga/pp.key")
            );
        }

        // 2. `#78`: `parse_xhttp_extra_value` sessionID aliases & per-field fault tolerance
        let mixed_extra = serde_json::json!({
            "headers": { "X-Ok": "yes", "X-Num": 42, "X-Skip": ["arr"] },
            "xPaddingBytes": "100-broken",
            "noSSEHeader": true,
            "scMaxEachPostBytes": "4096-8192",
            "scMaxBufferedPosts": "not-an-int",
            "sessionIDPlacement": "header",
            "sessionIDKey": "X-Session-ID",
            "uplinkHTTPMethod": "PUT",
            "seqKey": ["invalid-array-type"],
            "serverMaxHeaderBytes": 9999999999999i64
        });
        let extra = crate::serde_util::parse_xhttp_extra_value(Some(&mixed_extra))
            .expect("fault-tolerant parse_xhttp_extra_value");
        assert_eq!(extra.headers.get("X-Ok").map(String::as_str), Some("yes"));
        assert_eq!(extra.headers.get("X-Num").map(String::as_str), Some("42"));
        assert!(!extra.headers.contains_key("X-Skip"));
        assert_eq!(extra.x_padding_bytes, None);
        assert!(extra.no_sse_header);
        assert_eq!(
            extra.sc_max_each_post_bytes,
            Some(RangeParam::range(4096, 8192))
        );
        assert_eq!(extra.sc_max_buffered_posts, None);
        assert_eq!(extra.session_placement, "header");
        assert_eq!(extra.session_key, "X-Session-ID");
        assert_eq!(extra.uplink_http_method, "PUT");
        assert_eq!(extra.seq_key, "");
        assert_eq!(extra.server_max_header_bytes, None);
    }

    #[tokio::test]
    async fn test_all_9_webapi_panels_preserve_webapi_url_query_params() {
        // 1. Direct `join_panel_endpoint` helper checks (including sub-query concatenation)
        let base_q = Url::parse("https://gw.example.com/proxy/?gateway_token=xyz&env=prod").unwrap();
        assert_eq!(
            join_panel_endpoint(&base_q, "api/v1/node")
                .unwrap()
                .as_str(),
            "https://gw.example.com/proxy/api/v1/node?gateway_token=xyz&env=prod"
        );
        assert_eq!(
            join_panel_endpoint(&base_q, "/v1/server/user?extra=1")
                .unwrap()
                .as_str(),
            "https://gw.example.com/proxy/v1/server/user?gateway_token=xyz&env=prod&extra=1"
        );

        // 2. All 9 WebAPI panels preserve `?gateway_token=xyz` on `webapi_url`
        let sv1 = soga_v1::SogaV1Panel::new(&make_conf(
            "type=soga-v1\napi=webapi\nwebapi_url=https://gw.example.com/sub?gateway_token=xyz\nwebapi_key=k1",
        ))
        .unwrap();
        assert_eq!(
            sv1.endpoint_url("node").unwrap().as_str(),
            "https://gw.example.com/sub/api/v1/node?gateway_token=xyz"
        );

        let ppn = proxypanel::ProxypanelPanel::new(&make_conf(
            "type=proxypanel\napi=webapi\nwebapi_url=https://gw.example.com/sub?gateway_token=xyz\nwebapi_key=k2",
        ))
        .unwrap();
        assert_eq!(
            ppn.build_url(3, ServerType::Trojan, "node")
                .unwrap()
                .as_str(),
            "https://gw.example.com/sub/api/trojan/v1/node/3?gateway_token=xyz"
        );

        let xb = xboard::XboardPanel::new(&make_conf(
            "type=xboard\napi=webapi\nwebapi_url=https://gw.example.com/sub?gateway_token=xyz\nwebapi_key=k3",
        ))
        .unwrap();
        assert_eq!(
            xb.build_url(5, ServerType::Vless, "config")
                .unwrap()
                .as_str(),
            "https://gw.example.com/sub/api/v1/server/UniProxy/config?gateway_token=xyz&token=k3&node_id=5&node_type=vless"
        );

        let xiao = xiaov2board::Xiaov2boardPanel::new(&make_conf(
            "type=xiaov2board\nsub_type=v2node\napi=webapi\nwebapi_url=https://gw.example.com/sub?gateway_token=xyz\nwebapi_key=k4",
        ))
        .unwrap();
        assert_eq!(
            xiao.build_url(6, ServerType::Vless, "config")
                .unwrap()
                .as_str(),
            "https://gw.example.com/sub/api/v2/server/config?gateway_token=xyz&token=k4&node_id=6&node_type=v2node"
        );

        let v2b = v2board::V2boardPanel::new(&make_conf(
            "type=v2board\napi=webapi\nwebapi_url=https://gw.example.com/sub?gateway_token=xyz\nwebapi_key=k5",
        ))
        .unwrap();
        assert_eq!(
            v2b.build_url(2, ServerType::Vmess, "user")
                .unwrap()
                .as_str(),
            "https://gw.example.com/sub/api/v1/server/UniProxy/user?gateway_token=xyz&token=k5&node_id=2&node_type=v2ray"
        );

        let pp = ppanel::PpanelPanel::new(&make_conf(
            "type=ppanel\napi=webapi\nwebapi_url=https://gw.example.com/sub?gateway_token=xyz\nwebapi_key=k6",
        ))
        .unwrap();
        assert_eq!(
            pp.build_v2_config_url(9, ServerType::Hysteria)
                .unwrap()
                .as_str(),
            "https://gw.example.com/sub/v2/server/9?gateway_token=xyz&secret_key=k6"
        );
        assert_eq!(
            pp.build_v1_url(9, ServerType::Hysteria, "user")
                .unwrap()
                .as_str(),
            "https://gw.example.com/sub/v1/server/user?gateway_token=xyz&protocol=hysteria2&server_id=9&secret_key=k6"
        );

        let ssp = sspanel::webapi::SspanelWebapiPanel::new(&make_conf(
            "type=sspanel-uim\napi=webapi\nwebapi_url=https://gw.example.com/sub?gateway_token=xyz\nwebapi_key=k7",
        ))
        .unwrap();
        assert_eq!(
            ssp.build_url("nodes/1/info", Some(1)).unwrap().as_str(),
            "https://gw.example.com/sub/mod_mu/nodes/1/info?gateway_token=xyz&key=k7&node_id=1"
        );

        let whm = whmcs::webapi::WhmcsWebapiPanel::new(&make_conf(
            "type=whmcs\napi=webapi\nwebapi_url=https://gw.example.com/sub?gateway_token=xyz\nwebapi_key=k8",
        ))
        .unwrap();
        assert_eq!(
            whm.build_url(4, ServerType::Trojan, "config")
                .unwrap()
                .as_str(),
            "https://gw.example.com/sub/web_api/?gateway_token=xyz&token=k8&node_id=4&node_type=trojan&act=config"
        );

        let v2s = v2raysocks::V2raysocksPanel::new(&make_conf(
            "type=v2raysocks\napi=webapi\nwebapi_url=https://gw.example.com/sub?gateway_token=xyz\nwebapi_key=k9",
        ))
        .unwrap();
        assert_eq!(
            v2s.build_url(8, ServerType::Vless, "user")
                .unwrap()
                .as_str(),
            "https://gw.example.com/sub/modules/addons/v2raysocks_nodes/web_api.php/?gateway_token=xyz&token=k9&node_id=8&node_type=v2ray&act=user"
        );

        // 3. End-to-end wire verification for `soga_v1`, `proxypanel`, and `xboard` with `?gateway_token=xyz`
        let (mock_base, recorded, _count_304, stop_tx) = spawn_etag_mock_server(|req| {
            if req.target.starts_with("/gw/api/v1/node?") {
                MockRouteResp {
                    etag: None,
                    body: r#"{"code":0,"data":{"config":{"port":443}}}"#.into(),
                }
            } else if req.target.starts_with("/gw/api/v1/users?")
                || req.target.starts_with("/gw/api/v1/audit_rules?")
                || req.target.starts_with("/gw/api/v1/white_list?")
            {
                MockRouteResp {
                    etag: None,
                    body: r#"{"code":0,"data":[]}"#.into(),
                }
            } else if req.target.starts_with("/gw/api/trojan/v1/node/1?") {
                MockRouteResp {
                    etag: None,
                    body: r#"{"code":200,"data":{"port":443}}"#.into(),
                }
            } else if req.target.starts_with("/gw/api/trojan/v1/userList/1?")
                || req.target.starts_with("/gw/api/trojan/v1/nodeRule/1?")
            {
                MockRouteResp {
                    etag: None,
                    body: r#"{"code":200,"data":[]}"#.into(),
                }
            } else if req.target.starts_with("/gw/api/v1/server/UniProxy/config?") {
                MockRouteResp {
                    etag: None,
                    body: r#"{"server_port":443}"#.into(),
                }
            } else if req.target.starts_with("/gw/api/v1/server/UniProxy/user?") {
                MockRouteResp {
                    etag: None,
                    body: r#"{"users":[]}"#.into(),
                }
            } else {
                MockRouteResp {
                    etag: None,
                    body: r#"{"code":404}"#.into(),
                }
            }
        })
        .await;

        let gw_url = format!("{mock_base}gw?gateway_token=xyz");
        for ptype in ["soga-v1", "proxypanel", "xboard"] {
            let panel = Panel::new(&make_conf(&format!(
                "type={ptype}\napi=webapi\nwebapi_url={gw_url}\nwebapi_key=mk"
            )))
            .unwrap();
            let pulled = panel
                .pull(1, ServerType::Trojan)
                .await
                .unwrap_or_else(|e| panic!("{ptype} pull with gateway_token failed: {e}"));
            assert_eq!(pulled.node.port, 443);
        }

        let reqs = recorded.lock();
        assert!(
            reqs.iter()
                .all(|r| r.target.contains("gateway_token=xyz")),
            "every HTTP request target must preserve gateway_token=xyz: {reqs:?}"
        );
        let _ = stop_tx.send(());
    }
}
