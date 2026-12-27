use std::collections::HashMap;

use anyhow::{Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soga_config::ServerType;
use soga_proxy::{ProxyUser, TlsMode, TransportKind, XhttpConfig};
use tracing::warn;

use crate::serde_util::{
    RawUniProxyUser, assemble_vless_pq_decryption, de_bool, de_dns_env, de_f64, de_i64,
    de_lines_vec, de_str, de_string_vec, normalize_detect_list_rule, parse_comma_list,
    parse_mieru_transport, parse_sip003_obfs_value, parse_xhttp_extra_value,
};
use crate::{
    AliveIpRecord, MieruTransport, PanelAuditRule, PanelData, PanelDnsRoute, PanelNodeConfig,
    SimpleObfsMode, clamp_u32_f64, mbps_to_bps, uuid_to_credential,
};

#[derive(Debug, Deserialize)]
pub struct PpanelEnvelope<T> {
    #[serde(deserialize_with = "de_i64")]
    pub code: i64,
    #[serde(default, deserialize_with = "de_str")]
    pub message: String,
    pub data: Option<T>,
}

#[derive(Debug, Deserialize)]
pub struct PpanelPostResult {
    #[serde(deserialize_with = "de_i64")]
    pub code: i64,
    #[serde(default, deserialize_with = "de_str")]
    pub message: String,
}

impl PpanelPostResult {
    pub fn check(self) -> Result<()> {
        if self.code != 200 {
            bail!("code {}: {}", self.code, self.message);
        }
        Ok(())
    }
}

pub fn check_ppanel_post(bytes: &[u8]) -> Result<()> {
    let res: PpanelPostResult = serde_json::from_slice(bytes)?;
    res.check()
}

pub fn unwrap_ppanel_envelope<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T> {
    let env: PpanelEnvelope<T> = serde_json::from_slice(bytes)?;
    if env.code != 200 {
        bail!("code {}: {}", env.code, env.message);
    }
    env.data.ok_or_else(|| anyhow!("missing data"))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct PpanelBasic {
    #[serde(deserialize_with = "de_f64")]
    pub pull_interval: f64,
    #[serde(deserialize_with = "de_f64")]
    pub push_interval: f64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct PpanelRule {
    #[serde(rename = "type", deserialize_with = "de_str")]
    pub rule_type: String,
    #[serde(deserialize_with = "de_string_vec")]
    pub regex: Vec<String>,
    #[serde(deserialize_with = "de_string_vec")]
    pub suffix: Vec<String>,
    #[serde(deserialize_with = "de_string_vec")]
    pub protocols: Vec<String>,
    #[serde(deserialize_with = "de_str")]
    pub dns: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct PpanelDnsEntry {
    #[serde(deserialize_with = "de_str")]
    pub proto: String,
    #[serde(deserialize_with = "de_str")]
    pub address: String,
    #[serde(deserialize_with = "de_string_vec")]
    pub domains: Vec<String>,
}

/// Convert a PPanel `block` / `dns.domains` pattern (, `VA:..`):
/// - `"regex:<rest>"` -> `"regexp:<rest>"`
/// - `"suffix:<rest>"` -> `"domain:<rest>"`
/// - unprefixed `<pat>` -> `"full:<pat>"`
/// - any other `<prefix>:<rest>` -> preserved as-is
fn convert_ppanel_rule_pattern(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.split_once(':') {
        None => Some(format!("full:{trimmed}")),
        Some(("regex", rest)) => Some(format!("regexp:{}", rest.trim())),
        Some(("suffix", rest)) => Some(format!("domain:{}", rest.trim())),
        Some(_) => Some(trimmed.to_owned()),
    }
}

/// Format a PPanel `dns` upstream (, `VA:..`).
fn format_ppanel_dns_server(proto: &str, address: &str) -> Option<String> {
    let addr = address.trim();
    if addr.is_empty() {
        return None;
    }
    let proto_t = proto.trim();
    if proto_t.is_empty() || addr.contains("://") || addr == "localhost" {
        Some(addr.to_owned())
    } else {
        Some(format!("{proto_t}://{addr}"))
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct PpanelItem {
    #[serde(default, rename = "type", deserialize_with = "de_str")]
    pub r#type: String,
    #[serde(default, deserialize_with = "de_str")]
    pub protocol: String,
    #[serde(deserialize_with = "de_bool")]
    pub enable: bool,
    #[serde(deserialize_with = "de_f64")]
    pub port: f64,
    #[serde(deserialize_with = "de_str")]
    pub transport: String,
    #[serde(deserialize_with = "de_str")]
    pub path: String,
    #[serde(deserialize_with = "de_str")]
    pub host: String,
    #[serde(deserialize_with = "de_str")]
    pub service_name: String,
    #[serde(deserialize_with = "de_str")]
    pub xhttp_mode: String,
    pub xhttp_extra: Option<Value>,
    #[serde(deserialize_with = "de_str")]
    pub security: String,
    #[serde(deserialize_with = "de_str")]
    pub sni: String,
    #[serde(deserialize_with = "de_str")]
    pub cert_mode: String,
    #[serde(alias = "certFile", alias = "cert_path", deserialize_with = "de_str")]
    pub cert_file: String,
    #[serde(alias = "keyFile", alias = "key_path", deserialize_with = "de_str")]
    pub key_file: String,
    #[serde(deserialize_with = "de_str")]
    pub cert_dns_provider: String,
    #[serde(deserialize_with = "de_dns_env")]
    pub cert_dns_env: HashMap<String, String>,
    #[serde(deserialize_with = "de_str")]
    pub reality_server_addr: String,
    #[serde(deserialize_with = "de_f64")]
    pub reality_server_port: f64,
    #[serde(deserialize_with = "de_str")]
    pub reality_private_key: String,
    #[serde(deserialize_with = "de_str")]
    pub reality_short_id: String,
    #[serde(deserialize_with = "de_str")]
    pub flow: String,
    #[serde(deserialize_with = "de_str")]
    pub encryption: String,
    #[serde(deserialize_with = "de_str")]
    pub encryption_mode: String,
    #[serde(deserialize_with = "de_str")]
    pub encryption_ticket: String,
    #[serde(deserialize_with = "de_str")]
    pub encryption_server_padding: String,
    #[serde(deserialize_with = "de_str")]
    pub encryption_private_key: String,
    #[serde(deserialize_with = "de_str")]
    pub cipher: String,
    #[serde(deserialize_with = "de_str")]
    pub method: String,
    #[serde(deserialize_with = "de_str")]
    pub ssr_protocol: String,
    #[serde(deserialize_with = "de_str")]
    pub server_key: String,
    #[serde(deserialize_with = "de_str")]
    pub plugin: String,
    pub plugin_opts: Option<Value>,
    #[serde(deserialize_with = "de_str")]
    pub obfs: String,
    #[serde(deserialize_with = "de_str")]
    pub obfs_host: String,
    #[serde(deserialize_with = "de_str")]
    pub obfs_path: String,
    #[serde(alias = "obfs-password", deserialize_with = "de_str")]
    pub obfs_password: String,
    #[serde(deserialize_with = "de_f64")]
    pub up_mbps: f64,
    #[serde(deserialize_with = "de_f64")]
    pub down_mbps: f64,
    #[serde(deserialize_with = "de_lines_vec")]
    pub padding_scheme: Vec<String>,
    #[serde(deserialize_with = "de_str")]
    pub traffic_pattern: String,
}

#[derive(Debug, Serialize)]
pub struct PpanelTrafficItem {
    pub uid: u32,
    pub upload: u64,
    pub download: u64,
}

#[derive(Debug, Serialize)]
pub struct PpanelPushPayload {
    pub traffic: Vec<PpanelTrafficItem>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct PpanelOnlineItem<'a> {
    pub uid: u32,
    pub ip: &'a str,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct PpanelOnlinePayload<'a> {
    pub users: Vec<PpanelOnlineItem<'a>>,
}

pub fn build_ppanel_online_payload(alive_ips: &[AliveIpRecord]) -> PpanelOnlinePayload<'_> {
    let mut users = Vec::new();
    for rec in alive_ips {
        for ip in &rec.ips {
            let trimmed = ip.trim();
            if !trimmed.is_empty() {
                users.push(PpanelOnlineItem {
                    uid: rec.user_id,
                    ip: trimmed,
                });
            }
        }
    }
    PpanelOnlinePayload { users }
}

#[derive(Debug, Serialize)]
pub struct PpanelStatusPayload {
    pub cpu: f64,
    pub mem: f64,
    pub disk: f64,
    pub updated_at: u64,
}

fn item_matches_server_type(proto_name: &str, server_type: ServerType) -> bool {
    ServerType::from_loose_str(proto_name)
        .map(|st| st == server_type)
        .unwrap_or(false)
}

fn ss2022_cipher_key_len(cipher: &str) -> Option<usize> {
    let lower = cipher.trim().to_ascii_lowercase();
    if !lower.starts_with("2022-blake3-") {
        return None;
    }
    if lower.contains("128") {
        Some(16)
    } else {
        Some(32)
    }
}

/// Normalize PPanel Shadowsocks `server_key`: when `cipher` is `2022-blake3-*`, preserve
/// already-valid Base64 keys whose decoded length is `>= expected_key_len` (so downstream
/// `decode_ss2022_psk` uses `== key_len` directly or derives `SHA-256(raw)[..key_len]` when
/// `> key_len`), and Base64-encode full UTF-8 plaintext keys (such as UUIDs) when
/// `trimmed.len() >= expected_key_len`.
pub fn normalize_ppanel_ss_server_key(cipher: &str, raw_server_key: &str) -> String {
    let trimmed = raw_server_key.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let Some(expected_key_len) = ss2022_cipher_key_len(cipher) else {
        return trimmed.to_owned();
    };
    if let Ok(decoded) = STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed.trim_end_matches('=')))
        && decoded.len() >= expected_key_len
    {
        return trimmed.to_owned();
    }
    if trimmed.len() >= expected_key_len {
        return STANDARD.encode(trimmed.as_bytes());
    }
    trimmed.to_owned()
}

fn find_protocol_item(
    data_obj: &serde_json::Map<String, Value>,
    server_type: ServerType,
    proto_param: &str,
) -> Result<PpanelItem> {
    // Layout 1: `"protocols": [ { "type": "vless", "enable": true,... },... ]`
    // Layout 2: `"protocols": { "vless": { "enable": true,... },... }`
    if let Some(protocols_val) = data_obj.get("protocols") {
        match protocols_val {
            Value::Array(arr) => {
                for entry in arr {
                    let Some(obj) = entry.as_object() else {
                        continue;
                    };
                    let type_str = obj
                        .get("type")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .unwrap_or("");
                    let matched = if !type_str.is_empty() {
                        item_matches_server_type(type_str, server_type)
                    } else if let Some(proto_str) =
                        obj.get("protocol").and_then(Value::as_str).map(str::trim)
                    {
                        item_matches_server_type(proto_str, server_type)
                    } else {
                        false
                    };
                    if matched {
                        let mut item: PpanelItem = serde_json::from_value(entry.clone())?;
                        if item.r#type.is_empty() && server_type != ServerType::Ssr {
                            item.r#type = item.protocol.clone();
                        }
                        return Ok(item);
                    }
                }
                bail!("{} is not enabled on the server", proto_param);
            }
            Value::Object(map) => {
                for (k, v) in map {
                    if item_matches_server_type(k, server_type) {
                        let mut item: PpanelItem = serde_json::from_value(v.clone())?;
                        if item.r#type.is_empty() {
                            item.r#type = k.clone();
                        }
                        return Ok(item);
                    }
                }
                bail!("{} is not enabled on the server", proto_param);
            }
            _ => {}
        }
    }

    // Layout 3: Protocol dictionary directly on `data` (e.g. `data.vless` / `data.hysteria2`)
    for (k, v) in data_obj {
        if item_matches_server_type(k, server_type) && v.is_object() {
            let mut item: PpanelItem = serde_json::from_value(v.clone())?;
            if item.r#type.is_empty() {
                item.r#type = k.clone();
            }
            return Ok(item);
        }
    }

    // Layout 4: `data` itself is a single flat `Item`
    if data_obj.contains_key("port") || data_obj.contains_key("enable") {
        let type_str = data_obj
            .get("type")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let proto_str = data_obj
            .get("protocol")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let matched = if !type_str.is_empty() {
            item_matches_server_type(type_str, server_type)
        } else if !proto_str.is_empty() {
            if server_type == ServerType::Ssr {
                item_matches_server_type(proto_str, ServerType::Ssr)
                    || ServerType::from_loose_str(proto_str).is_err()
            } else {
                item_matches_server_type(proto_str, server_type)
            }
        } else {
            true
        };
        if matched {
            let item: PpanelItem = serde_json::from_value(Value::Object(data_obj.clone()))?;
            return Ok(item);
        }
    }

    bail!("{} is not enabled on the server", proto_param)
}

fn parse_ppanel_xhttp_extra(val: Option<&Value>) -> Result<soga_proxy::XhttpExtra> {
    let Some(v) = val else {
        return Ok(Default::default());
    };
    match v {
        Value::Null => Ok(Default::default()),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(Default::default())
            } else {
                let parsed: Value = serde_json::from_str(trimmed)?;
                parse_xhttp_extra_value(Some(&parsed))
            }
        }
        other => parse_xhttp_extra_value(Some(other)),
    }
}

pub fn parse_v2_server_config(
    server_type: ServerType,
    proto_param: &str,
    mieru_force_user_hint: bool,
    config_bytes: &[u8],
) -> Result<(PanelNodeConfig, Vec<PanelAuditRule>, Option<u64>, Option<u64>)> {
    let data_val: Value = unwrap_ppanel_envelope(config_bytes)?;
    let data_obj = data_val
        .as_object()
        .ok_or_else(|| anyhow!("invalid ppanel v2 server data"))?;

    let mut basic: PpanelBasic = data_obj
        .get("basic")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
    if basic.pull_interval <= 0.0
        && let Some(v) = data_obj.get("pull_interval").and_then(crate::serde_util::value_to_f64)
    {
        basic.pull_interval = v;
    }
    if basic.push_interval <= 0.0
        && let Some(v) = data_obj.get("push_interval").and_then(crate::serde_util::value_to_f64)
    {
        basic.push_interval = v;
    }

    let dns_entries: Vec<PpanelDnsEntry> = data_obj
        .get("dns")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();

    let block_entries: Vec<String> = data_obj
        .get("block")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();

    let rules: Vec<PpanelRule> = data_obj
        .get("rules")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();

    let item = find_protocol_item(data_obj, server_type, proto_param)?;
    if !item.enable {
        bail!("{} is not enabled on the server", proto_param);
    }

    let port_i64 = item.port as i64;
    if !(1..=65535).contains(&port_i64) {
        bail!("invalid port");
    }
    let port = port_i64 as u16;

    let pull_interval_secs = (basic.pull_interval > 0.0).then_some(basic.pull_interval as u64);
    let push_interval_secs = (basic.push_interval > 0.0).then_some(basic.push_interval as u64);

    let mut node = PanelNodeConfig::new(server_type, port);
    node.base_check_interval_secs = pull_interval_secs;
    node.base_push_interval_secs = push_interval_secs;
    node.force_user_hint = mieru_force_user_hint;

    // Transport layer
    if server_type == ServerType::Mieru {
        node.mieru_transport = parse_mieru_transport(&item.transport);
        node.transport = match node.mieru_transport {
            MieruTransport::Tcp => TransportKind::Tcp,
            MieruTransport::Udp => TransportKind::Udp,
        };
    } else if server_type == ServerType::Hysteria {
        node.transport = TransportKind::Quic;
    } else {
        match item.transport.trim().to_ascii_lowercase().as_str() {
            "" | "tcp" => node.transport = TransportKind::Tcp,
            "ws" | "websocket" => {
                node.transport = TransportKind::Ws;
                node.path = item.path.clone();
                node.host = item.host.clone();
            }
            "h2" | "http2" => {
                node.transport = TransportKind::H2;
                node.path = item.path.clone();
                node.host = item.host.clone();
            }
            "http" | "httpupgrade" => {
                node.transport = TransportKind::Http;
                node.path = item.path.clone();
                node.host = item.host.clone();
            }
            "grpc" => {
                node.transport = TransportKind::Grpc;
                node.service_name = item.service_name.clone();
            }
            "xhttp" | "splithttp" => {
                node.transport = TransportKind::Xhttp;
                let extra = parse_ppanel_xhttp_extra(item.xhttp_extra.as_ref())?;
                node.path = item.path.clone();
                node.host = item.host.clone();
                node.xhttp = Some(XhttpConfig {
                    host: item.host.clone(),
                    path: item.path.clone(),
                    mode: item.xhttp_mode.clone(),
                    extra,
                    ..XhttpConfig::default()
                });
            }
            other => bail!("unsupported transport '{}'", other),
        }
    }

    // Security layer & ACME DNS credentials
    match item.security.trim().to_ascii_lowercase().as_str() {
        "" | "none" => {
            node.tls_mode = if server_type == ServerType::Hysteria {
                TlsMode::Tls
            } else {
                TlsMode::None
            };
        }
        "tls" => {
            node.tls_mode = TlsMode::Tls;
            if !item.sni.trim().is_empty() {
                node.server_names = parse_comma_list(&item.sni);
            }
            let cm = item.cert_mode.trim().to_ascii_lowercase();
            match cm.as_str() {
                "" | "none" => {}
                "file" | "manual" => {
                    node.cert_mode_override = Some("file".to_owned());
                    if !item.cert_file.trim().is_empty() {
                        node.cert_file_override = Some(item.cert_file.trim().to_owned());
                    }
                    if !item.key_file.trim().is_empty() {
                        node.key_file_override = Some(item.key_file.trim().to_owned());
                    }
                }
                "http" | "dns" => {
                    if item.sni.trim().is_empty() {
                        bail!("cert_mode is {} but sni is empty", cm);
                    }
                    node.cert_mode_override = Some(cm.clone());
                    node.cert_domain_override = Some(item.sni.trim().to_owned());
                    if !item.cert_dns_provider.trim().is_empty() {
                        node.cert_dns_provider = Some(item.cert_dns_provider.trim().to_owned());
                    }
                    node.cert_dns_env = item.cert_dns_env.clone();
                }
                "self" => {
                    node.cert_mode_override = Some("self".to_owned());
                    if !item.sni.trim().is_empty() {
                        node.cert_domain_override = Some(item.sni.trim().to_owned());
                    }
                }
                other => bail!("unsupported cert_mode '{}'", other),
            }
        }
        "reality" => {
            node.tls_mode = TlsMode::Reality;
            let addr_trimmed = item.reality_server_addr.trim();
            node.dest = if item.reality_server_port > 0.0 {
                let port = item.reality_server_port as u16;
                if addr_trimmed.contains(':') && !addr_trimmed.starts_with('[') {
                    format!("[{addr_trimmed}]:{port}")
                } else {
                    format!("{addr_trimmed}:{port}")
                }
            } else {
                addr_trimmed.to_owned()
            };
            node.server_names = if !item.sni.trim().is_empty() {
                parse_comma_list(&item.sni)
            } else {
                parse_comma_list(&item.reality_server_addr)
            };
            node.private_key = item.reality_private_key.trim().to_owned();
            node.short_ids = parse_comma_list(&item.reality_short_id);
        }
        other => bail!("unsupported security '{}'", other),
    }

    // Protocol-specific fields (`..`)
    match server_type {
        ServerType::Vmess | ServerType::Trojan => {}
        ServerType::Vless => {
            node.flow = item.flow;
            node.decryption = assemble_vless_pq_decryption(
                &item.encryption,
                &item.encryption_mode,
                &item.encryption_ticket,
                &item.encryption_server_padding,
                &item.encryption_private_key,
            )?;
        }
        ServerType::Ss => {
            if item.cipher.trim().is_empty() {
                bail!("ss cipher is empty");
            }
            node.cipher = item.cipher.trim().to_owned();
            node.method = node.cipher.clone();
            if node.cipher.to_ascii_lowercase().starts_with("2022-")
                || !item.server_key.trim().is_empty()
            {
                node.password = normalize_ppanel_ss_server_key(&node.cipher, &item.server_key);
            }
            node.single_port_mode = true;

            let plugin_trimmed = item.plugin.trim();
            if !plugin_trimmed.is_empty() && !plugin_trimmed.eq_ignore_ascii_case("none") {
                let (mode, host, path) =
                    parse_sip003_obfs_value(plugin_trimmed, item.plugin_opts.as_ref())
                        .map_err(|_| anyhow!("unsupported ss plugin '{}'", plugin_trimmed))?;
                node.ss_simple_obfs = mode;
                node.host = host;
                node.path = path;
            } else if !item.obfs.trim().is_empty() && !item.obfs.trim().eq_ignore_ascii_case("none")
            {
                match item.obfs.trim().to_ascii_lowercase().as_str() {
                    "http" | "simple_obfs_http" => {
                        node.ss_simple_obfs = SimpleObfsMode::Http;
                        node.host = item.obfs_host;
                        node.path = item.obfs_path;
                    }
                    "tls" | "simple_obfs_tls" => {
                        node.ss_simple_obfs = SimpleObfsMode::Tls;
                        node.host = item.obfs_host;
                    }
                    other => bail!("unsupported ss obfs '{}'", other),
                }
            }
            node.obfs = match node.ss_simple_obfs {
                SimpleObfsMode::None => String::new(),
                SimpleObfsMode::Http => "http".to_owned(),
                SimpleObfsMode::Tls => "tls".to_owned(),
            };
        }
        ServerType::Ssr => {
            node.method = if !item.cipher.trim().is_empty() {
                item.cipher.trim().to_owned()
            } else {
                item.method.trim().to_owned()
            };
            node.cipher = node.method.clone();
            node.protocol = if !item.ssr_protocol.trim().is_empty() {
                item.ssr_protocol.trim().to_owned()
            } else if !item.protocol.trim().is_empty()
                && !item_matches_server_type(&item.protocol, ServerType::Ssr)
            {
                item.protocol.trim().to_owned()
            } else if !item.plugin.trim().is_empty() {
                item.plugin.trim().to_owned()
            } else {
                "origin".to_owned()
            };
            node.obfs = if item.obfs.trim().is_empty() {
                "plain".to_owned()
            } else {
                item.obfs.trim().to_owned()
            };
            node.password = item.server_key.trim().to_owned();
            node.single_port_mode = true;
        }
        ServerType::Hysteria => {
            match item.obfs.trim() {
                "" | "none" | "plain" => node.obfs.clear(),
                "salamander" => {
                    if item.obfs_password.is_empty() {
                        bail!("obfs is salamander but obfs_password is empty");
                    }
                    node.obfs = "salamander".to_owned();
                    node.obfs_password = item.obfs_password;
                }
                other => bail!("unsupported hysteria obfs '{}'", other),
            }
            node.up_mbps = item.up_mbps.max(0.0);
            node.down_mbps = item.down_mbps.max(0.0);
            node.up_bps = mbps_to_bps(node.up_mbps);
            node.down_bps = mbps_to_bps(node.down_mbps);
        }
        ServerType::Anytls => {
            node.padding_scheme = item.padding_scheme;
        }
        ServerType::Mieru => {
            node.traffic_pattern = item.traffic_pattern;
        }
        ServerType::Socks => bail!("ppanel does not support socks"),
    }

    // Apply `soga` v2 `dns` ( + +) and `block` ( +),
    // plus backward-compatible `rules` (`type == "block"` / `type == "dns"`).
    let mut audit_rules = Vec::new();
    for entry in dns_entries {
        if let Some(dns) = format_ppanel_dns_server(&entry.proto, &entry.address) {
            let domains: Vec<String> = entry
                .domains
                .iter()
                .filter_map(|d| convert_ppanel_rule_pattern(d))
                .collect();
            node.dns_routes.push(PanelDnsRoute { dns, domains });
        }
    }
    for raw_block in &block_entries {
        if let Some(rule) = convert_ppanel_rule_pattern(raw_block) {
            audit_rules.push(PanelAuditRule { id: 0, rule });
        }
    }

    let mut next_rule_id = 1u32;
    for r in rules {
        if r.rule_type.eq_ignore_ascii_case("block") {
            for proto in &r.protocols {
                if proto.trim().eq_ignore_ascii_case("bittorrent") {
                    node.forbidden_bit_torrent = true;
                }
            }
            for sfx in &r.suffix {
                if !sfx.trim().is_empty() {
                    node.block_rules.push(format!("domain:{}", sfx.trim()));
                }
            }
            for rgx in &r.regex {
                if let Some(rule) = normalize_detect_list_rule(rgx) {
                    audit_rules.push(PanelAuditRule {
                        id: next_rule_id,
                        rule,
                    });
                    next_rule_id += 1;
                }
            }
        } else if r.rule_type.eq_ignore_ascii_case("dns") && !r.dns.trim().is_empty() {
            node.dns_routes.push(PanelDnsRoute {
                dns: r.dns.trim().to_owned(),
                domains: r
                    .suffix
                    .into_iter()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect(),
            });
        }
    }

    Ok((node, audit_rules, pull_interval_secs, push_interval_secs))
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum PpanelUsersData {
    Wrapped { users: Vec<RawUniProxyUser> },
    Direct(Vec<RawUniProxyUser>),
}

pub fn parse_v1_users(server_type: ServerType, users_bytes: &[u8]) -> Result<Vec<ProxyUser>> {
    let val: Value = serde_json::from_slice(users_bytes)?;
    let data: PpanelUsersData = if let Value::Object(ref map) = val
        && map.contains_key("code")
    {
        let env: PpanelEnvelope<PpanelUsersData> = serde_json::from_value(val)?;
        if env.code != 200 {
            bail!("code {}: {}", env.code, env.message);
        }
        env.data.ok_or_else(|| anyhow!("missing data"))?
    } else {
        serde_json::from_value(val)?
    };
    let raw_users = match data {
        PpanelUsersData::Wrapped { users } => users,
        PpanelUsersData::Direct(users) => users,
    };

    let mut out = Vec::with_capacity(raw_users.len());
    let mut skipped = 0usize;
    for u in raw_users {
        let Some(id) = u.id else {
            skipped += 1;
            continue;
        };
        let uuid = u.uuid.unwrap_or_default();
        if uuid.trim().is_empty() {
            skipped += 1;
            continue;
        }
        out.push(ProxyUser {
            id,
            speed_limit_bps: mbps_to_bps(u.speed_limit),
            device_limit: clamp_u32_f64(u.device_limit),
            tcp_limit: 0,
            credential: uuid_to_credential(server_type, uuid),
        });
    }

    if skipped > 0 {
        warn!("skip {} users without id or uuid", skipped);
    }

    Ok(out)
}

pub fn parse_full_pull(
    server_type: ServerType,
    proto_param: &str,
    mieru_force_user_hint: bool,
    config_bytes: &[u8],
    users_bytes: &[u8],
) -> Result<PanelData> {
    let (node, audit_rules, pull_interval_secs, push_interval_secs) =
        parse_v2_server_config(server_type, proto_param, mieru_force_user_hint, config_bytes)?;
    let users = parse_v1_users(server_type, users_bytes)?;

    Ok(PanelData {
        node,
        users,
        audit_rules,
        white_list: Vec::new(),
        pull_interval_secs,
        push_interval_secs,
    })
}
