use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soga_config::ServerType;
use soga_proxy::{PanelCredential, ProxyUser, TlsMode, TransportKind, XhttpConfig};
use tracing::warn;

use crate::serde_util::{
    de_f64, de_i64, de_lines_vec, de_opt_str, de_opt_u32, de_str, de_string_vec,
    parse_mieru_transport, parse_ss_simple_obfs, parse_xhttp_extra_value,
};
use crate::{
    MieruTransport, PanelAuditRule, PanelData, PanelNodeConfig, SimpleObfsMode, clamp_u32_f64,
    mbps_to_bps,
};

#[derive(Debug, Deserialize)]
pub struct ApiEnvelope<T> {
    #[serde(deserialize_with = "de_i64")]
    pub code: i64,
    #[serde(default, deserialize_with = "de_str")]
    pub message: String,
    pub data: Option<T>,
}

#[derive(Debug, Default, Deserialize)]
pub struct PostResult {
    #[serde(default, deserialize_with = "de_i64")]
    pub code: i64,
    #[serde(default, deserialize_with = "de_str")]
    pub message: String,
}

impl PostResult {
    pub fn check(self) -> Result<()> {
        if self.code != 0 {
            bail!("code {}: {}", self.code, self.message);
        }
        Ok(())
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct NodeResponse {
    pub basic: BasicConfig,
    pub config: RawNodeConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct BasicConfig {
    #[serde(deserialize_with = "de_f64")]
    pub pull_interval: f64,
    #[serde(deserialize_with = "de_f64")]
    pub push_interval: f64,
    #[serde(deserialize_with = "de_f64")]
    pub speed_limit: f64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RawXhttpSettings {
    #[serde(deserialize_with = "de_str")]
    pub path: String,
    #[serde(deserialize_with = "de_str")]
    pub host: String,
    #[serde(deserialize_with = "de_str")]
    pub mode: String,
    pub extra: Option<Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RawNodeConfig {
    #[serde(deserialize_with = "de_f64")]
    pub port: f64,
    #[serde(deserialize_with = "de_str")]
    pub stream_type: String,
    #[serde(deserialize_with = "de_str")]
    pub tls_type: String,
    #[serde(deserialize_with = "de_str")]
    pub ech_key: String,
    #[serde(deserialize_with = "de_str")]
    pub path: String,
    #[serde(deserialize_with = "de_str")]
    pub host: String,
    #[serde(deserialize_with = "de_str")]
    pub service_name: String,
    pub xhttp_settings: Option<RawXhttpSettings>,
    #[serde(deserialize_with = "de_str")]
    pub flow: String,
    #[serde(deserialize_with = "de_str")]
    pub decryption: String,
    #[serde(deserialize_with = "de_str")]
    pub dest: String,
    #[serde(deserialize_with = "de_string_vec")]
    pub server_names: Vec<String>,
    #[serde(deserialize_with = "de_str")]
    pub private_key: String,
    #[serde(deserialize_with = "de_string_vec")]
    pub short_ids: Vec<String>,
    #[serde(deserialize_with = "de_str")]
    pub cipher: String,
    #[serde(deserialize_with = "de_str")]
    pub password: String,
    #[serde(deserialize_with = "de_str")]
    pub method: String,
    #[serde(deserialize_with = "de_str")]
    pub protocol: String,
    #[serde(deserialize_with = "de_str")]
    pub obfs: String,
    #[serde(deserialize_with = "de_str")]
    pub obfs_password: String,
    #[serde(deserialize_with = "de_str")]
    pub single_port_type: String,
    #[serde(deserialize_with = "de_f64")]
    pub up_mbps: f64,
    #[serde(deserialize_with = "de_f64")]
    pub down_mbps: f64,
    #[serde(deserialize_with = "de_lines_vec")]
    pub padding_scheme: Vec<String>,
    #[serde(deserialize_with = "de_str")]
    pub transport: String,
    #[serde(deserialize_with = "de_str")]
    pub traffic_pattern: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RawSogaV1User {
    #[serde(deserialize_with = "de_opt_u32")]
    pub id: Option<u32>,
    #[serde(deserialize_with = "de_opt_str")]
    pub uuid: Option<String>,
    #[serde(deserialize_with = "de_opt_str")]
    pub username: Option<String>,
    #[serde(deserialize_with = "de_opt_str")]
    pub password: Option<String>,
    #[serde(deserialize_with = "de_f64")]
    pub speed_limit: f64,
    #[serde(deserialize_with = "de_f64")]
    pub device_limit: f64,
    #[serde(deserialize_with = "de_f64")]
    pub tcp_limit: f64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RawAuditRule {
    #[serde(deserialize_with = "de_opt_u32")]
    pub id: Option<u32>,
    #[serde(deserialize_with = "de_str")]
    pub rule: String,
}

#[derive(Debug, Serialize)]
pub struct SogaV1TrafficPayload {
    pub id: u32,
    pub u: u64,
    pub d: u64,
}

#[derive(Debug, Serialize)]
pub struct SogaV1AliveIpPayload<'a> {
    pub id: u32,
    pub ips: &'a [String],
}

#[derive(Debug, Serialize)]
pub struct SogaV1AuditLogPayload {
    pub user_id: u32,
    pub audit_id: u32,
}

#[derive(Debug, Serialize)]
pub struct UsagePair {
    pub total: u64,
    pub used: u64,
}

#[derive(Debug, Serialize)]
pub struct SogaV1StatusPayload {
    pub cpu: f64,
    pub mem: UsagePair,
    pub swap: UsagePair,
    pub disk: UsagePair,
    pub uptime: u64,
}

pub fn unwrap_envelope<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T> {
    let val: Value = serde_json::from_slice(bytes)?;
    if let Value::Object(ref map) = val
        && map.contains_key("code")
        && (map.contains_key("data") || map.contains_key("message"))
    {
        let env: ApiEnvelope<T> = serde_json::from_value(val)?;
        if env.code != 0 {
            bail!("code {}: {}", env.code, env.message);
        }
        return env.data.ok_or_else(|| anyhow!("missing data"));
    }
    Ok(serde_json::from_value(val)?)
}

pub fn check_post_response(bytes: &[u8]) -> Result<()> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(());
    }
    let res: PostResult = serde_json::from_slice(bytes)?;
    res.check()
}

/// Evaluate `soga-v1tls_type` × 9-protocol decision truth table ( §3.3-C).
pub fn resolve_tls_and_ech(
    server_type: ServerType,
    tls_type: &str,
    ech_key: &str,
) -> (TlsMode, String) {
    let t = tls_type.trim();
    match server_type {
        ServerType::Vmess | ServerType::Socks => {
            if t == "tls" {
                (TlsMode::Tls, ech_key.to_owned())
            } else {
                (TlsMode::None, String::new())
            }
        }
        ServerType::Vless => match t {
            "tls" => (TlsMode::Tls, ech_key.to_owned()),
            "reality" => (TlsMode::Reality, ech_key.to_owned()),
            _ => (TlsMode::None, String::new()),
        },
        ServerType::Trojan | ServerType::Anytls => match t {
            "none" => (TlsMode::None, String::new()),
            "reality" => (TlsMode::Reality, String::new()),
            _ => (TlsMode::Tls, ech_key.to_owned()),
        },
        ServerType::Hysteria => (TlsMode::Tls, ech_key.to_owned()),
        ServerType::Ss | ServerType::Ssr | ServerType::Mieru => (TlsMode::None, String::new()),
    }
}

pub fn parse_node_response(
    server_type: ServerType,
    raw: NodeResponse,
    mieru_force_user_hint: bool,
) -> Result<(PanelNodeConfig, Option<u64>, Option<u64>)> {
    let port_i64 = raw.config.port as i64;
    if !(1..=65535).contains(&port_i64) {
        bail!("invalid port");
    }
    let port = port_i64 as u16;

    let pull_interval = if raw.basic.pull_interval > 0.0 {
        Some(raw.basic.pull_interval as u64)
    } else {
        None
    };
    let push_interval = if raw.basic.push_interval > 0.0 {
        Some(raw.basic.push_interval as u64)
    } else {
        None
    };

    let mut node = PanelNodeConfig::new(server_type, port);
    node.speed_limit_bps = mbps_to_bps(raw.basic.speed_limit);
    node.base_check_interval_secs = pull_interval;
    node.base_push_interval_secs = push_interval;
    node.force_user_hint = mieru_force_user_hint;

    let cfg = raw.config;

    // Stream transport applies ONLY to vmess, vless, trojan (`a2 <= 2`).
    if matches!(
        server_type,
        ServerType::Vmess | ServerType::Vless | ServerType::Trojan
    ) {
        match cfg.stream_type.as_str() {
            "" | "tcp" => {
                node.transport = TransportKind::Tcp;
            }
            "http" => {
                node.transport = TransportKind::Http;
                node.path = cfg.path.clone();
                node.host = cfg.host.clone();
            }
            "ws" => {
                node.transport = TransportKind::Ws;
                node.path = cfg.path.clone();
                node.host = cfg.host.clone();
            }
            "h2" => {
                node.transport = TransportKind::H2;
                node.path = cfg.path.clone();
                node.host = cfg.host.clone();
            }
            "grpc" => {
                node.transport = TransportKind::Grpc;
                node.service_name = cfg.service_name.clone();
            }
            "xhttp" => {
                node.transport = TransportKind::Xhttp;
                let xhttp_cfg = if let Some(xs) = cfg.xhttp_settings {
                    let extra = parse_xhttp_extra_value(xs.extra.as_ref())?;
                    node.path = xs.path.clone();
                    node.host = xs.host.clone();
                    XhttpConfig {
                        host: xs.host,
                        path: xs.path,
                        mode: xs.mode,
                        extra,
                        ..XhttpConfig::default()
                    }
                } else {
                    node.path = cfg.path.clone();
                    node.host = cfg.host.clone();
                    XhttpConfig {
                        host: cfg.host.clone(),
                        path: cfg.path.clone(),
                        mode: String::new(),
                        extra: Default::default(),
                        ..XhttpConfig::default()
                    }
                };
                node.xhttp = Some(xhttp_cfg);
            }
            other => bail!("unsupported stream_type '{}'", other),
        }
    } else if server_type == ServerType::Hysteria {
        node.transport = TransportKind::Quic;
    }

    let (tls_mode, ech_key) = resolve_tls_and_ech(server_type, &cfg.tls_type, &cfg.ech_key);
    node.tls_mode = tls_mode;
    node.ech_key = ech_key;

    if tls_mode == TlsMode::Reality {
        node.dest = cfg.dest;
        node.server_names = cfg.server_names;
        node.private_key = cfg.private_key;
        node.short_ids = cfg.short_ids;
    } else if !cfg.server_names.is_empty() {
        node.server_names = cfg.server_names;
    }

    match server_type {
        ServerType::Vmess => {}
        ServerType::Vless => {
            node.flow = cfg.flow;
            node.decryption = cfg.decryption;
        }
        ServerType::Trojan => {}
        ServerType::Ss => {
            if cfg.cipher.trim().is_empty() {
                bail!("ss cipher is empty");
            }
            node.cipher = cfg.cipher.trim().to_owned();
            node.method = node.cipher.clone();
            node.password = cfg.password;
            node.ss_simple_obfs = parse_ss_simple_obfs(&cfg.obfs);
            node.obfs = match node.ss_simple_obfs {
                SimpleObfsMode::None => String::new(),
                SimpleObfsMode::Http => "http".to_owned(),
                SimpleObfsMode::Tls => "tls".to_owned(),
            };
            node.host = cfg.host;
            node.path = cfg.path;
            node.single_port_mode = true;
        }
        ServerType::Ssr => {
            node.method = cfg.method;
            node.cipher = node.method.clone();
            node.protocol = cfg.protocol;
            node.obfs = cfg.obfs;
            node.password = cfg.password;
            // `"obfs"` enables obfs single-port mode; `"protocol"` (or default) uses protocol single-port.
            node.single_port_mode = cfg.single_port_type.trim() == "obfs";
        }
        ServerType::Hysteria => {
            match cfg.obfs.as_str() {
                "" | "plain" => {
                    node.obfs.clear();
                }
                "salamander" => {
                    if cfg.obfs_password.is_empty() {
                        bail!("obfs is salamander but obfs_password is empty");
                    }
                    node.obfs = "salamander".to_owned();
                    node.obfs_password = cfg.obfs_password;
                }
                other => bail!("unsupported hysteria obfs '{}'", other),
            }
            node.up_mbps = cfg.up_mbps.max(0.0);
            node.down_mbps = cfg.down_mbps.max(0.0);
            node.up_bps = mbps_to_bps(node.up_mbps);
            node.down_bps = mbps_to_bps(node.down_mbps);
        }
        ServerType::Anytls => {
            node.padding_scheme = cfg.padding_scheme;
        }
        ServerType::Mieru => {
            node.mieru_transport = parse_mieru_transport(&cfg.transport);
            if node.mieru_transport == MieruTransport::Udp {
                node.transport = TransportKind::Udp;
            }
            node.traffic_pattern = cfg.traffic_pattern;
        }
        ServerType::Socks => {}
    }

    Ok((node, pull_interval, push_interval))
}

pub fn parse_users(server_type: ServerType, raw_users: Vec<RawSogaV1User>) -> Vec<ProxyUser> {
    let mut out = Vec::with_capacity(raw_users.len());
    let mut skipped = 0usize;

    for item in raw_users {
        let Some(id) = item.id else {
            skipped += 1;
            continue;
        };

        let credential = match server_type {
            ServerType::Vmess | ServerType::Vless => {
                let uuid = item.uuid.unwrap_or_default();
                if uuid.trim().is_empty() {
                    skipped += 1;
                    continue;
                }
                PanelCredential::Uuid(uuid)
            }
            ServerType::Trojan
            | ServerType::Ss
            | ServerType::Ssr
            | ServerType::Hysteria
            | ServerType::Anytls => {
                let pwd = item.password.unwrap_or_default();
                if pwd.is_empty() {
                    skipped += 1;
                    continue;
                }
                PanelCredential::Password(pwd)
            }
            ServerType::Mieru | ServerType::Socks => {
                let username = item.username.unwrap_or_default();
                let password = item.password.unwrap_or_default();
                if username.is_empty() || password.is_empty() {
                    skipped += 1;
                    continue;
                }
                PanelCredential::UserPass { username, password }
            }
        };

        out.push(ProxyUser {
            id,
            speed_limit_bps: mbps_to_bps(item.speed_limit),
            device_limit: clamp_u32_f64(item.device_limit),
            tcp_limit: clamp_u32_f64(item.tcp_limit),
            credential,
        });
    }

    if skipped > 0 {
        warn!("skip {} users without id or credential", skipped);
    }

    out
}

pub fn parse_audit_rules(raw_rules: Vec<RawAuditRule>) -> Vec<PanelAuditRule> {
    raw_rules
        .into_iter()
        .filter_map(|r| {
            let id = r.id?;
            let trimmed = r.rule.trim();
            if trimmed.is_empty() {
                return None;
            }
            Some(PanelAuditRule {
                id,
                rule: trimmed.to_owned(),
            })
        })
        .collect()
}

pub fn parse_full_pull(
    server_type: ServerType,
    mieru_force_user_hint: bool,
    node_bytes: &[u8],
    users_bytes: &[u8],
    rules_bytes: &[u8],
    whitelist_bytes: &[u8],
) -> Result<PanelData> {
    let raw_node: NodeResponse = unwrap_envelope(node_bytes)?;
    let raw_users: Vec<RawSogaV1User> = unwrap_envelope(users_bytes)?;
    let raw_rules: Vec<RawAuditRule> = unwrap_envelope(rules_bytes)?;
    let raw_whitelist: Vec<String> = unwrap_envelope(whitelist_bytes)?;

    let (node, pull_interval_secs, push_interval_secs) =
        parse_node_response(server_type, raw_node, mieru_force_user_hint)?;
    let users = parse_users(server_type, raw_users);
    let audit_rules = parse_audit_rules(raw_rules);
    let white_list = raw_whitelist
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();

    Ok(PanelData {
        node,
        users,
        audit_rules,
        white_list,
        pull_interval_secs,
        push_interval_secs,
    })
}
