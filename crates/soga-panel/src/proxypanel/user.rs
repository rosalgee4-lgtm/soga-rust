use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soga_config::ServerType;
use soga_proxy::{PanelCredential, ProxyUser, TlsMode, TransportKind};
use tracing::warn;

use crate::proxypanel::rules::{RawNodeRuleData, RawProxyPanelRule, convert_proxypanel_rules};
use crate::serde_util::{de_bool, de_f64, de_i64, de_opt_bool, de_opt_u32, de_str};
use crate::{PanelData, PanelNodeConfig, clamp_u32_f64, mbps_to_bps};

#[derive(Debug, Deserialize)]
pub struct ProxyPanelEnvelope {
    #[serde(default, deserialize_with = "de_i64")]
    pub code: i64,
    #[serde(default)]
    pub status: Option<Value>,
    #[serde(default, deserialize_with = "de_str")]
    pub message: String,
    #[serde(default)]
    pub data: Value,
}

impl ProxyPanelEnvelope {
    pub fn is_ok(&self) -> bool {
        if self.code == 200 {
            return true;
        }
        if self.code == 0
            && let Some(ref st) = self.status
        {
            match st {
                Value::Bool(b) => return *b,
                Value::String(s) => return s.eq_ignore_ascii_case("success"),
                _ => {}
            }
        }
        false
    }
}

pub fn unwrap_proxypanel_data<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T> {
    let env: ProxyPanelEnvelope = serde_json::from_slice(bytes)?;
    if !env.is_ok() {
        bail!("code {}: {}", env.code, env.message);
    }
    if env.data.is_null() {
        bail!("missing data");
    }
    Ok(serde_json::from_value(env.data)?)
}

pub fn check_proxypanel_post(bytes: &[u8]) -> Result<()> {
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(());
    }
    let env: ProxyPanelEnvelope = serde_json::from_slice(bytes)?;
    if !env.is_ok() {
        bail!("code {}: {}", env.code, env.message);
    }
    Ok(())
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RawProxyPanelNode {
    // V2Ray fields
    #[serde(deserialize_with = "de_f64")]
    pub v2_port: f64,
    #[serde(deserialize_with = "de_f64")]
    pub v2_alter_id: f64,
    #[serde(deserialize_with = "de_str")]
    pub v2_net: String,
    #[serde(deserialize_with = "de_str")]
    pub v2_path: String,
    #[serde(deserialize_with = "de_str")]
    pub v2_host: String,
    #[serde(deserialize_with = "de_str")]
    pub v2_servicename: String,
    #[serde(deserialize_with = "de_bool")]
    pub v2_tls: bool,

    // Trojan fields
    #[serde(deserialize_with = "de_f64")]
    pub trojan_port: f64,
    #[serde(deserialize_with = "de_bool")]
    pub allow_insecure: bool,

    // VNet v2 SSR fields
    #[serde(deserialize_with = "de_f64")]
    pub port: f64,
    #[serde(deserialize_with = "de_str")]
    pub method: String,
    #[serde(deserialize_with = "de_str")]
    pub protocol: String,
    #[serde(deserialize_with = "de_str")]
    pub obfs: String,
    #[serde(alias = "password", deserialize_with = "de_str")]
    pub passwd: String,
    #[serde(deserialize_with = "de_i64")]
    pub single: i64,

    // Common fields
    #[serde(deserialize_with = "de_f64")]
    pub client_limit: f64,
    #[serde(deserialize_with = "de_f64")]
    pub speed_limit: f64,
    #[serde(deserialize_with = "de_f64")]
    pub traffic_rate: f64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RawProxyPanelUser {
    #[serde(alias = "id", deserialize_with = "de_opt_u32")]
    pub uid: Option<u32>,
    #[serde(alias = "uuid", deserialize_with = "de_str")]
    pub vmess_uid: String,
    #[serde(alias = "password", deserialize_with = "de_str")]
    pub passwd: String,
    #[serde(deserialize_with = "de_f64")]
    pub speed_limit: f64,
    #[serde(deserialize_with = "de_opt_bool")]
    pub enable: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct ProxyPanelTrafficItem {
    pub uid: u32,
    pub upload: u64,
    pub download: u64,
}

#[derive(Debug, Serialize)]
pub struct ProxyPanelOnlineItem<'a> {
    pub uid: u32,
    pub ip: &'a str,
}

#[derive(Debug, Serialize)]
pub struct ProxyPanelTriggerItem<'a> {
    pub uid: u32,
    pub rule_id: u32,
    pub reason: &'a str,
}

#[derive(Debug, Serialize)]
pub struct ProxyPanelStatusPayload {
    pub cpu: String,
    pub mem: String,
    pub net: String,
    pub disk: String,
    pub uptime: u64,
}

pub fn parse_node_config(
    server_type: ServerType,
    raw: RawProxyPanelNode,
) -> Result<PanelNodeConfig> {
    let _ = raw.allow_insecure;

    let mut node = match server_type {
        ServerType::Vmess => {
            let p = if raw.v2_port > 0.0 {
                raw.v2_port as i64
            } else {
                raw.port as i64
            };
            if !(1..=65535).contains(&p) {
                bail!("invalid port");
            }
            let mut n = PanelNodeConfig::new(ServerType::Vmess, p as u16);
            n.alter_id = raw.v2_alter_id.max(0.0) as u16;
            match raw.v2_net.trim().to_ascii_lowercase().as_str() {
                "" | "tcp" => n.transport = TransportKind::Tcp,
                "ws" | "websocket" => {
                    n.transport = TransportKind::Ws;
                    n.path = raw.v2_path;
                    n.host = raw.v2_host.clone();
                }
                "h2" | "http2" => {
                    n.transport = TransportKind::H2;
                    n.path = raw.v2_path;
                    n.host = raw.v2_host.clone();
                }
                "http" => {
                    n.transport = TransportKind::Http;
                    n.path = raw.v2_path;
                    n.host = raw.v2_host.clone();
                }
                "grpc" => {
                    n.transport = TransportKind::Grpc;
                    n.service_name = if !raw.v2_servicename.trim().is_empty() {
                        raw.v2_servicename
                    } else {
                        raw.v2_path
                    };
                }
                other => bail!("unsupported stream_type '{}'", other),
            }
            n.tls_mode = if raw.v2_tls {
                TlsMode::Tls
            } else {
                TlsMode::None
            };
            if !raw.v2_host.trim().is_empty() {
                n.server_names = vec![raw.v2_host.trim().to_owned()];
            }
            n
        }
        ServerType::Trojan => {
            let p = if raw.trojan_port > 0.0 {
                raw.trojan_port as i64
            } else {
                raw.port as i64
            };
            if !(1..=65535).contains(&p) {
                bail!("invalid port");
            }
            let mut n = PanelNodeConfig::new(ServerType::Trojan, p as u16);
            n.tls_mode = TlsMode::Tls;
            n
        }
        ServerType::Ssr => {
            // Mandatory single-port SSR check
            if raw.single == 0 {
                bail!("ssr node is not single port");
            }
            let p = raw.port as i64;
            if !(1..=65535).contains(&p) {
                bail!("invalid port");
            }
            let mut n = PanelNodeConfig::new(ServerType::Ssr, p as u16);
            n.method = raw.method.trim().to_owned();
            n.cipher = n.method.clone();
            n.protocol = if raw.protocol.trim().is_empty() {
                "origin".to_owned()
            } else {
                raw.protocol.trim().to_owned()
            };
            n.obfs = if raw.obfs.trim().is_empty() {
                "plain".to_owned()
            } else {
                raw.obfs.trim().to_owned()
            };
            n.password = raw.passwd;
            n.single_port_mode = true;
            n
        }
        other => bail!("proxypanel does not support {}", other),
    };

    node.speed_limit_bps = mbps_to_bps(raw.speed_limit);
    if raw.traffic_rate > 0.0 {
        node.traffic_rate = raw.traffic_rate;
    }

    Ok(node)
}

pub fn parse_users(
    server_type: ServerType,
    default_device_limit: u32,
    raw_users: Vec<RawProxyPanelUser>,
) -> Vec<ProxyUser> {
    let mut out = Vec::with_capacity(raw_users.len());
    let mut skipped = 0usize;

    for u in raw_users {
        if u.enable == Some(false) {
            continue;
        }
        let Some(uid) = u.uid else {
            skipped += 1;
            continue;
        };

        let credential = match server_type {
            ServerType::Vmess => {
                if u.vmess_uid.trim().is_empty() {
                    skipped += 1;
                    continue;
                }
                PanelCredential::Uuid(u.vmess_uid.trim().to_owned())
            }
            ServerType::Trojan => {
                let secret = if !u.vmess_uid.trim().is_empty() {
                    u.vmess_uid.trim().to_owned()
                } else if !u.passwd.is_empty() {
                    u.passwd
                } else {
                    skipped += 1;
                    continue;
                };
                PanelCredential::Password(secret)
            }
            ServerType::Ssr => {
                if u.passwd.is_empty() {
                    skipped += 1;
                    continue;
                }
                PanelCredential::Password(u.passwd)
            }
            _ => {
                skipped += 1;
                continue;
            }
        };

        out.push(ProxyUser {
            id: uid,
            speed_limit_bps: mbps_to_bps(u.speed_limit),
            device_limit: default_device_limit,
            tcp_limit: 0,
            credential,
        });
    }

    if skipped > 0 {
        warn!("skip {} users without uid or credential", skipped);
    }

    out
}

pub fn parse_full_pull(
    server_type: ServerType,
    node_bytes: &[u8],
    users_bytes: &[u8],
    rules_bytes: &[u8],
) -> Result<PanelData> {
    let raw_node: RawProxyPanelNode =
        unwrap_proxypanel_data(node_bytes).map_err(|e| anyhow!("parse node failed: {e}"))?;
    let raw_users: Vec<RawProxyPanelUser> =
        unwrap_proxypanel_data(users_bytes).map_err(|e| anyhow!("parse userList failed: {e}"))?;

    let rules_val: Value =
        unwrap_proxypanel_data(rules_bytes).map_err(|e| anyhow!("parse nodeRule failed: {e}"))?;
    let raw_rules: RawNodeRuleData = match rules_val {
        Value::Array(arr) => {
            let rules: Vec<RawProxyPanelRule> = serde_json::from_value(Value::Array(arr))?;
            RawNodeRuleData {
                mode: String::new(),
                rules,
            }
        }
        other => serde_json::from_value(other)?,
    };

    let per_user_device_limit = clamp_u32_f64(raw_node.client_limit);
    let mut node = parse_node_config(server_type, raw_node)?;
    let parsed_rules = convert_proxypanel_rules(raw_rules);
    if parsed_rules.forbidden_bit_torrent {
        node.forbidden_bit_torrent = true;
    }
    node.block_rules.extend(parsed_rules.block_domains);

    let users = parse_users(server_type, per_user_device_limit, raw_users);

    Ok(PanelData {
        node,
        users,
        audit_rules: parsed_rules.audit_rules,
        white_list: Vec::new(),
        pull_interval_secs: None,
        push_interval_secs: None,
    })
}
