use std::collections::HashMap;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soga_config::ServerType;
use soga_proxy::{ProxyUser, TlsMode, TransportKind, XhttpConfig};
use tracing::warn;

use crate::serde_util::{
    de_f64, de_opt_u32, de_str, de_str_map, de_string_vec, parse_comma_list, parse_ss_simple_obfs,
    parse_xhttp_extra_value,
};
use crate::{
    PanelAuditRule, PanelData, PanelNodeConfig, SimpleObfsMode, clamp_u32_f64, mbps_to_bps,
    uuid_to_credential,
};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct XrayWsSettings {
    #[serde(deserialize_with = "de_str")]
    pub path: String,
    #[serde(deserialize_with = "de_str")]
    pub host: String,
    #[serde(default, deserialize_with = "de_str_map")]
    pub headers: HashMap<String, String>,
}

impl XrayWsSettings {
    pub fn effective_host(&self) -> String {
        if !self.host.trim().is_empty() {
            return self.host.trim().to_owned();
        }
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("host") && !v.trim().is_empty() {
                return v.trim().to_owned();
            }
        }
        String::new()
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct XrayHttpSettings {
    #[serde(deserialize_with = "de_str")]
    pub path: String,
    #[serde(deserialize_with = "de_string_vec")]
    pub host: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct XrayGrpcSettings {
    #[serde(rename = "serviceName", alias = "service_name", deserialize_with = "de_str")]
    pub service_name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct XrayTlsSettings {
    #[serde(rename = "serverName", alias = "server_name", deserialize_with = "de_str")]
    pub server_name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct XrayRealitySettings {
    #[serde(deserialize_with = "de_str")]
    pub dest: String,
    #[serde(rename = "serverNames", alias = "server_names", deserialize_with = "de_string_vec")]
    pub server_names: Vec<String>,
    #[serde(rename = "privateKey", alias = "private_key", deserialize_with = "de_str")]
    pub private_key: String,
    #[serde(rename = "shortIds", alias = "short_ids", deserialize_with = "de_string_vec")]
    pub short_ids: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct XrayXhttpSettings {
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
pub struct XrayStreamSettings {
    #[serde(deserialize_with = "de_str")]
    pub network: String,
    #[serde(deserialize_with = "de_str")]
    pub security: String,
    #[serde(rename = "wsSettings", alias = "ws_settings")]
    pub ws_settings: Option<XrayWsSettings>,
    #[serde(rename = "httpSettings", alias = "http_settings")]
    pub http_settings: Option<XrayHttpSettings>,
    #[serde(rename = "grpcSettings", alias = "grpc_settings")]
    pub grpc_settings: Option<XrayGrpcSettings>,
    #[serde(rename = "tlsSettings", alias = "tls_settings")]
    pub tls_settings: Option<XrayTlsSettings>,
    #[serde(rename = "realitySettings", alias = "reality_settings")]
    pub reality_settings: Option<XrayRealitySettings>,
    #[serde(
        rename = "xhttpSettings",
        alias = "splithttpSettings",
        alias = "xhttp_settings"
    )]
    pub xhttp_settings: Option<XrayXhttpSettings>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct XrayClientEntry {
    #[serde(deserialize_with = "de_str")]
    pub flow: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct XrayInboundSettings {
    #[serde(alias = "cipher", deserialize_with = "de_str")]
    pub method: String,
    #[serde(alias = "server_key", deserialize_with = "de_str")]
    pub password: String,
    #[serde(deserialize_with = "de_str")]
    pub decryption: String,
    #[serde(deserialize_with = "de_str")]
    pub flow: String,
    #[serde(deserialize_with = "de_str")]
    pub obfs: String,
    pub clients: Vec<XrayClientEntry>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct XrayInbound {
    #[serde(deserialize_with = "de_str")]
    pub tag: String,
    #[serde(deserialize_with = "de_f64")]
    pub port: f64,
    #[serde(deserialize_with = "de_str")]
    pub protocol: String,
    pub settings: Option<XrayInboundSettings>,
    #[serde(rename = "streamSettings", alias = "streamingSettings")]
    pub stream_settings: Option<XrayStreamSettings>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RawV2raysocksAuditRule {
    #[serde(deserialize_with = "de_opt_u32")]
    pub id: Option<u32>,
    #[serde(alias = "regex", deserialize_with = "de_str")]
    pub rule: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct V2raysocksRoutingRule {
    #[serde(rename = "outboundTag", alias = "outbound_tag", deserialize_with = "de_str")]
    pub outbound_tag: String,
    #[serde(deserialize_with = "de_str")]
    pub network: String,
    #[serde(alias = "protocols", deserialize_with = "de_string_vec")]
    pub protocol: Vec<String>,
    #[serde(alias = "domains", deserialize_with = "de_string_vec")]
    pub domain: Vec<String>,
    #[serde(alias = "ips", deserialize_with = "de_string_vec")]
    pub ip: Vec<String>,
    #[serde(deserialize_with = "de_str")]
    pub port: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct V2raysocksRouting {
    pub rules: Vec<V2raysocksRoutingRule>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RawV2raysocksUser {
    #[serde(alias = "id", deserialize_with = "de_opt_u32")]
    pub uid: Option<u32>,
    #[serde(
        alias = "passwd",
        alias = "password",
        alias = "secret",
        deserialize_with = "de_str"
    )]
    pub uuid: String,
    #[serde(alias = "speed_limit", alias = "st", deserialize_with = "de_f64")]
    pub speedlimit: f64,
    #[serde(
        alias = "device_limit",
        alias = "connector",
        alias = "ssp",
        alias = "dt",
        deserialize_with = "de_f64"
    )]
    pub iplimit: f64,
    #[serde(deserialize_with = "de_str")]
    pub flow: String,
}

#[derive(Debug, Serialize)]
pub struct V2raysocksTrafficItem {
    pub uid: u32,
    pub u: u64,
    pub d: u64,
}

#[derive(Debug, Serialize)]
pub struct V2raysocksOnlineItem<'a> {
    pub uid: u32,
    pub ip: &'a str,
}

#[derive(Debug, Serialize)]
pub struct V2raysocksStatusPayload {
    pub cpu: String,
    pub mem: String,
    pub net: String,
    pub disk: String,
    pub uptime: u64,
}

pub fn apply_xray_inbound_to_node(
    server_type: ServerType,
    inbound: XrayInbound,
) -> Result<PanelNodeConfig> {
    let port_i64 = inbound.port as i64;
    if !(1..=65535).contains(&port_i64) {
        bail!("invalid port");
    }
    let mut node = PanelNodeConfig::new(server_type, port_i64 as u16);

    if let Some(settings) = inbound.settings {
        match server_type {
            ServerType::Ss => {
                if settings.method.trim().is_empty() {
                    bail!("ss method is empty");
                }
                node.cipher = settings.method.trim().to_owned();
                node.method = node.cipher.clone();
                node.password = settings.password;
                node.single_port_mode = true;
                node.ss_simple_obfs = parse_ss_simple_obfs(&settings.obfs);
                node.obfs = match node.ss_simple_obfs {
                    SimpleObfsMode::None => String::new(),
                    SimpleObfsMode::Http => "http".to_owned(),
                    SimpleObfsMode::Tls => "tls".to_owned(),
                };
            }
            ServerType::Vless => {
                node.decryption = settings.decryption;
                if !settings.flow.trim().is_empty() {
                    node.flow = settings.flow.trim().to_owned();
                } else if let Some(first_client) = settings.clients.first()
                    && !first_client.flow.trim().is_empty()
                {
                    node.flow = first_client.flow.trim().to_owned();
                }
            }
            _ => {}
        }
    } else if server_type == ServerType::Ss {
        bail!("ss method is empty");
    }

    if let Some(ss) = inbound.stream_settings {
        if matches!(
            server_type,
            ServerType::Vmess | ServerType::Vless | ServerType::Trojan
        ) {
            match ss.network.trim().to_ascii_lowercase().as_str() {
                "" | "tcp" | "raw" => node.transport = TransportKind::Tcp,
                "ws" | "websocket" => {
                    node.transport = TransportKind::Ws;
                    if let Some(ws) = ss.ws_settings {
                        node.host = ws.effective_host();
                        node.path = ws.path;
                    }
                }
                "h2" | "http2" => {
                    node.transport = TransportKind::H2;
                    if let Some(hs) = ss.http_settings {
                        node.path = hs.path;
                        if let Some(h) = hs.host.first() {
                            node.host = h.clone();
                        }
                    }
                }
                "http" | "httpupgrade" => {
                    node.transport = TransportKind::Http;
                    if let Some(ws) = ss.ws_settings {
                        node.host = ws.effective_host();
                        node.path = ws.path;
                    } else if let Some(hs) = ss.http_settings {
                        node.path = hs.path;
                        if let Some(h) = hs.host.first() {
                            node.host = h.clone();
                        }
                    }
                }
                "grpc" | "gun" => {
                    node.transport = TransportKind::Grpc;
                    if let Some(gs) = ss.grpc_settings {
                        node.service_name = gs.service_name;
                    }
                }
                "xhttp" | "splithttp" => {
                    node.transport = TransportKind::Xhttp;
                    let xcfg = if let Some(xs) = ss.xhttp_settings {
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
                        XhttpConfig::default()
                    };
                    node.xhttp = Some(xcfg);
                }
                other => bail!("unsupported stream_type '{}'", other),
            }
        }

        match ss.security.trim().to_ascii_lowercase().as_str() {
            "tls" | "xtls" => {
                node.tls_mode = TlsMode::Tls;
                if let Some(ts) = ss.tls_settings
                    && !ts.server_name.trim().is_empty()
                {
                    node.server_names = parse_comma_list(&ts.server_name);
                }
            }
            "reality" => {
                node.tls_mode = TlsMode::Reality;
                if let Some(rs) = ss.reality_settings {
                    node.dest = rs.dest;
                    node.server_names = rs.server_names;
                    node.private_key = rs.private_key;
                    node.short_ids = rs.short_ids;
                }
            }
            "none" => {
                node.tls_mode = TlsMode::None;
            }
            _ => {
                node.tls_mode = if server_type == ServerType::Trojan {
                    TlsMode::Tls
                } else {
                    TlsMode::None
                };
            }
        }
    } else if server_type == ServerType::Trojan {
        node.tls_mode = TlsMode::Tls;
    }

    Ok(node)
}

pub fn extract_users_array(bytes: &[u8]) -> Result<Vec<RawV2raysocksUser>> {
    let val: Value = serde_json::from_slice(bytes)?;
    match val {
        Value::Array(arr) => Ok(serde_json::from_value(Value::Array(arr))?),
        Value::Object(mut map) => {
            if let Some(msg) = map.get("msg").and_then(Value::as_str)
                && !map.contains_key("data")
                && !map.contains_key("users")
                && !msg.trim().is_empty()
            {
                bail!("{}", msg.trim());
            }
            if let Some(users) = map.remove("users").or_else(|| map.remove("data")) {
                Ok(serde_json::from_value(users)?)
            } else {
                bail!("missing users")
            }
        }
        _ => bail!("missing users"),
    }
}

pub fn convert_v2raysocks_users(
    server_type: ServerType,
    node_flow: &mut String,
    raw_users: Vec<RawV2raysocksUser>,
) -> Vec<ProxyUser> {
    let mut out = Vec::with_capacity(raw_users.len());
    let mut skipped = 0usize;

    for u in raw_users {
        let Some(uid) = u.uid else {
            skipped += 1;
            continue;
        };
        let secret = u.uuid.trim().to_owned();
        if secret.is_empty() {
            skipped += 1;
            continue;
        }
        if server_type == ServerType::Vless && node_flow.is_empty() && !u.flow.trim().is_empty() {
            *node_flow = u.flow.trim().to_owned();
        }
        out.push(ProxyUser {
            id: uid,
            speed_limit_bps: mbps_to_bps(u.speedlimit),
            device_limit: clamp_u32_f64(u.iplimit),
            tcp_limit: 0,
            credential: uuid_to_credential(server_type, secret),
        });
    }

    if skipped > 0 {
        warn!("skip {} users without id or credential", skipped);
    }

    out
}

pub fn parse_full_pull(
    server_type: ServerType,
    config_bytes: &[u8],
    users_bytes: &[u8],
) -> Result<PanelData> {
    if !matches!(
        server_type,
        ServerType::Vmess | ServerType::Vless | ServerType::Trojan | ServerType::Ss
    ) {
        bail!("v2raysocks does not support {}", server_type);
    }

    let root_val: Value = serde_json::from_slice(config_bytes)?;
    let (inbounds, raw_rules, routing_rules, white_list) = match root_val {
        Value::Array(arr) => {
            if arr.first().is_some_and(Value::is_array) {
                let list: Vec<XrayInbound> = serde_json::from_value(arr[0].clone())?;
                let rrules: Vec<V2raysocksRoutingRule> = if let Some(second) = arr.get(1) {
                    if second.is_array() {
                        serde_json::from_value(second.clone())?
                    } else if second.is_object() {
                        let r: V2raysocksRouting = serde_json::from_value(second.clone())?;
                        r.rules
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                };
                (list, Vec::new(), rrules, Vec::new())
            } else {
                let list: Vec<XrayInbound> = serde_json::from_value(Value::Array(arr))?;
                (list, Vec::new(), Vec::new(), Vec::new())
            }
        }
        Value::Object(mut map) => {
            let effective_map = if !map.contains_key("inbounds")
                && let Some(Value::Object(data_obj)) = map.remove("data")
            {
                data_obj
            } else {
                map
            };

            if let Some(msg) = effective_map.get("msg").and_then(Value::as_str)
                && !effective_map.contains_key("inbounds")
                && !msg.trim().is_empty()
            {
                bail!("{}", msg.trim());
            }

            let inbounds: Vec<XrayInbound> = effective_map
                .get("inbounds")
                .cloned()
                .map(serde_json::from_value)
                .transpose()?
                .unwrap_or_default();
            let rules: Vec<RawV2raysocksAuditRule> = effective_map
                .get("audit_rules")
                .cloned()
                .map(serde_json::from_value)
                .transpose()?
                .unwrap_or_default();
            let rrules: Vec<V2raysocksRoutingRule> = if let Some(rval) = effective_map.get("routing")
            {
                if rval.is_array() {
                    serde_json::from_value(rval.clone())?
                } else if rval.is_object() {
                    let r: V2raysocksRouting = serde_json::from_value(rval.clone())?;
                    r.rules
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };
            let wl: Vec<String> = effective_map
                .get("white_list")
                .cloned()
                .map(serde_json::from_value)
                .transpose()?
                .unwrap_or_default();
            (inbounds, rules, rrules, wl)
        }
        _ => bail!("missing inbound with tag proxy"),
    };

    let proxy_inbound = inbounds
        .into_iter()
        .find(|ib| ib.tag == "proxy")
        .ok_or_else(|| anyhow::anyhow!("missing inbound with tag proxy"))?;

    let mut node = apply_xray_inbound_to_node(server_type, proxy_inbound)?;
    let raw_users = extract_users_array(users_bytes)?;
    let users = convert_v2raysocks_users(server_type, &mut node.flow, raw_users);
    if server_type == ServerType::Vless && node.flow.is_empty() {
        node.allow_any_vless_flow = true;
    }

    let mut audit_rules: Vec<PanelAuditRule> = raw_rules
        .into_iter()
        .filter_map(|r| {
            let id = r.id?;
            let trimmed = r.rule.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(PanelAuditRule {
                    id,
                    rule: trimmed.to_owned(),
                })
            }
        })
        .collect();

    for rule in routing_rules {
        if !rule.outbound_tag.trim().eq_ignore_ascii_case("block") {
            continue;
        }
        // Skip transport-scoped rules (e.g. `network: "udp"` + `port: "443"` blocking QUIC only)
        // because `node.block_rules` applies unconditionally across both TCP and UDP (`Q5`).
        let net_trimmed = rule.network.trim();
        if !net_trimmed.is_empty() {
            let has_tcp = net_trimmed
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("tcp"));
            let has_udp = net_trimmed
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("udp"));
            if !(has_tcp && has_udp) {
                warn!(
                    "v2raysocks: skipping transport-scoped block routing rule (network='{}')",
                    net_trimmed
                );
                continue;
            }
        }
        let has_proto = rule.protocol.iter().any(|s| !s.trim().is_empty());
        let has_dom = rule.domain.iter().any(|s| !s.trim().is_empty());
        let has_ip = rule.ip.iter().any(|s| !s.trim().is_empty());
        let has_port = rule.port.split(',').any(|s| !s.trim().is_empty());
        let cond_dims = usize::from(has_proto)
            + usize::from(has_dom)
            + usize::from(has_ip)
            + usize::from(has_port);
        // Xray routing rules evaluate multiple fields with logical AND; never flatten a
        // multi-condition AND rule into independent global OR blocks (`Q5` + `R5`).
        if cond_dims != 1 {
            warn!(
                "v2raysocks: skipping unsupported block routing rule with {} condition dimensions (protocol={}, domain={}, ip={}, port={})",
                cond_dims, has_proto, has_dom, has_ip, has_port
            );
            continue;
        }
        for proto in &rule.protocol {
            if proto.trim().eq_ignore_ascii_case("bittorrent") {
                node.forbidden_bit_torrent = true;
            }
        }
        for dom in &rule.domain {
            let d = dom.trim();
            if !d.is_empty() {
                node.block_rules.push(d.to_owned());
                audit_rules.push(PanelAuditRule {
                    id: 0,
                    rule: d.to_owned(),
                });
            }
        }
        for ip_rule in &rule.ip {
            let ip_s = ip_rule.trim();
            if !ip_s.is_empty() {
                let formatted = if ip_s.starts_with("geoip:") || ip_s.starts_with("ip:") {
                    ip_s.to_owned()
                } else {
                    format!("ip:{ip_s}")
                };
                node.block_rules.push(formatted);
            }
        }
        for port_tok in rule.port.split(',') {
            let pt = port_tok.trim();
            if !pt.is_empty() {
                let formatted = if pt.starts_with("port:") {
                    pt.to_owned()
                } else {
                    format!("port:{pt}")
                };
                node.block_rules.push(formatted);
            }
        }
    }

    Ok(PanelData {
        node,
        users,
        audit_rules,
        white_list: white_list
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect(),
        pull_interval_secs: None,
        push_interval_secs: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v2raysocks_secret_st_dt_aliases_and_routing_block_rules() {
        let raw_cfg = br#"{
            "inbounds": [{
                "tag": "proxy",
                "port": 443,
                "protocol": "trojan",
                "streamSettings": { "network": "tcp", "security": "tls" }
            }],
            "routing": {
                "rules": [
                    { "outboundTag": "block", "protocol": ["bittorrent"] },
                    { "outboundTag": "block", "domain": ["geosite:category-ads-all", "evil.example"] },
                    { "outboundTag": "block", "ip": ["10.0.0.0/8", "geoip:private"] },
                    { "outboundTag": "block", "port": "25,465" },
                    { "outboundTag": "block", "network": "udp", "port": "443" },
                    { "outboundTag": "block", "domain": ["only-on-8080.example"], "port": "8080" }
                ]
            }
        }"#;
        let raw_users = br#"[{
            "uid": 42,
            "secret": "trojan-secret-pw",
            "st": 100,
            "dt": 3
        }]"#;

        let parsed = parse_full_pull(ServerType::Trojan, raw_cfg, raw_users).unwrap();
        assert_eq!(parsed.users.len(), 1);
        assert_eq!(parsed.users[0].id, 42);
        assert_eq!(parsed.users[0].device_limit, 3);
        assert_eq!(parsed.users[0].speed_limit_bps, crate::mbps_to_bps(100.0));
        assert!(parsed.node.forbidden_bit_torrent);
        assert!(parsed.node.block_rules.contains(&"evil.example".to_owned()));
        assert!(parsed.node.block_rules.contains(&"ip:10.0.0.0/8".to_owned()));
        assert!(parsed.node.block_rules.contains(&"geoip:private".to_owned()));
        assert!(parsed.node.block_rules.contains(&"port:25".to_owned()));
        assert!(parsed.node.block_rules.contains(&"port:465".to_owned()));
        assert!(
            !parsed.node.block_rules.contains(&"port:443".to_owned()),
            "UDP-only port 443 rule must not block TCP 443 (Q5)"
        );
        assert!(
            !parsed.node.block_rules.contains(&"only-on-8080.example".to_owned()),
            "multi-condition AND rule must not be flattened into unconditional domain block (Q5)"
        );
    }
}
