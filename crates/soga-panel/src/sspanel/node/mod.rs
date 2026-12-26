use std::collections::HashMap;

use anyhow::{Result, bail};
use serde::Deserialize;
use serde_json::Value;
use soga_config::ServerType;
use soga_proxy::{TlsMode, TransportKind};

use crate::serde_util::{
    de_bool, de_f64, de_str, de_string_vec, parse_comma_list, parse_ss_simple_obfs,
};
use crate::sspanel::user::RawSspanelUser;
use crate::{PanelNodeConfig, SimpleObfsMode, mbps_to_bps};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SspanelCustomConfig {
    #[serde(
        alias = "v2_port",
        alias = "mu_port",
        alias = "trojan_port",
        alias = "offset_port_user",
        alias = "port",
        deserialize_with = "de_f64"
    )]
    pub offset_port_node: f64,
    #[serde(alias = "soga_port", deserialize_with = "de_f64")]
    pub inside_port: f64,
    #[serde(alias = "v2_alter_id", deserialize_with = "de_f64")]
    pub alter_id: f64,
    #[serde(alias = "v2_net", deserialize_with = "de_str")]
    pub network: String,
    #[serde(alias = "v2_tls", deserialize_with = "de_str")]
    pub security: String,
    #[serde(deserialize_with = "de_bool")]
    pub tls: bool,
    #[serde(deserialize_with = "de_bool")]
    pub grpc: bool,
    #[serde(deserialize_with = "de_bool")]
    pub ws: bool,
    #[serde(alias = "v2_path", alias = "obfs_path", deserialize_with = "de_str")]
    pub path: String,
    #[serde(alias = "v2_host", alias = "sni", alias = "obfs_host", deserialize_with = "de_str")]
    pub host: String,
    #[serde(alias = "service_name", deserialize_with = "de_str")]
    pub servicename: String,
    #[serde(alias = "cipher", alias = "encryption", deserialize_with = "de_str")]
    pub method: String,
    #[serde(deserialize_with = "de_str")]
    pub mu_encryption: String,
    #[serde(alias = "password", deserialize_with = "de_str")]
    pub server_key: String,
    #[serde(deserialize_with = "de_str")]
    pub mu_password: String,
    #[serde(deserialize_with = "de_str")]
    pub mu_protocol: String,
    #[serde(deserialize_with = "de_str")]
    pub protocol: String,
    #[serde(deserialize_with = "de_str")]
    pub mu_obfs: String,
    #[serde(deserialize_with = "de_str")]
    pub obfs: String,
    #[serde(deserialize_with = "de_str")]
    pub dest: String,
    #[serde(deserialize_with = "de_string_vec")]
    pub server_names: Vec<String>,
    #[serde(deserialize_with = "de_str")]
    pub private_key: String,
    #[serde(deserialize_with = "de_string_vec")]
    pub short_ids: Vec<String>,
    pub header: Option<Value>,
}

/// Parse SSPanel `custom_config`, which panels may return as a JSON Object, a JSON-encoded String,
/// an empty array `[]` (PHP empty associative array!), or `null`.
pub fn parse_custom_config(raw: Option<&Value>) -> Result<Option<SspanelCustomConfig>> {
    let Some(v) = raw else {
        return Ok(None);
    };
    match v {
        Value::Null => Ok(None),
        Value::Array(_) => Ok(None),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed == "[]" || trimmed == "null" {
                return Ok(None);
            }
            let inner: Value = serde_json::from_str(trimmed)?;
            if inner.is_object() {
                Ok(Some(serde_json::from_value(inner)?))
            } else {
                Ok(None)
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                Ok(None)
            } else {
                Ok(Some(serde_json::from_value(v.clone())?))
            }
        }
        _ => Ok(None),
    }
}

/// Look up a `key=val` option inside a `|`-separated SSPanel segment ().
pub fn lookup_pipe_kv<'a>(segment: &'a str, target_key: &str) -> Option<&'a str> {
    for part in segment.split('|') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case(target_key) {
            return Some(v.trim());
        }
    }
    None
}

/// Collect all `key=val` options across `;`, `|`, and `&` delimiters in SSPanel `server` strings.
pub fn collect_server_kvs(server: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for semi_part in server.split(';').skip(1) {
        for pipe_part in semi_part.split(['|', '&']) {
            if let Some((k, v)) = pipe_part.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().to_owned();
                if !key.is_empty() {
                    map.insert(key, val);
                }
            }
        }
    }
    map
}

/// Extract the actual node listening port from an SSPanel port token ( `..`
/// & `..`), supporting `#` offset syntax such as `443#12345` -> `12345`.
fn extract_offset_port_token(raw: &str) -> &str {
    raw.split('#').nth(1).unwrap_or(raw).trim()
}

fn parse_port_opt(s: Option<&str>) -> Option<u16> {
    s.and_then(|v| extract_offset_port_token(v).parse::<u16>().ok())
        .filter(|&p| p > 0)
}

fn parse_trojan_server_port(raw_port: &str, server_str: &str) -> Result<Option<u16>> {
    let token = extract_offset_port_token(raw_port);
    if token.is_empty() {
        bail!("invalid server '{}', please check soga docs", server_str);
    }
    let parsed: i64 = token
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid server '{}', please check soga docs", server_str))?;
    if parsed >= 65536 {
        bail!("invalid server '{}', please check soga docs", server_str);
    }
    if parsed <= 0 {
        return Ok(None);
    }
    Ok(Some(parsed as u16))
}

fn is_supported_ssr_method(method: &str) -> bool {
    matches!(
        method.trim().to_ascii_lowercase().as_str(),
        "none"
            | "rc4"
            | "rc4-md5"
            | "rc4-md5-6"
            | "aes-128-ctr"
            | "aes-192-ctr"
            | "aes-256-ctr"
            | "aes-128-cfb"
            | "aes-192-cfb"
            | "aes-256-cfb"
            | "aes-128-ofb"
            | "aes-192-ofb"
            | "aes-256-ofb"
            | "des-cfb"
            | "bf-cfb"
            | "cast5-cfb"
            | "rc2-cfb"
            | "camellia-128-cfb"
            | "camellia-192-cfb"
            | "camellia-256-cfb"
            | "idea-cfb"
            | "salsa20"
            | "chacha20"
            | "chacha20-ietf"
            | "xchacha20"
            | "aes-128-gcm"
            | "aes-192-gcm"
            | "aes-256-gcm"
            | "chacha20-ietf-poly1305"
    )
}

fn is_supported_ssr_protocol(protocol: &str) -> bool {
    matches!(
        protocol.trim().to_ascii_lowercase().as_str(),
        ""
            | "origin"
            | "auth_aes128_md5"
            | "auth_aes128_sha1"
            | "auth_chain_a"
            | "auth_chain_b"
            | "auth_chain_c"
            | "auth_chain_d"
            | "auth_chain_e"
            | "auth_chain_f"
    )
}

fn is_supported_ssr_obfs(obfs: &str) -> bool {
    matches!(
        obfs.trim().to_ascii_lowercase().as_str(),
        ""
            | "none"
            | "plain"
            | "http_simple"
            | "http_post"
            | "tls1.2_ticket_auth"
            | "tls1.2_ticket_fastauth"
            | "simple_obfs_http"
            | "simple_obfs_tls"
    )
}

/// Validate a single SSPanel SSR carrier user ( `..` +),
/// returning `Ok(Some(single_port_mode))` when valid (`true` = obfs carrier `is_multi_user == 1`,
/// `false` = protocol carrier `is_multi_user == 2`), `Ok(None)` for regular users (`is_multi_user == 0`),
/// or `Err(reason)` when a candidate carrier user has invalid fields.
pub fn validate_ssr_carrier_user(
    u: &RawSspanelUser,
    has_port_override: bool,
) -> std::result::Result<Option<bool>, String> {
    let single_port_mode = match u.is_multi_user {
        0 => return Ok(None),
        1 => {
            let obfs_t = u.obfs.trim();
            if obfs_t.is_empty()
                || obfs_t.eq_ignore_ascii_case("plain")
                || obfs_t.eq_ignore_ascii_case("none")
            {
                return Err(format!("invalid obfs '{}'", obfs_t));
            }
            true
        }
        2 => {
            let proto_t = u.protocol.trim();
            if proto_t.is_empty() || proto_t.eq_ignore_ascii_case("origin") {
                return Err(format!("invalid protocol '{}'", proto_t));
            }
            false
        }
        other => return Err(format!("unsupported is_multi_user {}", other)),
    };

    if !is_supported_ssr_method(&u.method) {
        return Err(format!("unknown ssr method {}", u.method.trim()));
    }
    if !is_supported_ssr_protocol(&u.protocol) {
        return Err(format!("unknown ssr protocol {}", u.protocol.trim()));
    }
    if !is_supported_ssr_obfs(&u.obfs) {
        return Err(format!("unknown ssr obfs {}", u.obfs.trim()));
    }
    if !has_port_override && u.port == 0 {
        return Err("invalid port".to_owned());
    }

    Ok(Some(single_port_mode))
}

pub fn find_valid_ssr_carrier(
    raw_users: &[RawSspanelUser],
    has_port_override: bool,
    log_skipped: bool,
) -> Option<(&RawSspanelUser, bool)> {
    for u in raw_users {
        match validate_ssr_carrier_user(u, has_port_override) {
            Ok(Some(single_port_mode)) => return Some((u, single_port_mode)),
            Ok(None) => continue,
            Err(reason) => {
                if log_skipped {
                    tracing::warn!("skip ssr single port user {:?}: {}", u.id, reason);
                }
            }
        }
    }
    None
}

fn is_supported_ss_single_port_cipher(method: &str) -> bool {
    matches!(
        method.trim().to_ascii_lowercase().as_str(),
        "aes-128-gcm"
            | "aes-192-gcm"
            | "aes-256-gcm"
            | "chacha20-ietf-poly1305"
            | "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305"
    )
}

pub fn check_sspanel_protocol(server_type: ServerType) -> Result<()> {
    match server_type {
        ServerType::Vmess | ServerType::Trojan | ServerType::Ss | ServerType::Ssr => Ok(()),
        other => bail!("sspanel-uim does not support {}", other),
    }
}

/// Check whether `server` or `custom_config` defines an explicit `inside_port` / `soga_port` override.
pub fn has_sspanel_inside_port_override(
    server_str: &str,
    custom_config_val: Option<&Value>,
) -> bool {
    let kvs = collect_server_kvs(server_str);
    parse_port_opt(kvs.get("inside_port").map(String::as_str))
        .or_else(|| parse_port_opt(kvs.get("soga_port").map(String::as_str)))
        .or_else(|| {
            parse_custom_config(custom_config_val)
                .ok()
                .flatten()
                .and_then(|c| {
                    (c.inside_port >= 1.0 && c.inside_port <= 65535.0).then_some(c.inside_port as u16)
                })
        })
        .is_some()
}

/// Dual-track SSPanel-UIM node parser handling both legacy `server` semicolon strings
/// and modern `custom_config` JSON objects, plus single-port SS/SSR carrier-user fallback.
pub fn parse_sspanel_node(
    server_type: ServerType,
    server_str: &str,
    custom_config_val: Option<&Value>,
    node_speedlimit_mbps: f64,
    traffic_rate: f64,
    raw_users: &[RawSspanelUser],
) -> Result<PanelNodeConfig> {
    check_sspanel_protocol(server_type)?;

    let custom = parse_custom_config(custom_config_val)?;
    let segments: Vec<&str> = server_str.split(';').map(str::trim).collect();
    let kvs = collect_server_kvs(server_str);

    let inside_override = parse_port_opt(kvs.get("inside_port").map(String::as_str))
        .or_else(|| parse_port_opt(kvs.get("soga_port").map(String::as_str)))
        .or_else(|| {
            custom
                .as_ref()
                .and_then(|c| (c.inside_port >= 1.0 && c.inside_port <= 65535.0).then_some(c.inside_port as u16))
        });

    let mut node = match server_type {
        ServerType::Vmess => {
            // Segment format: `host;port;alterId;tls;net;key=val|key2=val2`
            let seg_port = parse_port_opt(segments.get(1).copied());
            let cc_port = custom.as_ref().and_then(|c| {
                (c.offset_port_node >= 1.0 && c.offset_port_node <= 65535.0)
                    .then_some(c.offset_port_node as u16)
            });
            let port = inside_override
                .or(cc_port)
                .or(seg_port)
                .or_else(|| parse_port_opt(kvs.get("port").map(String::as_str)))
                .unwrap_or(0);
            if port == 0 {
                bail!("invalid port");
            }

            let mut n = PanelNodeConfig::new(ServerType::Vmess, port);
            n.alter_id = custom
                .as_ref()
                .and_then(|c| (c.alter_id >= 0.0).then_some(c.alter_id as u16))
                .filter(|&a| a > 0)
                .or_else(|| segments.get(2).and_then(|s| s.parse::<u16>().ok()))
                .unwrap_or(0);

            let net_raw = custom
                .as_ref()
                .map(|c| c.network.trim())
                .filter(|s| !s.is_empty())
                .or_else(|| segments.get(4).copied().filter(|s| !s.is_empty()))
                .unwrap_or("tcp");

            let opts_seg = segments.get(5).copied().unwrap_or("");
            let path = custom
                .as_ref()
                .map(|c| c.path.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| lookup_pipe_kv(opts_seg, "path"))
                .or_else(|| kvs.get("path").map(String::as_str))
                .unwrap_or("")
                .to_owned();
            let host = custom
                .as_ref()
                .map(|c| c.host.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| lookup_pipe_kv(opts_seg, "host"))
                .or_else(|| lookup_pipe_kv(opts_seg, "server"))
                .or_else(|| kvs.get("host").map(String::as_str))
                .or_else(|| kvs.get("server").map(String::as_str))
                .unwrap_or("")
                .to_owned();
            let svc = custom
                .as_ref()
                .map(|c| c.servicename.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| lookup_pipe_kv(opts_seg, "servicename"))
                .or_else(|| kvs.get("servicename").map(String::as_str))
                .unwrap_or("")
                .to_owned();

            match net_raw.to_ascii_lowercase().as_str() {
                "" | "tcp" => n.transport = TransportKind::Tcp,
                "ws" => {
                    n.transport = TransportKind::Ws;
                    n.path = path;
                    n.host = host.clone();
                }
                "h2" => {
                    n.transport = TransportKind::H2;
                    n.path = path;
                    n.host = host.clone();
                }
                "grpc" => {
                    n.transport = TransportKind::Grpc;
                    n.service_name = svc;
                }
                other => bail!("unsupported stream_type '{}'", other),
            }

            let tls_token = custom
                .as_ref()
                .and_then(|c| {
                    if !c.security.trim().is_empty() {
                        Some(c.security.trim())
                    } else if c.tls {
                        Some("tls")
                    } else {
                        None
                    }
                })
                .or_else(|| segments.get(3).copied().filter(|s| !s.is_empty()))
                .unwrap_or("");

            n.tls_mode = TlsMode::from_name(tls_token);
            if n.tls_mode == TlsMode::Reality
                && let Some(ref cc) = custom
            {
                n.dest = cc.dest.clone();
                n.server_names = if !cc.server_names.is_empty() {
                    cc.server_names.clone()
                } else {
                    parse_comma_list(&host)
                };
                n.private_key = cc.private_key.clone();
                n.short_ids = cc.short_ids.clone();
            } else if !host.is_empty() {
                n.server_names = vec![host];
            }
            n
        }
        ServerType::Trojan => {
            let seg_port = parse_port_opt(segments.get(1).copied());
            let kv_port = match kvs.get("port") {
                Some(raw_p) => parse_trojan_server_port(raw_p, server_str)?,
                None => None,
            };
            let cc_port = custom.as_ref().and_then(|c| {
                (c.offset_port_node >= 1.0 && c.offset_port_node <= 65535.0)
                    .then_some(c.offset_port_node as u16)
            });
            // overridden by `port=...#` offset and `trojan_port`/`offset_port_node`/`offset_port_user`).
            let port = inside_override
                .or(cc_port)
                .or(kv_port)
                .or(seg_port)
                .unwrap_or(443);

            let mut n = PanelNodeConfig::new(ServerType::Trojan, port);
            n.tls_mode = TlsMode::Tls;

            let is_grpc = custom
                .as_ref()
                .is_some_and(|c| c.grpc || c.network.eq_ignore_ascii_case("grpc"))
                || kvs
                    .get("grpc")
                    .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                || kvs
                    .get("net")
                    .is_some_and(|v| v.eq_ignore_ascii_case("grpc"));
            let is_ws = custom
                .as_ref()
                .is_some_and(|c| c.ws || c.network.eq_ignore_ascii_case("ws"))
                || kvs
                    .get("ws")
                    .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                || kvs
                    .get("net")
                    .is_some_and(|v| v.eq_ignore_ascii_case("ws"));

            let host = custom
                .as_ref()
                .map(|c| c.host.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| kvs.get("host").map(String::as_str))
                .or_else(|| kvs.get("sni").map(String::as_str))
                .or_else(|| segments.first().copied().filter(|s| !s.is_empty()))
                .unwrap_or("")
                .to_owned();

            if is_grpc {
                n.transport = TransportKind::Grpc;
                n.service_name = custom
                    .as_ref()
                    .map(|c| c.servicename.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| kvs.get("servicename").map(String::as_str))
                    .unwrap_or("")
                    .to_owned();
            } else if is_ws {
                n.transport = TransportKind::Ws;
                n.path = custom
                    .as_ref()
                    .map(|c| c.path.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| kvs.get("path").map(String::as_str))
                    .unwrap_or("/")
                    .to_owned();
                n.host = host.clone();
            }

            if !host.is_empty() {
                n.server_names = vec![host];
            }
            n
        }
        ServerType::Ss => {
            // Priority 1: `custom_config` JSON (`method` / `mu_encryption` + `server_key` / `mu_password`)
            let cc_cipher = custom.as_ref().and_then(|c| {
                if !c.method.trim().is_empty() {
                    Some(c.method.trim().to_owned())
                } else if !c.mu_encryption.trim().is_empty() {
                    Some(c.mu_encryption.trim().to_owned())
                } else {
                    None
                }
            });

            let seg_port = parse_port_opt(segments.get(1).copied())
                .or_else(|| parse_port_opt(kvs.get("port").map(String::as_str)));

            if let Some(cipher) = cc_cipher {
                let cc = custom.as_ref().unwrap();
                let cc_port = (cc.offset_port_node >= 1.0 && cc.offset_port_node <= 65535.0)
                    .then_some(cc.offset_port_node as u16);
                let port = inside_override.or(cc_port).or(seg_port).unwrap_or(0);
                if port == 0 {
                    bail!("invalid port");
                }
                let mut n = PanelNodeConfig::new(ServerType::Ss, port);
                n.cipher = cipher.clone();
                n.method = cipher;
                n.password = if !cc.server_key.trim().is_empty() {
                    cc.server_key.trim().to_owned()
                } else {
                    cc.mu_password.trim().to_owned()
                };
                let obfs_raw = if !cc.obfs.trim().is_empty() {
                    cc.obfs.as_str()
                } else {
                    cc.mu_obfs.as_str()
                };
                n.ss_simple_obfs = parse_ss_simple_obfs(obfs_raw);
                n.obfs = match n.ss_simple_obfs {
                    SimpleObfsMode::None => String::new(),
                    SimpleObfsMode::Http => "http".to_owned(),
                    SimpleObfsMode::Tls => "tls".to_owned(),
                };
                n.host = cc.host.clone();
                n.path = cc.path.clone();
                n.single_port_mode = true;
                n
            } else {
                // Priority 2: Single-port carrier user fallback ( L1528-1904)
                let carrier = raw_users
                    .iter()
                    .find(|u| {
                        u.is_multi_user != 0
                            && (u.protocol.trim().is_empty() || u.protocol.trim() == "origin")
                            && (u.obfs.trim().is_empty()
                                || matches!(
                                    u.obfs.trim(),
                                    "plain" | "simple_obfs_http" | "simple_obfs_tls"
                                ))
                            && is_supported_ss_single_port_cipher(&u.method)
                    })
                    .ok_or_else(|| anyhow::anyhow!("no ss single port user"))?;

                let port = inside_override
                    .or_else(|| (carrier.port > 0).then_some(carrier.port))
                    .or(seg_port)
                    .unwrap_or(0);
                if port == 0 {
                    bail!("invalid port");
                }
                let mut n = PanelNodeConfig::new(ServerType::Ss, port);
                n.cipher = carrier.method.trim().to_owned();
                n.method = n.cipher.clone();
                n.password = carrier.passwd.clone();
                n.ss_simple_obfs = parse_ss_simple_obfs(&carrier.obfs);
                n.obfs = match n.ss_simple_obfs {
                    SimpleObfsMode::None => String::new(),
                    SimpleObfsMode::Http => "http".to_owned(),
                    SimpleObfsMode::Tls => "tls".to_owned(),
                };
                n.single_port_mode = true;
                n
            }
        }
        ServerType::Ssr => {
            // Priority 1: `custom_config` JSON (`mu_port`, `mu_password`, `mu_encryption`, `mu_protocol`, `mu_obfs`)
            let seg_port = parse_port_opt(segments.get(1).copied())
                .or_else(|| parse_port_opt(kvs.get("port").map(String::as_str)));

            let cc_has_ssr = custom.as_ref().is_some_and(|c| {
                !c.mu_encryption.trim().is_empty() || !c.method.trim().is_empty()
            });

            if cc_has_ssr {
                let cc = custom.as_ref().unwrap();
                let cc_port = (cc.offset_port_node >= 1.0 && cc.offset_port_node <= 65535.0)
                    .then_some(cc.offset_port_node as u16);
                let port = inside_override.or(cc_port).or(seg_port).unwrap_or(0);
                if port == 0 {
                    bail!("invalid port");
                }
                let mut n = PanelNodeConfig::new(ServerType::Ssr, port);
                n.method = if !cc.mu_encryption.trim().is_empty() {
                    cc.mu_encryption.trim().to_owned()
                } else {
                    cc.method.trim().to_owned()
                };
                n.cipher = n.method.clone();
                n.password = if !cc.mu_password.trim().is_empty() {
                    cc.mu_password.trim().to_owned()
                } else {
                    cc.server_key.trim().to_owned()
                };
                n.protocol = if !cc.mu_protocol.trim().is_empty() {
                    cc.mu_protocol.trim().to_owned()
                } else if !cc.protocol.trim().is_empty() {
                    cc.protocol.trim().to_owned()
                } else {
                    "origin".to_owned()
                };
                n.obfs = if !cc.mu_obfs.trim().is_empty() {
                    cc.mu_obfs.trim().to_owned()
                } else if !cc.obfs.trim().is_empty() {
                    cc.obfs.trim().to_owned()
                } else {
                    "plain".to_owned()
                };
                n.single_port_mode = true;
                n
            } else {
                // Priority 2: Single-port carrier user fallback ( `..` +)
                let (carrier, single_port_mode) =
                    find_valid_ssr_carrier(raw_users, inside_override.is_some(), true)
                        .ok_or_else(|| anyhow::anyhow!("no ssr single port user"))?;

                let port = inside_override
                    .or_else(|| (carrier.port > 0).then_some(carrier.port))
                    .or(seg_port)
                    .unwrap_or(0);
                if port == 0 {
                    bail!("invalid port");
                }
                let mut n = PanelNodeConfig::new(ServerType::Ssr, port);
                n.method = carrier.method.trim().to_owned();
                n.cipher = n.method.clone();
                n.password = carrier.passwd.clone();
                n.protocol = if carrier.protocol.trim().is_empty() {
                    "origin".to_owned()
                } else {
                    carrier.protocol.trim().to_owned()
                };
                n.obfs = if carrier.obfs.trim().is_empty() {
                    "plain".to_owned()
                } else {
                    carrier.obfs.trim().to_owned()
                };
                n.single_port_mode = single_port_mode;
                n
            }
        }
        other => bail!("sspanel-uim does not support {}", other),
    };

    node.speed_limit_bps = mbps_to_bps(node_speedlimit_mbps);
    node.traffic_rate = if traffic_rate > 0.0 {
        traffic_rate
    } else {
        1.0
    };

    Ok(node)
}
