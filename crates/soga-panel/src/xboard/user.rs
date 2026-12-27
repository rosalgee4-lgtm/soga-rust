use std::collections::HashMap;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soga_config::ServerType;
use soga_proxy::{ProxyUser, TlsMode, TransportKind, XhttpConfig};

use crate::serde_util::{
    RawUniProxyUser, assemble_vless_pq_decryption, convert_uniproxy_users, de_bool, de_dns_env,
    de_f64, de_lines_vec, de_opt_f64, de_opt_str, de_str, de_str_map, de_string_vec,
    extract_uniproxy_users_list, parse_comma_list, parse_mieru_transport, parse_sip003_obfs,
    parse_ss_simple_obfs, parse_xhttp_extra_value,
};
use crate::{
    MieruTransport, PanelAuditRule, PanelData, PanelDnsRoute, PanelNodeConfig, SimpleObfsMode,
    clamp_u32_f64, mbps_to_bps,
};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct UniBaseConfig {
    #[serde(deserialize_with = "de_f64")]
    pub push_interval: f64,
    #[serde(deserialize_with = "de_f64")]
    pub pull_interval: f64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct UniNetworkSettings {
    #[serde(deserialize_with = "de_str")]
    pub path: String,
    #[serde(deserialize_with = "de_str")]
    pub host: String,
    #[serde(rename = "Host", deserialize_with = "de_str")]
    pub host_pascal: String,
    #[serde(default, deserialize_with = "de_str_map")]
    pub headers: HashMap<String, String>,
    #[serde(alias = "service_name", deserialize_with = "de_str")]
    pub service_name: String,
    #[serde(rename = "serviceName", deserialize_with = "de_str")]
    pub service_name_camel: String,
    #[serde(deserialize_with = "de_str")]
    pub mode: String,
    pub extra: Option<Value>,
}

impl UniNetworkSettings {
    pub fn effective_host(&self) -> String {
        if !self.host.trim().is_empty() {
            return self.host.trim().to_owned();
        }
        if !self.host_pascal.trim().is_empty() {
            return self.host_pascal.trim().to_owned();
        }
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("host") && !v.trim().is_empty() {
                return v.trim().to_owned();
            }
        }
        String::new()
    }

    pub fn effective_service_name(&self) -> String {
        if !self.service_name_camel.trim().is_empty() {
            self.service_name_camel.trim().to_owned()
        } else {
            self.service_name.trim().to_owned()
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct XboardEchSettings {
    #[serde(alias = "enable", deserialize_with = "de_bool")]
    pub enabled: bool,
    #[serde(alias = "keys", deserialize_with = "de_str")]
    pub key: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct XboardTlsSettings {
    #[serde(deserialize_with = "de_str")]
    pub server_name: String,
    #[serde(deserialize_with = "de_string_vec")]
    pub server_names: Vec<String>,
    #[serde(deserialize_with = "de_f64")]
    pub server_port: f64,
    #[serde(deserialize_with = "de_str")]
    pub dest: String,
    #[serde(deserialize_with = "de_str")]
    pub short_id: String,
    #[serde(deserialize_with = "de_string_vec")]
    pub short_ids: Vec<String>,
    #[serde(deserialize_with = "de_str")]
    pub private_key: String,
    pub ech: Option<XboardEchSettings>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct XboardCertConfig {
    #[serde(deserialize_with = "de_str")]
    pub cert_mode: String,
    #[serde(deserialize_with = "de_str")]
    pub domain: String,
    #[serde(deserialize_with = "de_f64")]
    pub http_port: f64,
    #[serde(deserialize_with = "de_str")]
    pub dns_provider: String,
    #[serde(deserialize_with = "de_dns_env")]
    pub dns_env: HashMap<String, String>,
    #[serde(deserialize_with = "de_str")]
    pub cert_content: String,
    #[serde(deserialize_with = "de_str")]
    pub key_content: String,
    #[serde(alias = "certFile", alias = "cert_path", deserialize_with = "de_str")]
    pub cert_file: String,
    #[serde(alias = "keyFile", alias = "key_path", deserialize_with = "de_str")]
    pub key_file: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct UniObfsSettings {
    #[serde(deserialize_with = "de_str")]
    pub path: String,
    #[serde(deserialize_with = "de_str")]
    pub host: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct UniEncryptionSettings {
    #[serde(deserialize_with = "de_str")]
    pub mode: String,
    #[serde(deserialize_with = "de_str")]
    pub ticket: String,
    #[serde(deserialize_with = "de_str")]
    pub server_padding: String,
    #[serde(deserialize_with = "de_str")]
    pub private_key: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct UniRouteRule {
    #[serde(deserialize_with = "de_f64")]
    pub id: f64,
    #[serde(rename = "match", deserialize_with = "de_string_vec")]
    pub matches: Vec<String>,
    #[serde(deserialize_with = "de_str")]
    pub action: String,
    #[serde(deserialize_with = "de_opt_str")]
    pub action_value: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct XboardNodeConfig {
    #[serde(deserialize_with = "de_opt_str")]
    pub message: Option<String>,
    #[serde(deserialize_with = "de_f64")]
    pub server_port: f64,
    #[serde(deserialize_with = "de_str")]
    pub network: String,
    #[serde(rename = "networkSettings", alias = "network_settings")]
    pub network_settings: Option<UniNetworkSettings>,
    #[serde(deserialize_with = "de_opt_f64")]
    pub tls: Option<f64>,
    #[serde(deserialize_with = "de_str")]
    pub flow: String,
    #[serde(deserialize_with = "de_str")]
    pub decryption: String,
    #[serde(deserialize_with = "de_str")]
    pub encryption: String,
    pub encryption_settings: Option<UniEncryptionSettings>,
    #[serde(deserialize_with = "de_str")]
    pub server_name: String,
    pub tls_settings: Option<XboardTlsSettings>,
    pub cert_config: Option<XboardCertConfig>,
    #[serde(deserialize_with = "de_str")]
    pub cipher: String,
    #[serde(deserialize_with = "de_str")]
    pub server_key: String,
    #[serde(deserialize_with = "de_str")]
    pub plugin: String,
    #[serde(deserialize_with = "de_str")]
    pub plugin_opts: String,
    #[serde(deserialize_with = "de_f64")]
    pub version: f64,
    #[serde(deserialize_with = "de_f64")]
    pub up_mbps: f64,
    #[serde(deserialize_with = "de_f64")]
    pub down_mbps: f64,
    #[serde(deserialize_with = "de_str")]
    pub obfs: String,
    pub obfs_settings: Option<UniObfsSettings>,
    #[serde(rename = "obfs-password", alias = "obfs_password", deserialize_with = "de_str")]
    pub obfs_password: String,
    #[serde(deserialize_with = "de_lines_vec")]
    pub padding_scheme: Vec<String>,
    #[serde(deserialize_with = "de_str")]
    pub transport: String,
    #[serde(deserialize_with = "de_str")]
    pub traffic_pattern: String,
    pub base_config: Option<UniBaseConfig>,
    pub routes: Vec<UniRouteRule>,
}

#[derive(Debug, Serialize)]
pub struct XboardUsagePair {
    pub total: u64,
    pub used: u64,
}

/// Note: Xboard's `/UniProxy/status` payload has ONLY 4 top-level keys (`cpu`, `mem`, `swap`, `disk`)
/// and explicitly omits `uptime`.
#[derive(Debug, Serialize)]
pub struct XboardStatusPayload {
    pub cpu: f64,
    pub mem: XboardUsagePair,
    pub swap: XboardUsagePair,
    pub disk: XboardUsagePair,
}

pub fn apply_uniproxy_routes(node: &mut PanelNodeConfig, routes: &[UniRouteRule]) -> Vec<PanelAuditRule> {
    let mut audit_rules = Vec::new();
    for route in routes {
        let action = route.action.trim();
        if action.eq_ignore_ascii_case("block") {
            //  -> ->: emit one `PanelAuditRule` per trimmed match entry,
            // preserving prefixes (`regexp:`, `domain:`, `full:`, `keyword:`, `geosite:`, `ip:`, `geoip:`, `port:`)
            // and bare keywords verbatim.
            let rule_id = clamp_u32_f64(route.id);
            for pat in &route.matches {
                let p = pat.trim();
                if p.is_empty() {
                    continue;
                }
                if p.eq_ignore_ascii_case("bittorrent")
                    || p.eq_ignore_ascii_case("protocol:bittorrent")
                {
                    node.forbidden_bit_torrent = true;
                    continue;
                }
                audit_rules.push(PanelAuditRule {
                    id: rule_id,
                    rule: p.to_owned(),
                });
            }
        } else if action.eq_ignore_ascii_case("dns")
            && let Some(ref dns_val) = route.action_value
            && !dns_val.trim().is_empty()
        {
            let domains: Vec<String> = route
                .matches
                .iter()
                .map(|m| m.trim().to_owned())
                .filter(|m| !m.is_empty())
                .collect();
            node.dns_routes.push(PanelDnsRoute {
                dns: dns_val.trim().to_owned(),
                domains,
            });
        }
    }
    audit_rules
}

pub fn apply_network_settings(
    node: &mut PanelNodeConfig,
    network: &str,
    ns: Option<&UniNetworkSettings>,
) -> Result<()> {
    match network.trim().to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => {
            node.transport = TransportKind::Tcp;
        }
        "ws" | "websocket" => {
            node.transport = TransportKind::Ws;
            if let Some(s) = ns {
                node.path = s.path.clone();
                node.host = s.effective_host();
            }
        }
        "h2" | "http2" => {
            node.transport = TransportKind::H2;
            if let Some(s) = ns {
                node.path = s.path.clone();
                node.host = s.effective_host();
            }
        }
        "http" | "httpupgrade" => {
            node.transport = TransportKind::Http;
            if let Some(s) = ns {
                node.path = s.path.clone();
                node.host = s.effective_host();
            }
        }
        "grpc" | "gun" => {
            node.transport = TransportKind::Grpc;
            if let Some(s) = ns {
                node.service_name = s.effective_service_name();
            }
        }
        "xhttp" | "splithttp" => {
            node.transport = TransportKind::Xhttp;
            let xcfg = if let Some(s) = ns {
                let host = s.effective_host();
                let extra = parse_xhttp_extra_value(s.extra.as_ref())?;
                node.path = s.path.clone();
                node.host = host.clone();
                XhttpConfig {
                    host,
                    path: s.path.clone(),
                    mode: s.mode.clone(),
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
    Ok(())
}

pub fn parse_config_and_users(
    server_type: ServerType,
    mieru_force_user_hint: bool,
    config_bytes: &[u8],
    users_bytes: &[u8],
) -> Result<PanelData> {
    if server_type == ServerType::Ssr {
        bail!("xboard does not support ssr");
    }

    let cfg: XboardNodeConfig = serde_json::from_slice(config_bytes)?;
    let port_i64 = cfg.server_port as i64;
    if !(1..=65535).contains(&port_i64) {
        if let Some(msg) = cfg.message.as_deref().map(str::trim)
            && !msg.is_empty()
        {
            bail!("{}", msg);
        }
        bail!("invalid server_port");
    }
    let port = port_i64 as u16;

    let mut node = PanelNodeConfig::new(server_type, port);
    node.force_user_hint = mieru_force_user_hint;

    let (pull_interval_secs, push_interval_secs) = if let Some(ref base) = cfg.base_config {
        let pull = (base.pull_interval > 0.0).then_some(base.pull_interval as u64);
        let push = (base.push_interval > 0.0).then_some(base.push_interval as u64);
        (pull, push)
    } else {
        (None, None)
    };
    node.base_check_interval_secs = pull_interval_secs;
    node.base_push_interval_secs = push_interval_secs;

    if matches!(
        server_type,
        ServerType::Vmess | ServerType::Vless | ServerType::Trojan
    ) {
        apply_network_settings(&mut node, &cfg.network, cfg.network_settings.as_ref())?;
    } else if server_type == ServerType::Hysteria {
        node.transport = TransportKind::Quic;
    }

    // TLS / REALITY / ECH
    let tls_val = cfg.tls.map(|v| v as i64);
    match server_type {
        ServerType::Hysteria => {
            node.tls_mode = TlsMode::Tls;
        }
        ServerType::Ss | ServerType::Mieru => {
            node.tls_mode = TlsMode::None;
        }
        ServerType::Trojan | ServerType::Anytls => match tls_val {
            Some(0) => node.tls_mode = TlsMode::None,
            Some(2) => node.tls_mode = TlsMode::Reality,
            _ => node.tls_mode = TlsMode::Tls,
        },
        ServerType::Vmess | ServerType::Vless | ServerType::Socks => match tls_val {
            Some(1) => node.tls_mode = TlsMode::Tls,
            Some(2) if server_type == ServerType::Vless => node.tls_mode = TlsMode::Reality,
            _ => node.tls_mode = TlsMode::None,
        },
        ServerType::Ssr => unreachable!(),
    }

    if !cfg.server_name.trim().is_empty() {
        node.server_names = parse_comma_list(&cfg.server_name);
    }

    if let Some(ref ts) = cfg.tls_settings {
        if node.tls_mode == TlsMode::Reality {
            node.dest = if !ts.dest.trim().is_empty() {
                ts.dest.trim().to_owned()
            } else if !ts.server_name.trim().is_empty() && ts.server_port > 0.0 {
                format!("{}:{}", ts.server_name.trim(), ts.server_port as u16)
            } else {
                ts.server_name.trim().to_owned()
            };
            if !ts.server_names.is_empty() {
                node.server_names = ts.server_names.clone();
            } else if !ts.server_name.trim().is_empty() {
                node.server_names = parse_comma_list(&ts.server_name);
            }
            node.private_key = ts.private_key.trim().to_owned();
            if !ts.short_ids.is_empty() {
                node.short_ids = ts.short_ids.clone();
            } else if !ts.short_id.trim().is_empty() {
                node.short_ids = parse_comma_list(&ts.short_id);
            }
        } else if node.server_names.is_empty() && !ts.server_name.trim().is_empty() {
            node.server_names = parse_comma_list(&ts.server_name);
        }

        if matches!(node.tls_mode, TlsMode::Tls | TlsMode::Reality)
            && let Some(ref ech) = ts.ech
            && ech.enabled
        {
            if ech.key.trim().is_empty() {
                bail!("ech enabled but key is empty");
            }
            node.ech_key = ech.key.trim().to_owned();
        }
    }

    // Panel-driven certificate provisioning (`cert_config`)
    if let Some(ref cc) = cfg.cert_config {
        let mode = cc.cert_mode.trim().to_ascii_lowercase();
        match mode.as_str() {
            "" | "none" => {}
            "file" | "manual" => {
                node.cert_mode_override = Some("file".to_owned());
                if !cc.cert_file.trim().is_empty() {
                    node.cert_file_override = Some(cc.cert_file.trim().to_owned());
                }
                if !cc.key_file.trim().is_empty() {
                    node.key_file_override = Some(cc.key_file.trim().to_owned());
                }
            }
            "content" => {
                if cc.cert_content.trim().is_empty() || cc.key_content.trim().is_empty() {
                    bail!("cert_mode is content but cert_content or key_content is empty");
                }
                node.cert_mode_override = Some("content".to_owned());
                node.panel_cert_pem = Some(cc.cert_content.clone());
                node.panel_key_pem = Some(cc.key_content.clone());
                if !cc.domain.trim().is_empty() {
                    node.cert_domain_override = Some(cc.domain.trim().to_owned());
                }
            }
            "http" => {
                let domain = if !cc.domain.trim().is_empty() {
                    cc.domain.trim().to_owned()
                } else {
                    cfg.server_name.trim().to_owned()
                };
                if domain.is_empty() {
                    bail!("cert_mode is http but domain is empty");
                }
                if cc.http_port != 0.0 {
                    let hp = cc.http_port as i64;
                    if !(1..=65535).contains(&hp) {
                        bail!("invalid http_port");
                    }
                    node.cert_http_port = Some(hp as u16);
                }
                node.cert_mode_override = Some("http".to_owned());
                node.cert_domain_override = Some(domain);
            }
            "dns" => {
                let domain = if !cc.domain.trim().is_empty() {
                    cc.domain.trim().to_owned()
                } else {
                    cfg.server_name.trim().to_owned()
                };
                if domain.is_empty() {
                    bail!("cert_mode is dns but domain is empty");
                }
                node.cert_mode_override = Some("dns".to_owned());
                node.cert_domain_override = Some(domain);
                if !cc.dns_provider.trim().is_empty() {
                    node.cert_dns_provider = Some(cc.dns_provider.trim().to_owned());
                }
                node.cert_dns_env = cc.dns_env.clone();
            }
            "self" => {
                node.cert_mode_override = Some("self".to_owned());
                if !cc.domain.trim().is_empty() {
                    node.cert_domain_override = Some(cc.domain.trim().to_owned());
                }
            }
            other => bail!("unsupported cert_mode '{}'", other),
        }
    }

    // Protocol-specific handling
    match server_type {
        ServerType::Vless => {
            node.flow = cfg.flow;
            if !cfg.decryption.trim().is_empty() && cfg.decryption.trim() != "none" {
                node.decryption = cfg.decryption.trim().to_owned();
            } else if !cfg.encryption.trim().is_empty() {
                let es = cfg.encryption_settings.unwrap_or_default();
                node.decryption = assemble_vless_pq_decryption(
                    &cfg.encryption,
                    &es.mode,
                    &es.ticket,
                    &es.server_padding,
                    &es.private_key,
                )?;
            } else {
                node.decryption = cfg.decryption;
            }
        }
        ServerType::Ss => {
            if cfg.cipher.trim().is_empty() {
                bail!("ss cipher is empty");
            }
            node.cipher = cfg.cipher.trim().to_owned();
            node.method = node.cipher.clone();
            node.password = cfg.server_key;
            node.single_port_mode = true;

            if !cfg.plugin.trim().is_empty() {
                let (mode, host, path) = parse_sip003_obfs(&cfg.plugin, &cfg.plugin_opts)?;
                node.ss_simple_obfs = mode;
                node.host = host;
                node.path = path;
            } else if !cfg.obfs.trim().is_empty() {
                node.ss_simple_obfs = parse_ss_simple_obfs(&cfg.obfs);
                if let Some(os) = cfg.obfs_settings {
                    node.host = os.host;
                    node.path = os.path;
                }
            }
            node.obfs = match node.ss_simple_obfs {
                SimpleObfsMode::None => String::new(),
                SimpleObfsMode::Http => "http".to_owned(),
                SimpleObfsMode::Tls => "tls".to_owned(),
            };
        }
        ServerType::Hysteria => {
            match cfg.obfs.trim() {
                "" | "none" | "plain" => node.obfs.clear(),
                "salamander" => {
                    if cfg.obfs_password.is_empty() {
                        bail!("obfs is salamander but obfs-password is empty");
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
        ServerType::Vmess | ServerType::Trojan | ServerType::Socks => {}
        ServerType::Ssr => unreachable!(),
    }

    let audit_rules = apply_uniproxy_routes(&mut node, &cfg.routes);
    let raw_users: Vec<RawUniProxyUser> = extract_uniproxy_users_list(users_bytes)?;
    let users: Vec<ProxyUser> = convert_uniproxy_users(server_type, raw_users);

    Ok(PanelData {
        node,
        users,
        audit_rules,
        white_list: Vec::new(),
        pull_interval_secs,
        push_interval_secs,
    })
}
