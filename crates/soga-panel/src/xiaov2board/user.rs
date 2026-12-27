use std::collections::HashMap;

use anyhow::{Result, bail};
use serde::Deserialize;
use serde_json::Value;
use soga_config::ServerType;
use soga_proxy::{TlsMode, TransportKind};

use crate::serde_util::{
    RawUniProxyUser, assemble_vless_pq_decryption, convert_uniproxy_users, de_dns_env, de_f64,
    de_lines_vec, de_opt_f64, de_opt_str, de_str, de_string_vec, extract_uniproxy_users_list,
    parse_comma_list, parse_sip003_obfs, parse_ss_simple_obfs,
};
use crate::xboard::user::{
    UniBaseConfig, UniEncryptionSettings, UniNetworkSettings, UniObfsSettings, UniRouteRule,
    apply_network_settings, apply_uniproxy_routes,
};
use crate::{PanelData, PanelNodeConfig, SimpleObfsMode, mbps_to_bps};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct XiaoTlsSettings {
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
    #[serde(deserialize_with = "de_str")]
    pub cert_mode: String,
    #[serde(alias = "certFile", alias = "cert_path", deserialize_with = "de_str")]
    pub cert_file: String,
    #[serde(alias = "keyFile", alias = "key_path", deserialize_with = "de_str")]
    pub key_file: String,
    #[serde(deserialize_with = "de_str")]
    pub tls_cert: String,
    #[serde(deserialize_with = "de_str")]
    pub tls_key: String,
    #[serde(alias = "provider", deserialize_with = "de_str")]
    pub dns_provider: String,
    #[serde(deserialize_with = "de_dns_env")]
    pub dns_env: HashMap<String, String>,
    pub ech: Option<Value>,
    #[serde(deserialize_with = "de_str")]
    pub ech_key: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct XiaoNodeConfig {
    #[serde(deserialize_with = "de_opt_str")]
    pub message: Option<String>,
    #[serde(deserialize_with = "de_str")]
    pub protocol: String,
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
    pub tls_settings: Option<XiaoTlsSettings>,
    pub ech: Option<Value>,
    #[serde(deserialize_with = "de_str")]
    pub ech_key: String,
    #[serde(deserialize_with = "de_str")]
    pub cipher: String,
    #[serde(deserialize_with = "de_str")]
    pub server_key: String,
    #[serde(deserialize_with = "de_str")]
    pub plugin: String,
    #[serde(deserialize_with = "de_str")]
    pub plugin_opts: String,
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
    pub base_config: Option<UniBaseConfig>,
    pub routes: Vec<UniRouteRule>,
}

fn extract_xiao_ech_key(ech_val: Option<&Value>, ech_key: &str) -> Result<Option<String>> {
    let Some(val) = ech_val else {
        if !ech_key.trim().is_empty() {
            return Ok(Some(ech_key.trim().to_owned()));
        }
        return Ok(None);
    };

    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.eq_ignore_ascii_case("custom") {
                if ech_key.trim().is_empty() {
                    bail!("ech is custom but ech_key is empty");
                }
                Ok(Some(ech_key.trim().to_owned()))
            } else {
                Ok(None)
            }
        }
        Value::Object(map) => {
            let enabled = map
                .get("enabled")
                .or_else(|| map.get("enable"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !enabled {
                return Ok(None);
            }
            let key = map
                .get("key")
                .or_else(|| map.get("keys"))
                .and_then(Value::as_str)
                .unwrap_or(ech_key)
                .trim();
            if key.is_empty() {
                bail!("ech is custom but ech_key is empty");
            }
            Ok(Some(key.to_owned()))
        }
        _ => Ok(None),
    }
}

pub fn parse_config_and_users(
    server_type: ServerType,
    is_v2node: bool,
    config_bytes: &[u8],
    users_bytes: &[u8],
) -> Result<PanelData> {
    if matches!(
        server_type,
        ServerType::Ssr | ServerType::Mieru | ServerType::Socks
    ) {
        bail!("xiaov2board does not support {}", server_type);
    }

    let cfg: XiaoNodeConfig = serde_json::from_slice(config_bytes)?;

    // In `sub_type=v2node` mode, cross-check top-level `protocol` field.
    if is_v2node && !cfg.protocol.trim().is_empty() {
        let matched = ServerType::from_loose_str(&cfg.protocol)
            .map(|parsed| parsed == server_type)
            .unwrap_or(false);
        if !matched {
            bail!(
                "v2node protocol '{}' does not match server_type {}",
                cfg.protocol.trim(),
                server_type
            );
        }
    }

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

    let tls_val = cfg.tls.map(|v| v as i64);
    match server_type {
        ServerType::Hysteria => node.tls_mode = TlsMode::Tls,
        ServerType::Ss => node.tls_mode = TlsMode::None,
        ServerType::Trojan | ServerType::Anytls => match tls_val {
            Some(0) => node.tls_mode = TlsMode::None,
            Some(2) => node.tls_mode = TlsMode::Reality,
            _ => node.tls_mode = TlsMode::Tls,
        },
        ServerType::Vmess | ServerType::Vless => match tls_val {
            Some(1) => node.tls_mode = TlsMode::Tls,
            Some(2) => node.tls_mode = TlsMode::Reality,
            _ => node.tls_mode = TlsMode::None,
        },
        ServerType::Ssr | ServerType::Mieru | ServerType::Socks => unreachable!(),
    }

    if !cfg.server_name.trim().is_empty() {
        node.server_names = parse_comma_list(&cfg.server_name);
    }

    // Top-level ECH check
    if matches!(node.tls_mode, TlsMode::Tls | TlsMode::Reality)
        && let Some(ech_k) = extract_xiao_ech_key(cfg.ech.as_ref(), &cfg.ech_key)?
    {
        node.ech_key = ech_k;
    }

    // `tls_settings` (`cert_mode`: `remote`, `self`, `dns`, `http`, REALITY, nested ECH)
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

        if node.ech_key.is_empty()
            && matches!(node.tls_mode, TlsMode::Tls | TlsMode::Reality)
            && let Some(ech_k) = extract_xiao_ech_key(ts.ech.as_ref(), &ts.ech_key)?
        {
            node.ech_key = ech_k;
        }

        let cert_mode = ts.cert_mode.trim().to_ascii_lowercase();
        let eff_sni = if !ts.server_name.trim().is_empty() {
            ts.server_name.trim().to_owned()
        } else {
            cfg.server_name.trim().to_owned()
        };

        match cert_mode.as_str() {
            "remote" => {
                if ts.tls_cert.trim().is_empty() || ts.tls_key.trim().is_empty() {
                    bail!("cert_mode is remote but tls_cert or tls_key is empty");
                }
                node.cert_mode_override = Some("content".to_owned());
                node.panel_cert_pem = Some(ts.tls_cert.clone());
                node.panel_key_pem = Some(ts.tls_key.clone());
                if !eff_sni.is_empty() {
                    node.cert_domain_override = Some(eff_sni);
                }
            }
            "file" | "manual" => {
                let cf = ts.cert_file.trim();
                let kf = ts.key_file.trim();
                if !cf.is_empty() || !kf.is_empty() {
                    node.cert_mode_override = Some("file".to_owned());
                    if !cf.is_empty() {
                        node.cert_file_override = Some(cf.to_owned());
                    }
                    if !kf.is_empty() {
                        node.key_file_override = Some(kf.to_owned());
                    }
                }
            }
            "self" => {
                node.cert_mode_override = Some("self".to_owned());
                if !eff_sni.is_empty() {
                    node.cert_domain_override = Some(eff_sni);
                }
            }
            "http" | "dns" => {
                if eff_sni.is_empty() {
                    bail!("cert_mode is {} but server_name is empty", cert_mode);
                }
                node.cert_mode_override = Some(cert_mode.clone());
                node.cert_domain_override = Some(eff_sni);
                if cert_mode == "dns" {
                    if !ts.dns_provider.trim().is_empty() {
                        node.cert_dns_provider = Some(ts.dns_provider.trim().to_owned());
                    }
                    node.cert_dns_env = ts.dns_env.clone();
                }
            }
            // `"none"`, `""`, and any other unlisted `cert_mode` fall back to local `soga.conf`.
            _ => {}
        }
    }

    match server_type {
        ServerType::Vless => {
            node.flow = cfg.flow;
            if !cfg.encryption.trim().is_empty() {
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
        ServerType::Vmess | ServerType::Trojan => {}
        ServerType::Ssr | ServerType::Mieru | ServerType::Socks => unreachable!(),
    }

    let audit_rules = apply_uniproxy_routes(&mut node, &cfg.routes);
    let raw_users: Vec<RawUniProxyUser> = extract_uniproxy_users_list(users_bytes)?;
    let users = convert_uniproxy_users(server_type, raw_users);

    Ok(PanelData {
        node,
        users,
        audit_rules,
        white_list: Vec::new(),
        pull_interval_secs,
        push_interval_secs,
    })
}
