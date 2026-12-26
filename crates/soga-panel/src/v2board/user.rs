use anyhow::{Result, bail};
use serde::Deserialize;
use soga_config::ServerType;
use soga_proxy::TlsMode;

use crate::serde_util::{
    RawUniProxyUser, convert_uniproxy_users, de_f64, de_opt_f64, de_opt_str, de_str,
    extract_uniproxy_users_list, parse_comma_list, parse_ss_simple_obfs,
};
use crate::xboard::user::{
    UniBaseConfig, UniNetworkSettings, UniObfsSettings, UniRouteRule, XboardTlsSettings,
    apply_network_settings, apply_uniproxy_routes,
};
use crate::{PanelData, PanelNodeConfig, SimpleObfsMode};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct V2boardNodeConfig {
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
    pub server_name: String,
    pub tls_settings: Option<XboardTlsSettings>,
    #[serde(deserialize_with = "de_str")]
    pub cipher: String,
    #[serde(deserialize_with = "de_str")]
    pub server_key: String,
    #[serde(deserialize_with = "de_str")]
    pub obfs: String,
    pub obfs_settings: Option<UniObfsSettings>,
    pub base_config: Option<UniBaseConfig>,
    pub routes: Vec<UniRouteRule>,
}

pub fn parse_config_and_users(
    server_type: ServerType,
    config_bytes: &[u8],
    users_bytes: &[u8],
) -> Result<PanelData> {
    if !matches!(
        server_type,
        ServerType::Vmess | ServerType::Trojan | ServerType::Ss
    ) {
        bail!("v2board does not support {}", server_type);
    }

    let cfg: V2boardNodeConfig = serde_json::from_slice(config_bytes)?;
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

    if matches!(server_type, ServerType::Vmess | ServerType::Trojan) {
        apply_network_settings(&mut node, &cfg.network, cfg.network_settings.as_ref())?;
    }

    let tls_val = cfg.tls.map(|v| v as i64);
    match server_type {
        ServerType::Vmess => match tls_val {
            Some(1) => node.tls_mode = TlsMode::Tls,
            Some(2) => node.tls_mode = TlsMode::Reality,
            _ => node.tls_mode = TlsMode::None,
        },
        ServerType::Trojan => match tls_val {
            Some(0) => node.tls_mode = TlsMode::None,
            Some(2) => node.tls_mode = TlsMode::Reality,
            _ => node.tls_mode = TlsMode::Tls,
        },
        ServerType::Ss => {
            node.tls_mode = TlsMode::None;
            if cfg.cipher.trim().is_empty() {
                bail!("ss cipher is empty");
            }
            node.cipher = cfg.cipher.trim().to_owned();
            node.method = node.cipher.clone();
            node.password = cfg.server_key;
            node.single_port_mode = true;
            node.ss_simple_obfs = parse_ss_simple_obfs(&cfg.obfs);
            node.obfs = match node.ss_simple_obfs {
                SimpleObfsMode::None => String::new(),
                SimpleObfsMode::Http => "http".to_owned(),
                SimpleObfsMode::Tls => "tls".to_owned(),
            };
            if let Some(os) = cfg.obfs_settings {
                node.host = os.host;
                node.path = os.path;
            }
        }
        _ => unreachable!(),
    }

    if !cfg.server_name.trim().is_empty() {
        node.server_names = parse_comma_list(&cfg.server_name);
    }

    if let Some(ref ts) = cfg.tls_settings
        && node.tls_mode == TlsMode::Reality
    {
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
