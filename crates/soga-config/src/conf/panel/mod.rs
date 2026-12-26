pub mod node;

use std::fmt;
use std::str::FromStr;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::conf::raw::RawConf;
pub use node::{NodeSpec, ServerType, parse_nodes_spec};

/// Supported upstream control panel types ( lines 5667..5760).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PanelType {
    #[default]
    #[serde(rename = "sspanel-uim")]
    SspanelUim = 0,
    #[serde(rename = "v2board")]
    V2board = 1,
    #[serde(rename = "xiaov2board")]
    Xiaov2board = 2,
    #[serde(rename = "xboard")]
    Xboard = 3,
    #[serde(rename = "whmcs")]
    Whmcs = 4,
    #[serde(rename = "proxypanel")]
    Proxypanel = 5,
    #[serde(rename = "dj")]
    Dj = 6,
    #[serde(rename = "ppanel")]
    Ppanel = 7,
    #[serde(rename = "v2raysocks")]
    V2raysocks = 8,
    #[serde(rename = "soga-v1")]
    SogaV1 = 9,
}

impl PanelType {
    pub fn from_config_str(s: &str) -> Result<Self> {
        let lower = s.trim().to_ascii_lowercase();
        match lower.as_str() {
            "sspanel-uim" => Ok(Self::SspanelUim),
            "v2board" => Ok(Self::V2board),
            "xiaov2board" => Ok(Self::Xiaov2board),
            "xboard" => Ok(Self::Xboard),
            "whmcs" => Ok(Self::Whmcs),
            "proxypanel" => Ok(Self::Proxypanel),
            "dj" => Ok(Self::Dj),
            "ppanel" => Ok(Self::Ppanel),
            "v2raysocks" => Ok(Self::V2raysocks),
            "soga-v1" => Ok(Self::SogaV1),
            _ => bail!("unknown panel type '{}'", lower),
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::SspanelUim => "sspanel-uim",
            Self::V2board => "v2board",
            Self::Xiaov2board => "xiaov2board",
            Self::Xboard => "xboard",
            Self::Whmcs => "whmcs",
            Self::Proxypanel => "proxypanel",
            Self::Dj => "dj",
            Self::Ppanel => "ppanel",
            Self::V2raysocks => "v2raysocks",
            Self::SogaV1 => "soga-v1",
        }
    }
}

impl fmt::Display for PanelType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PanelType {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_config_str(s)
    }
}

/// Panel communication backend mode (`webapi` HTTP or direct MySQL `db`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiType {
    #[default]
    Webapi = 0,
    Db = 1,
}

/// Alias matching `docs/01-bin-common-config.md` terminology.
pub type ApiMode = ApiType;

impl ApiType {
    pub fn from_config_str(s: &str) -> Result<Self> {
        let lower = s.trim().to_ascii_lowercase();
        match lower.as_str() {
            "webapi" => Ok(Self::Webapi),
            "db" => Ok(Self::Db),
            _ => bail!("unknown api '{}', expected webapi or db", lower),
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Webapi => "webapi",
            Self::Db => "db",
        }
    }
}

impl fmt::Display for ApiType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ApiType {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_config_str(s)
    }
}

/// Static node settings used when `type=whmcs`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WhmcsConf {
    pub port: i64,
    pub rate: f64,
    pub net: String,
    pub tls: bool,
    pub alter_id: i64,
    pub ws_path: String,
    pub service_name: String,
    pub password: String,
    pub method: String,
    pub protocol: String,
    pub obfs: String,
}

impl Default for WhmcsConf {
    fn default() -> Self {
        Self {
            port: 80,
            rate: 1.0,
            net: "tcp".to_string(),
            tls: false,
            alter_id: 2,
            ws_path: "/".to_string(),
            service_name: String::new(),
            password: String::new(),
            method: String::new(),
            protocol: String::new(),
            obfs: String::new(),
        }
    }
}

impl WhmcsConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        Self {
            port: raw.get_i64("whmcs_port"),
            rate: raw.get_f64_opt("whmcs_rate").unwrap_or(0.0),
            net: raw.get("whmcs_net").to_string(),
            tls: raw.get_bool("whmcs_tls"),
            alter_id: raw.get_i64("whmcs_alter_id"),
            ws_path: raw.get("whmcs_ws_path").to_string(),
            service_name: raw.get("whmcs_service_name").to_string(),
            password: raw.get("whmcs_password").to_string(),
            method: raw.get("whmcs_method").to_string(),
            protocol: raw.get("whmcs_protocol").to_string(),
            obfs: raw.get("whmcs_obfs").to_string(),
        }
    }
}

/// Business panel connection, MySQL pool, sync intervals, and node topology settings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PanelConf {
    pub panel_type: PanelType,
    pub sub_type: String,
    pub api: ApiType,
    /// Trailing `'/'` is automatically appended when non-empty.
    pub webapi_url: String,
    pub webapi_key: String,
    pub db_host: String,
    pub db_port: i64,
    pub db_name: String,
    pub db_user: String,
    pub db_password: String,
    pub db_max_idle_time: i64,
    pub db_max_idle_conn: i64,
    pub db_max_conn: i64,
    /// Pull interval in seconds (`<= 0` falls back to `60`).
    pub check_interval: i64,
    /// Submit interval in seconds (`<= 0` falls back to `60`).
    pub submit_interval: i64,
    /// Random jitter half-range in seconds (`< 0` falls back to `10`; `0` disables jitter).
    pub random_interval_range: i64,
    pub submit_real_ip: bool,
    /// Minimum traffic threshold in KB to submit alive IPs (`< 0.0` clamped to `0.0`).
    pub submit_alive_ip_min_traffic: f64,
    /// Minimum traffic threshold in KB to submit user traffic (`< 0.0` clamped to `0.0`).
    pub submit_traffic_min_traffic: f64,
    pub whmcs: WhmcsConf,
    pub nodes: Vec<NodeSpec>,
}

fn normalize_webapi_url_slash(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if let Some(q_idx) = raw.find(['?', '#']) {
        let (path_part, suffix) = raw.split_at(q_idx);
        if path_part.ends_with('/') {
            raw.to_string()
        } else {
            format!("{path_part}/{suffix}")
        }
    } else if raw.ends_with('/') {
        raw.to_string()
    } else {
        format!("{raw}/")
    }
}

impl PanelConf {
    pub fn from_raw(raw: &RawConf) -> Result<(Self, WhmcsConf, Vec<NodeSpec>)> {
        let webapi_url = normalize_webapi_url_slash(raw.get("webapi_url"));

        let raw_random = raw.get_i64("random_interval_range");
        let random_interval_range = if raw_random >= 0 { raw_random } else { 10 };

        let panel_type = PanelType::from_config_str(raw.get("type"))?;
        let sub_type = raw.get("sub_type").to_ascii_lowercase();
        let api = ApiType::from_config_str(raw.get("api"))?;

        let webapi_key = raw.get("webapi_key").to_string();
        let db_host = raw.get("db_host").to_string();
        let db_port = raw.get_i64("db_port");
        let db_name = raw.get("db_name").to_string();
        let db_user = raw.get("db_user").to_string();
        let db_password = raw.get("db_password").to_string();
        let db_max_idle_time = raw.get_i64("db_max_idle_time");
        let db_max_idle_conn = raw.get_i64("db_max_idle_conn");
        let db_max_conn = raw.get_i64("db_max_conn");

        let raw_check = raw.get_i64("check_interval");
        let check_interval = if raw_check > 0 { raw_check } else { 60 };

        let raw_submit = raw.get_i64("submit_interval");
        let submit_interval = if raw_submit > 0 { raw_submit } else { 60 };

        let submit_real_ip = raw.get_bool("submit_real_ip");
        let submit_alive_ip_min_traffic = raw
            .get_f64_opt("submit_alive_ip_min_traffic")
            .unwrap_or(0.0)
            .max(0.0);
        let submit_traffic_min_traffic = raw
            .get_f64_opt("submit_traffic_min_traffic")
            .unwrap_or(0.0)
            .max(0.0);

        let whmcs = WhmcsConf::from_raw(raw);
        let nodes = node::parse_nodes_from_raw(raw)?;

        let conf = Self {
            panel_type,
            sub_type,
            api,
            webapi_url,
            webapi_key,
            db_host,
            db_port,
            db_name,
            db_user,
            db_password,
            db_max_idle_time,
            db_max_idle_conn,
            db_max_conn,
            check_interval,
            submit_interval,
            random_interval_range,
            submit_real_ip,
            submit_alive_ip_min_traffic,
            submit_traffic_min_traffic,
            whmcs: whmcs.clone(),
            nodes: nodes.clone(),
        };

        Ok((conf, whmcs, nodes))
    }
}
