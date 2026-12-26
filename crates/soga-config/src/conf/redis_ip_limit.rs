use serde::{Deserialize, Serialize};
use tracing::warn;

use super::raw::RawConf;

/// Cross-node Redis 8.0+ (`HSETEX`) global online device/IP limiter configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisIpLimitConf {
    pub enable: bool,
    pub addr: String,
    pub password: String,
    pub db: i64,
    pub tls: bool,
    /// Online IP key expiry in seconds (`<= 0` falls back to `60`).
    pub expiry: i64,
}

impl Default for RedisIpLimitConf {
    fn default() -> Self {
        Self {
            enable: false,
            addr: String::new(),
            password: String::new(),
            db: 0,
            tls: false,
            expiry: 60,
        }
    }
}

impl RedisIpLimitConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        let mut enable = raw.get_bool("redis_ip_limit_enable");
        let addr = raw.get("redis_ip_limit_addr").to_string();
        let password = raw.get("redis_ip_limit_password").to_string();
        let db = raw.get_i64("redis_ip_limit_db");
        let tls = raw.get_bool("redis_ip_limit_tls");
        let raw_expiry = raw.get_i64("redis_ip_limit_expiry");
        let expiry = if raw_expiry > 0 { raw_expiry } else { 60 };

        if enable && addr.is_empty() {
            warn!("redis_ip_limit_addr is empty, global ip limit disabled");
            enable = false;
        }

        Self {
            enable,
            addr,
            password,
            db,
            tls,
            expiry,
        }
    }
}
