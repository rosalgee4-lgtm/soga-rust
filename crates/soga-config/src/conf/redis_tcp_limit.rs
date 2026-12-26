use serde::{Deserialize, Serialize};
use tracing::warn;

use super::raw::RawConf;

/// Cross-node Redis global concurrent TCP connection limiter configuration (v3.1.0).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisTcpLimitConf {
    pub enable: bool,
    pub addr: String,
    pub password: String,
    pub db: i64,
    pub tls: bool,
}

impl RedisTcpLimitConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        let mut enable = raw.get_bool("redis_tcp_limit_enable");
        let addr = raw.get("redis_tcp_limit_addr").to_string();
        let password = raw.get("redis_tcp_limit_password").to_string();
        let db = raw.get_i64("redis_tcp_limit_db");
        let tls = raw.get_bool("redis_tcp_limit_tls");

        if enable && addr.is_empty() {
            warn!("redis_tcp_limit_addr is empty, global tcp limit disabled");
            enable = false;
        }

        Self {
            enable,
            addr,
            password,
            db,
            tls,
        }
    }
}
