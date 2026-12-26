use serde::{Deserialize, Serialize};
use tracing::warn;

use super::raw::RawConf;

/// Cross-node Redis Pub/Sub (`soga_speed_{db}`) global user speed limiter configuration (v3.1.0).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisSpeedLimitConf {
    pub enable: bool,
    pub addr: String,
    pub password: String,
    pub db: i64,
    pub tls: bool,
    /// Quota synchronization broadcast interval in seconds (`<= 0` falls back to `5`).
    pub sync_interval: i64,
}

impl Default for RedisSpeedLimitConf {
    fn default() -> Self {
        Self {
            enable: false,
            addr: String::new(),
            password: String::new(),
            db: 0,
            tls: false,
            sync_interval: 5,
        }
    }
}

impl RedisSpeedLimitConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        let mut enable = raw.get_bool("redis_speed_limit_enable");
        let addr = raw.get("redis_speed_limit_addr").to_string();
        let password = raw.get("redis_speed_limit_password").to_string();
        let db = raw.get_i64("redis_speed_limit_db");
        let tls = raw.get_bool("redis_speed_limit_tls");
        let raw_interval = raw.get_i64("redis_speed_limit_sync_interval");
        let sync_interval = if raw_interval > 0 { raw_interval } else { 5 };

        if enable && addr.is_empty() {
            warn!("redis_speed_limit_addr is empty, global speed limit disabled");
            enable = false;
        }

        Self {
            enable,
            addr,
            password,
            db,
            tls,
            sync_interval,
        }
    }
}
