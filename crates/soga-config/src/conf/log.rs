use serde::{Deserialize, Serialize};

use super::raw::RawConf;

/// Main runtime logger configuration (`log_level`, `log_file_dir`, `log_file_retention_days`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogConf {
    /// Lowercased log level string (`"error"`, `"warn"`, `"info"`, `"debug"`), default `"info"`.
    pub log_level: String,
    /// Rolling daily log directory (`""` when disabled via `"false"`), trailing `'/'` stripped.
    pub log_file_dir: String,
    /// Retention period in days for `soga-YYYY-MM-DD.log` (`<= 0` disables cleanup), default `7`.
    pub log_file_retention_days: i64,
}

impl Default for LogConf {
    fn default() -> Self {
        Self {
            log_level: "info".to_string(),
            log_file_dir: "/etc/soga".to_string(),
            log_file_retention_days: 7,
        }
    }
}

/// Normalize a log directory setting (`conf/log.rs:18`):
/// `"false"` disables file logging (`""`); otherwise strips all trailing `'/'` characters.
pub fn normalize_log_dir(raw_dir: &str) -> String {
    if raw_dir == "false" {
        return String::new();
    }
    raw_dir.trim_end_matches('/').to_string()
}

impl LogConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        let log_level = raw.get("log_level").to_ascii_lowercase();
        let log_file_dir = normalize_log_dir(raw.get("log_file_dir"));
        let log_file_retention_days = raw.get_i64("log_file_retention_days");
        Self {
            log_level,
            log_file_dir,
            log_file_retention_days,
        }
    }
}
