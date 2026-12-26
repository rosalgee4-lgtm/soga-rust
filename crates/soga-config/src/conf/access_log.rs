use serde::{Deserialize, Serialize};
use tracing::warn;
use url::Url;

use super::log::normalize_log_dir;
use super::raw::RawConf;

/// Proxy connection access log configuration (`local` hourly file or `clickhouse` HTTP/HTTPS batch sink).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessLogConf {
    pub enable: bool,
    /// `"local"` or `"clickhouse"` (unknown values log WARN when enabled and fall back to `"local"`).
    pub mode: String,
    /// Local hourly access log directory (`"false"` -> `""`, trailing `'/'` stripped).
    pub dir: String,
    /// Local access log retention hours, default `72`.
    pub retention_hours: i64,
    /// Normalized ClickHouse base URL (`http://{host}:{port}` or `https://{host}:{port}`), or `""` if unset/invalid.
    pub clickhouse_url: String,
    pub clickhouse_tls: bool,
    /// ClickHouse database name (`""` or `"false"` falls back to `"default"`).
    pub clickhouse_database: String,
    /// ClickHouse table name (`""` or `"false"` falls back to `"access_log"`).
    pub clickhouse_table: String,
    /// ClickHouse username (`"false"` -> `""`, default `"default"`).
    pub clickhouse_user: String,
    /// ClickHouse password (`"false"` -> `""`).
    pub clickhouse_password: String,
    /// ClickHouse batch row threshold (`<= 0` falls back to `1000`).
    pub clickhouse_batch_size: i64,
    pub clickhouse_auto_create: bool,
}

impl Default for AccessLogConf {
    fn default() -> Self {
        Self {
            enable: false,
            mode: "local".to_string(),
            dir: "/etc/soga/access_log".to_string(),
            retention_hours: 72,
            clickhouse_url: String::new(),
            clickhouse_tls: false,
            clickhouse_database: "default".to_string(),
            clickhouse_table: "access_log".to_string(),
            clickhouse_user: "default".to_string(),
            clickhouse_password: String::new(),
            clickhouse_batch_size: 1000,
            clickhouse_auto_create: true,
        }
    }
}

/// Normalize `access_log_clickhouse_addr` and `access_log_clickhouse_tls` into a canonical
/// `http(s)://host:port` or `http(s)://[ipv6]:port` URL ( lines 4695..5345).
pub fn normalize_clickhouse_url(raw_addr: &str, tls: bool) -> String {
    if raw_addr == "false" {
        return String::new();
    }
    let mut s = raw_addr.trim().trim_end_matches('/');
    if s.is_empty() {
        return String::new();
    }

    let force_https = if let Some(rest) = s.strip_prefix("https://") {
        if rest.is_empty() {
            return String::new();
        }
        s = rest;
        true
    } else if let Some(rest) = s.strip_prefix("http://") {
        if rest.is_empty() {
            return String::new();
        }
        s = rest;
        tls
    } else {
        tls
    };

    let (scheme, default_port) = if force_https {
        ("https", "8443")
    } else {
        ("http", "8123")
    };

    let (host, port_str) = if let Some(after_open) = s.strip_prefix('[') {
        if let Some((ipv6_host, port_part)) = after_open.split_once("]:") {
            if port_part.is_empty() || port_part.parse::<u16>().is_err() {
                return String::new();
            }
            (ipv6_host, port_part)
        } else {
            let stripped = s.trim_start_matches('[').trim_end_matches(']');
            (stripped, default_port)
        }
    } else if let Some((left, right)) = s.split_once(':') {
        if right.contains(':') {
            // Unbracketed IPv6 literal without explicit port (e.g. "::1" or "2001:db8::1").
            (s, default_port)
        } else {
            if right.is_empty() || right.parse::<u16>().is_err() {
                return String::new();
            }
            (left, right)
        }
    } else {
        (s, default_port)
    };

    if host.contains(':') {
        format!("{scheme}://[{host}]:{port_str}")
    } else {
        format!("{scheme}://{host}:{port_str}")
    }
}

impl AccessLogConf {
    pub fn from_raw(raw: &RawConf) -> Self {
        let enable = raw.get_bool("access_log_enable");
        let raw_mode = raw.get("access_log_mode").to_ascii_lowercase();
        let mode = match raw_mode.as_str() {
            "clickhouse" => "clickhouse".to_string(),
            "local" | "false" => "local".to_string(),
            other => {
                if enable {
                    warn!("unknown access_log_mode {other}, use local");
                }
                "local".to_string()
            }
        };

        let dir = normalize_log_dir(raw.get("access_log_dir"));
        let clickhouse_tls = raw.get_bool("access_log_clickhouse_tls");
        let retention_hours = raw.get_i64("access_log_retention_hours");
        let clickhouse_url =
            normalize_clickhouse_url(raw.get("access_log_clickhouse_addr"), clickhouse_tls);

        let raw_db = raw.get("access_log_clickhouse_database");
        let clickhouse_database = if raw_db.is_empty() || raw_db == "false" {
            "default".to_string()
        } else {
            raw_db.to_string()
        };

        let raw_table = raw.get("access_log_clickhouse_table");
        let clickhouse_table = if raw_table.is_empty() || raw_table == "false" {
            "access_log".to_string()
        } else {
            raw_table.to_string()
        };

        let raw_user = raw.get("access_log_clickhouse_user");
        let clickhouse_user = if raw_user == "false" {
            String::new()
        } else {
            raw_user.to_string()
        };

        let raw_password = raw.get("access_log_clickhouse_password");
        let clickhouse_password = if raw_password == "false" {
            String::new()
        } else {
            raw_password.to_string()
        };

        let parsed_batch = raw.get_i64("access_log_clickhouse_batch_size");
        let clickhouse_batch_size = if parsed_batch > 0 { parsed_batch } else { 1000 };
        let clickhouse_auto_create = raw.get_bool("access_log_clickhouse_auto_create");

        if enable && mode == "clickhouse" && retention_hours > 0 {
            warn!(
                "access_log_retention_hours does not work in clickhouse mode, please clean the access log table by yourself (e.g. ALTER TABLE ... MODIFY TTL)"
            );
        }

        Self {
            enable,
            mode,
            dir,
            retention_hours,
            clickhouse_url,
            clickhouse_tls,
            clickhouse_database,
            clickhouse_table,
            clickhouse_user,
            clickhouse_password,
            clickhouse_batch_size,
            clickhouse_auto_create,
        }
    }

    /// Parse `clickhouse_url` into a validated [`url::Url`] when non-empty.
    pub fn parsed_clickhouse_url(&self) -> Option<Url> {
        if self.clickhouse_url.is_empty() {
            None
        } else {
            Url::parse(&self.clickhouse_url).ok()
        }
    }
}
