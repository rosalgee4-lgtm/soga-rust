use std::sync::Arc;

use anyhow::{Context, Result, bail};
use soga_config::AccessLogConf;
use tracing::warn;

pub mod clickhouse;
pub mod file;

use crate::access_log::sink::AccessLogSink;
pub use clickhouse::ClickHouseAccessLogSink;
pub use file::FileAccessLogSink;

/// Strictly validates `conf` for transactional `SIGUSR1` hot-reload preflight checks (`Services::reload`).
pub fn validate_local_sink_conf(conf: &AccessLogConf) -> Result<()> {
    if !conf.enable {
        return Ok(());
    }
    if conf.mode.eq_ignore_ascii_case("clickhouse") {
        if conf.clickhouse_url.trim().is_empty() {
            bail!("access_log_clickhouse_addr is empty or invalid");
        }
        ClickHouseAccessLogSink::validate_conf(conf)
    } else {
        let dir = conf.dir.trim();
        if dir.is_empty() {
            bail!("access_log_dir is empty or invalid");
        }
        std::fs::create_dir_all(dir)
            .with_context(|| format!("failed to create access_log_dir '{dir}'"))
    }
}

/// Builds the configured local access log sink (`"local"` hourly rotating file or `"clickhouse"` HTTP batcher),
/// returning `Ok(None)` when disabled, misconfigured, or writer startup fails (`..`, `..`).
pub async fn build_local_sink(conf: &AccessLogConf) -> Result<Option<Arc<dyn AccessLogSink>>> {
    if !conf.enable {
        return Ok(None);
    }

    if conf.mode.eq_ignore_ascii_case("clickhouse") {
        if conf.clickhouse_url.is_empty() {
            // templates at (xref) + 
            warn!("{} is empty or invalid, access log disabled", "access_log_clickhouse_addr");
            return Ok(None);
        }
        match ClickHouseAccessLogSink::new(conf).await {
            Ok(sink) => Ok(Some(Arc::new(sink))),
            Err(err) => {
                // template at (xref)
                warn!("start clickhouse access log writer failed: {err}");
                Ok(None)
            }
        }
    } else {
        if conf.dir.is_empty() {
            // templates at (xref) + 
            warn!("{} is empty or invalid, access log disabled", "access_log_dir");
            return Ok(None);
        }
        match FileAccessLogSink::new(&conf.dir, conf.retention_hours) {
            Ok(sink) => Ok(Some(Arc::new(sink))),
            Err(err) => {
                // template at (xref)
                warn!("start access log writer failed: {err}");
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_empty_fields_disable_local_sink_without_error() {
        let mut conf = AccessLogConf {
            enable: true,
            mode: "local".to_owned(),
            dir: String::new(),
            ..AccessLogConf::default()
        };
        assert!(build_local_sink(&conf).await.unwrap().is_none());

        conf.mode = "clickhouse".to_owned();
        conf.clickhouse_url = String::new();
        assert!(build_local_sink(&conf).await.unwrap().is_none());
    }
}
