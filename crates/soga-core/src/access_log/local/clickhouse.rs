use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use http::{HeaderMap, HeaderValue};
use reqwest::Client;
use serde::Serialize;
use soga_common::http::{default_client, send_checked};
use soga_config::{AccessLogConf, normalize_clickhouse_url};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::warn;

use crate::access_log::AccessLogRecord;
use crate::access_log::sink::{AccessLogSink, SinkBoxFuture};

const CH_CHANNEL_CAPACITY: usize = 8_192; // 0x2000 in services bootstrap
const CH_FLUSH_INTERVAL: Duration = Duration::from_secs(1);
/// 60-second failure cooldown preventing DDL storms when ClickHouse is unreachable.
pub const CH_DDL_RETRY_COOLDOWN: Duration = Duration::from_secs(60);

enum ChWorkerCmd {
    Record(AccessLogRecord),
    Flush(oneshot::Sender<()>),
    Shutdown(oneshot::Sender<()>),
}

/// JSONEachRow payload matching column names and types (`..`).
#[derive(Debug, Serialize)]
struct ClickHouseJsonRow<'a> {
    time: i64,
    network: &'a str,
    node_id: i32,
    user_id: i64,
    user_ip: &'a str,
    host: &'a str,
    dest_ip: &'a str,
    dest_port: u16,
}

fn sanitize_sql_identifier(ident: &str, label: &str) -> Result<String> {
    let trimmed = ident.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        bail!("invalid ClickHouse {label} identifier '{ident}'");
    }
    Ok(trimmed.to_owned())
}

/// Builds the ClickHouse `CREATE DATABASE IF NOT EXISTS` and `MergeTree`
/// `CREATE TABLE IF NOT EXISTS` DDL statements using backtick quoting.
pub fn build_clickhouse_ddl(database: &str, table: &str) -> Result<(String, String)> {
    let db = sanitize_sql_identifier(database, "database")?;
    let tbl = sanitize_sql_identifier(table, "table")?;

    let create_db = format!("CREATE DATABASE IF NOT EXISTS `{db}`");
    let create_table = format!(
        "CREATE TABLE IF NOT EXISTS `{db}`.`{tbl}` (\n    \
            time DateTime,\n    \
            network LowCardinality(String),\n    \
            node_id Int32,\n    \
            user_id Int64,\n    \
            user_ip String,\n    \
            host String,\n    \
            dest_ip String,\n    \
            dest_port UInt16\n\
        ) ENGINE = MergeTree PARTITION BY toYYYYMMDD(time) ORDER BY (time, user_id)"
    );
    Ok((create_db, create_table))
}

/// Encodes a batch of [`AccessLogRecord`]s as a ClickHouse `INSERT INTOJSONEachRow` payload ().
pub fn encode_clickhouse_insert_payload(
    database: &str,
    table: &str,
    batch: &[AccessLogRecord],
) -> Result<Vec<u8>> {
    let db = sanitize_sql_identifier(database, "database")?;
    let tbl = sanitize_sql_identifier(table, "table")?;

    let mut payload = Vec::with_capacity(160 + batch.len() * 160);
    payload.extend_from_slice(
        format!(
            "INSERT INTO `{db}`.`{tbl}` (time, network, node_id, user_id, user_ip, host, dest_ip, dest_port) FORMAT JSONEachRow\n"
        )
        .as_bytes(),
    );
    for rec in batch {
        let row = ClickHouseJsonRow {
            time: rec.timestamp_unix,
            network: &rec.network,
            node_id: rec.node_id as i32,
            user_id: i64::from(rec.user_id),
            user_ip: &rec.user_ip,
            host: &rec.host,
            dest_ip: &rec.dest_ip,
            dest_port: rec.dest_port,
        };
        serde_json::to_writer(&mut payload, &row)?;
        payload.push(b'\n');
    }
    Ok(payload)
}

struct ClickHouseClientState {
    client: Client,
    endpoint_url: String,
    headers: HeaderMap,
    database: String,
    table: String,
    batch_size: usize,
    ddl_ready: bool,
    last_ddl_failure: Option<Instant>,
}

impl ClickHouseClientState {
    fn from_conf(conf: &AccessLogConf) -> Result<Self> {
        let normalized_url = if !conf.clickhouse_url.is_empty() {
            conf.clickhouse_url.clone()
        } else {
            normalize_clickhouse_url(&conf.clickhouse_url, conf.clickhouse_tls)
        };
        if normalized_url.is_empty() {
            bail!("access_log_clickhouse_addr is empty or invalid");
        }
        let endpoint_url = format!("{}/", normalized_url.trim_end_matches('/'));
        reqwest::Url::parse(&endpoint_url)
            .with_context(|| format!("invalid ClickHouse URL '{endpoint_url}'"))?;

        let database = sanitize_sql_identifier(&conf.clickhouse_database, "database")?;
        let table = sanitize_sql_identifier(&conf.clickhouse_table, "table")?;

        let mut headers = HeaderMap::new();
        if !conf.clickhouse_user.is_empty() {
            headers.insert(
                "X-ClickHouse-User",
                HeaderValue::from_str(&conf.clickhouse_user)
                    .context("invalid X-ClickHouse-User header")?,
            );
        }
        if !conf.clickhouse_password.is_empty() {
            headers.insert(
                "X-ClickHouse-Key",
                HeaderValue::from_str(&conf.clickhouse_password)
                    .context("invalid X-ClickHouse-Key header")?,
            );
        }

        let batch_size = conf.clickhouse_batch_size.max(1) as usize;

        Ok(Self {
            client: default_client().clone(),
            endpoint_url,
            headers,
            database,
            table,
            batch_size,
            ddl_ready: !conf.clickhouse_auto_create,
            last_ddl_failure: None,
        })
    }

    async fn post_sql_body(&self, body: Vec<u8>) -> Result<()> {
        let req = self
            .client
            .post(&self.endpoint_url)
            .headers(self.headers.clone())
            .body(body);
        let _ = send_checked(req).await?;
        Ok(())
    }

    async fn ensure_ddl(&mut self) -> bool {
        if self.ddl_ready {
            return true;
        }
        if let Some(last_fail) = self.last_ddl_failure
            && last_fail.elapsed() < CH_DDL_RETRY_COOLDOWN
        {
            return false;
        }

        let (create_db, create_table) = match build_clickhouse_ddl(&self.database, &self.table) {
            Ok(pair) => pair,
            Err(err) => {
                self.last_ddl_failure = Some(Instant::now());
                warn!("build clickhouse DDL failed: {err:#}");
                return false;
            }
        };

        if let Err(err) = self.post_sql_body(create_db.into_bytes()).await {
            self.last_ddl_failure = Some(Instant::now());
            // template at (xref)
            warn!("create clickhouse database {} failed: {err:#}", self.database);
            return false;
        }

        if let Err(err) = self.post_sql_body(create_table.into_bytes()).await {
            self.last_ddl_failure = Some(Instant::now());
            let table_ident = format!("`{}`.`{}`", self.database, self.table);
            // template at (xref)
            warn!("create clickhouse table {table_ident} failed: {err:#}");
            return false;
        }

        self.ddl_ready = true;
        self.last_ddl_failure = None;
        true
    }

    async fn flush_batch(&mut self, batch: &mut Vec<AccessLogRecord>) {
        if batch.is_empty() {
            return;
        }
        let records = std::mem::take(batch);
        if !self.ensure_ddl().await {
            warn!(
                "clickhouse DDL not ready, dropped {} access log records",
                records.len()
            );
            return;
        }

        match encode_clickhouse_insert_payload(&self.database, &self.table, &records) {
            Ok(body) => {
                if let Err(err) = self.post_sql_body(body).await {
                    // template at (xref)
                    warn!(
                        "write {} access log records to clickhouse failed: {err:#}",
                        records.len()
                    );
                }
            }
            Err(err) => {
                warn!(
                    "write {} access log records to clickhouse failed: {err:#}",
                    records.len()
                );
            }
        }
    }
}

/// ClickHouse `MergeTree` + `JSONEachRow` asynchronous batch access log sink ().
pub struct ClickHouseAccessLogSink {
    tx: mpsc::Sender<ChWorkerCmd>,
    dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
    worker: parking_lot::Mutex<Option<JoinHandle<()>>>,
}

impl ClickHouseAccessLogSink {
    pub fn validate_conf(conf: &AccessLogConf) -> Result<()> {
        let _ = ClickHouseClientState::from_conf(conf)?;
        Ok(())
    }

    pub async fn new(conf: &AccessLogConf) -> Result<Self> {
        let mut state = ClickHouseClientState::from_conf(conf)?;
        let batch_cap = state.batch_size;
        let (tx, mut rx) = mpsc::channel::<ChWorkerCmd>(CH_CHANNEL_CAPACITY);
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let dropped_worker = std::sync::Arc::clone(&dropped);

        let handle = tokio::spawn(async move {
            // Attempt startup auto-DDL immediately (`clickhouse_auto_create`)
            let _ = state.ensure_ddl().await;

            let mut buffer: Vec<AccessLogRecord> = Vec::with_capacity(batch_cap.min(4096));
            let mut ticker = tokio::time::interval(CH_FLUSH_INTERVAL);
            ticker.tick().await;

            loop {
                tokio::select! {
                    maybe_cmd = rx.recv() => {
                        let Some(cmd) = maybe_cmd else {
                            state.flush_batch(&mut buffer).await;
                            break;
                        };
                        match cmd {
                            ChWorkerCmd::Record(rec) => {
                                buffer.push(rec);
                                if buffer.len() >= state.batch_size {
                                    state.flush_batch(&mut buffer).await;
                                }
                            }
                            ChWorkerCmd::Flush(ack) => {
                                state.flush_batch(&mut buffer).await;
                                let _ = ack.send(());
                            }
                            ChWorkerCmd::Shutdown(ack) => {
                                state.flush_batch(&mut buffer).await;
                                let _ = ack.send(());
                                break;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        if !buffer.is_empty() {
                            state.flush_batch(&mut buffer).await;
                        }
                        let n_dropped = dropped_worker.swap(0, std::sync::atomic::Ordering::Relaxed);
                        if n_dropped > 0 {
                            // template at (xref)
                            warn!("access log queue full, dropped {n_dropped} records");
                        }
                    }
                }
            }
        });

        Ok(Self {
            tx,
            dropped,
            worker: parking_lot::Mutex::new(Some(handle)),
        })
    }
}

impl AccessLogSink for ClickHouseAccessLogSink {
    fn mode_name(&self) -> &'static str {
        "clickhouse"
    }

    fn enqueue(&self, record: AccessLogRecord) {
        if self.tx.try_send(ChWorkerCmd::Record(record)).is_err() {
            self.dropped
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn flush<'a>(&'a self) -> SinkBoxFuture<'a, ()> {
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            if self.tx.send(ChWorkerCmd::Flush(tx)).await.is_ok() {
                let _ = rx.await;
            }
        })
    }

    fn shutdown<'a>(&'a self) -> SinkBoxFuture<'a, ()> {
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            if self.tx.send(ChWorkerCmd::Shutdown(tx)).await.is_ok() {
                let _ = rx.await;
            }
            let handle = self.worker.lock().take();
            if let Some(h) = handle {
                let _ = h.await;
            }
        })
    }
}
