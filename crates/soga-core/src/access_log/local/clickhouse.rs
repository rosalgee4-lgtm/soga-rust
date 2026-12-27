use std::collections::VecDeque;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use http::{HeaderMap, HeaderValue};
use reqwest::Client;
use serde::Serialize;
use soga_common::http::default_client;
use soga_config::{AccessLogConf, normalize_clickhouse_url};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::warn;

use crate::access_log::AccessLogRecord;
use crate::access_log::sink::{AccessLogSink, SinkBoxFuture};

const CH_CHANNEL_CAPACITY: usize = 8_192;
const CH_FLUSH_INTERVAL: Duration = Duration::from_secs(1);
/// 60-second failure cooldown preventing DDL storms when ClickHouse is unreachable.
pub const CH_DDL_RETRY_COOLDOWN: Duration = Duration::from_secs(60);
/// Bounded retry queue capacity (`10,000` records) for failed ClickHouse access-log batches.
pub const CH_RETRY_QUEUE_CAP: usize = 10_000;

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
    retry_queue: VecDeque<AccessLogRecord>,
    retry_queue_cap: usize,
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
            retry_queue: VecDeque::new(),
            retry_queue_cap: CH_RETRY_QUEUE_CAP,
        })
    }

    async fn post_sql_body(&self, body: Vec<u8>) -> std::result::Result<(), (anyhow::Error, bool)> {
        let resp = self
            .client
            .post(&self.endpoint_url)
            .headers(self.headers.clone())
            .body(body)
            .send()
            .await
            .map_err(|e| (anyhow::Error::from(e), true))?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }

        // Only drop permanently malformed or oversized batches (`400`, `413`, `422`);
        // retain transient auth/routing/server errors (`401`, `403`, `404`, `408`, `429`, `5xx`) for retry (`Q9`).
        let retryable = !matches!(
            status,
            reqwest::StatusCode::BAD_REQUEST
                | reqwest::StatusCode::PAYLOAD_TOO_LARGE
                | reqwest::StatusCode::UNPROCESSABLE_ENTITY
        );
        let err_body = resp.text().await.unwrap_or_default();
        let snippet: String = err_body.chars().take(512).collect();
        Err((
            anyhow::anyhow!("HTTP {}: {}", status, snippet.trim()),
            retryable,
        ))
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

        if let Err((err, _)) = self.post_sql_body(create_db.into_bytes()).await {
            self.last_ddl_failure = Some(Instant::now());
            // template at (xref)
            warn!("create clickhouse database {} failed: {err:#}", self.database);
            return false;
        }

        if let Err((err, _)) = self.post_sql_body(create_table.into_bytes()).await {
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

    #[inline]
    fn has_pending_retries(&self) -> bool {
        !self.retry_queue.is_empty()
    }

    fn enqueue_retry_records(&mut self, records: impl IntoIterator<Item = AccessLogRecord>) {
        if self.retry_queue_cap == 0 {
            return;
        }
        for rec in records {
            self.retry_queue.push_back(rec);
        }
        if self.retry_queue.len() > self.retry_queue_cap {
            let dropped = self.retry_queue.len() - self.retry_queue_cap;
            for _ in 0..dropped {
                self.retry_queue.pop_front();
            }
            warn!(
                "clickhouse access log retry queue exceeded capacity ({}), dropped {dropped} oldest records",
                self.retry_queue_cap
            );
        }
    }

    async fn flush_batch(&mut self, batch: &mut Vec<AccessLogRecord>) {
        if batch.is_empty() && self.retry_queue.is_empty() {
            return;
        }
        if !self.ensure_ddl().await {
            let incoming = std::mem::take(batch);
            let count = incoming.len();
            self.enqueue_retry_records(incoming);
            if count > 0 {
                warn!(
                    "clickhouse DDL not ready, buffered {count} access log records for retry (queued: {})",
                    self.retry_queue.len()
                );
            }
            return;
        }

        let mut all_records = Vec::with_capacity(self.retry_queue.len() + batch.len());
        all_records.extend(self.retry_queue.drain(..));
        all_records.append(batch);

        let chunk_size = self.batch_size.max(1_000);
        let mut offset = 0usize;
        while offset < all_records.len() {
            let end = (offset + chunk_size).min(all_records.len());
            let slice = &all_records[offset..end];
            match encode_clickhouse_insert_payload(&self.database, &self.table, slice) {
                Ok(body) => {
                    if let Err((err, retryable)) = self.post_sql_body(body).await {
                        // template at (xref)
                        warn!(
                            "write {} access log records to clickhouse failed: {err:#}",
                            slice.len()
                        );
                        if retryable {
                            self.enqueue_retry_records(all_records.into_iter().skip(offset));
                            break;
                        }
                    }
                }
                Err(err) => {
                    warn!(
                        "write {} access log records to clickhouse failed: {err:#}",
                        slice.len()
                    );
                }
            }
            offset = end;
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
                        if !buffer.is_empty() || state.has_pending_retries() {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use parking_lot::Mutex;
    use soga_config::{CliArgs, load_with_env};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_record(uid: u32) -> AccessLogRecord {
        AccessLogRecord {
            timestamp_unix: 1_777_000_000 + i64::from(uid),
            network: "tcp".to_owned(),
            node_id: 1,
            user_id: uid,
            user_ip: "203.0.113.10".to_owned(),
            host: format!("u{uid}.example.com"),
            dest_ip: "1.1.1.1".to_owned(),
            dest_port: 443,
        }
    }

    #[tokio::test]
    async fn test_clickhouse_bounded_retry_queue_buffers_on_failure_evicts_oldest_and_flushes_on_recovery() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let fail_insert = Arc::new(AtomicBool::new(true));
        let fail_insert_srv = Arc::clone(&fail_insert);
        let received_bodies = Arc::new(Mutex::new(Vec::<String>::new()));
        let received_srv = Arc::clone(&received_bodies);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let should_fail = fail_insert_srv.load(Ordering::SeqCst);
                let out = Arc::clone(&received_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(4096);
                    let mut chunk = [0u8; 1024];
                    let mut body_start = None;
                    let mut total_expected = None;
                    loop {
                        let n = sock.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if total_expected.is_none()
                            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            body_start = Some(pos + 4);
                            let hdrs = String::from_utf8_lossy(&buf[..pos]);
                            let clen = hdrs
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            total_expected = Some(pos + 4 + clen);
                        }
                        if let Some(exp) = total_expected
                            && buf.len() >= exp
                        {
                            break;
                        }
                    }
                    if should_fail {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
                            )
                            .await;
                    } else {
                        if let (Some(bs), Some(te)) = (body_start, total_expected) {
                            out.lock()
                                .push(String::from_utf8_lossy(&buf[bs..te]).into_owned());
                        }
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                });
            }
        });

        let conf_str = format!(
            "node_id=1\n\
             access_log_enable=true\n\
             access_log_mode=clickhouse\n\
             access_log_clickhouse_addr={addr}\n\
             access_log_clickhouse_database=soga_logs\n\
             access_log_clickhouse_table=conn_events\n\
             access_log_clickhouse_auto_create=false"
        );
        let conf = load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap();
        let mut state = ClickHouseClientState::from_conf(&conf.access_log).unwrap();
        state.retry_queue_cap = 2;

        // 1. ClickHouse returns 503 -> [u1, u2] buffered in retry_queue
        let mut b1 = vec![sample_record(1), sample_record(2)];
        state.flush_batch(&mut b1).await;
        assert!(b1.is_empty());
        assert_eq!(state.retry_queue.len(), 2);

        // 2. Another record [u3] fails while queue is at cap=2 -> oldest [u1] is evicted, [u2, u3] kept
        let mut b2 = vec![sample_record(3)];
        state.flush_batch(&mut b2).await;
        assert_eq!(state.retry_queue.len(), 2);
        assert_eq!(state.retry_queue[0].user_id, 2);
        assert_eq!(state.retry_queue[1].user_id, 3);

        // 3. ClickHouse recovers -> cached [u2, u3] are prioritized ahead of new [u4]
        fail_insert.store(false, Ordering::SeqCst);
        let mut b3 = vec![sample_record(4)];
        state.flush_batch(&mut b3).await;
        assert!(!state.has_pending_retries());

        let payloads = received_bodies.lock();
        assert_eq!(payloads.len(), 1);
        let pos_u2 = payloads[0].find(r#""user_id":2"#).expect("u2 delivered");
        let pos_u3 = payloads[0].find(r#""user_id":3"#).expect("u3 delivered");
        let pos_u4 = payloads[0].find(r#""user_id":4"#).expect("u4 delivered");
        assert!(
            pos_u2 < pos_u3 && pos_u3 < pos_u4,
            "cached retry records must precede new records: {}",
            payloads[0]
        );
        assert!(!payloads[0].contains(r#""user_id":1"#));

        srv.abort();
    }

    #[tokio::test]
    async fn test_q9_clickhouse_401_403_404_retained_for_retry_while_400_413_dropped() {
        use std::sync::atomic::AtomicU16;
        use soga_config::{CliArgs, load_with_env};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let status_code = Arc::new(AtomicU16::new(401));
        let sc_srv = Arc::clone(&status_code);
        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let code = sc_srv.load(Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut tmp = [0u8; 2048];
                    let _ = sock.read(&mut tmp).await;
                    let resp = format!(
                        "HTTP/1.1 {code} Err\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let conf_str = format!(
            "node_id=1\n\
             access_log_enable=true\n\
             access_log_mode=clickhouse\n\
             access_log_clickhouse_addr={addr}\n\
             access_log_clickhouse_database=soga_logs\n\
             access_log_clickhouse_table=conn_events\n\
             access_log_clickhouse_auto_create=false"
        );
        let conf = load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap();
        let mut state = ClickHouseClientState::from_conf(&conf.access_log).unwrap();

        // 401, 403, 404 MUST be retained in `retry_queue` (`Q9`)!
        for transient_code in [401u16, 403, 404] {
            state.retry_queue.clear();
            status_code.store(transient_code, Ordering::SeqCst);
            let mut batch = vec![sample_record(transient_code as u32)];
            state.flush_batch(&mut batch).await;
            assert_eq!(
                state.retry_queue.len(),
                1,
                "HTTP {transient_code} must retain logs in retry_queue (Q9)"
            );
        }

        // 400 and 413 MUST be dropped permanently without blocking `retry_queue` (`P11` + `Q9`)!
        for permanent_code in [400u16, 413] {
            state.retry_queue.clear();
            status_code.store(permanent_code, Ordering::SeqCst);
            let mut batch = vec![sample_record(permanent_code as u32)];
            state.flush_batch(&mut batch).await;
            assert!(
                state.retry_queue.is_empty(),
                "HTTP {permanent_code} malformed/oversized batch must be dropped (P11/Q9)"
            );
        }

        srv.abort();
    }
}
