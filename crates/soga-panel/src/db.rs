use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use mysql_async::prelude::{FromRow, Queryable};
use mysql_async::{Conn, Opts, OptsBuilder, Pool, PoolConstraints, PoolOpts, Row, TxOpts, Value};
use soga_config::PanelConf;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Fixed 30-second per-operation database timeout (`"database timeout"`).
pub const DB_OP_TIMEOUT: Duration = Duration::from_secs(30);

/// Asynchronous MySQL connection pool wrapper with bounded concurrency semaphore
/// and uniform 30-second operation timeout (`crates/soga-panel/src/db.rs`).
#[derive(Clone, Debug)]
pub struct Db {
    pool: Pool,
    semaphore: Arc<Semaphore>,
    timeout: Duration,
    host: String,
    port: u16,
    db_name: String,
    user: String,
    password: Option<String>,
    is_literal_ip: bool,
}

impl Db {
    /// Construct a [`Db`] instance from [`PanelConf`], validating host, port, db_name, and user.
    pub fn new(conf: &PanelConf) -> Result<Self> {
        Self::with_timeout(conf, DB_OP_TIMEOUT)
    }

    /// Construct a [`Db`] instance with a custom operation timeout (useful for deterministic timeout tests).
    pub fn with_timeout(conf: &PanelConf, timeout: Duration) -> Result<Self> {
        let host = conf.db_host.trim();
        if host.is_empty() {
            bail!("db_host is empty");
        }
        if !(1..=65535).contains(&conf.db_port) {
            bail!("invalid db_port");
        }
        let db_name = conf.db_name.trim();
        if db_name.is_empty() {
            bail!("db_name is empty");
        }
        let db_user = conf.db_user.trim();
        if db_user.is_empty() {
            bail!("db_user is empty");
        }

        let (max_pool_conn, permits) = if conf.db_max_conn > 0 {
            let max_c = conf.db_max_conn as usize;
            (max_c, max_c.min(Semaphore::MAX_PERMITS))
        } else {
            (64usize, Semaphore::MAX_PERMITS)
        };

        let min_idle = (conf.db_max_idle_conn.max(0) as usize).min(max_pool_conn);
        let constraints = PoolConstraints::new(min_idle, max_pool_conn)
            .ok_or_else(|| anyhow!("invalid db pool constraints ({min_idle}..={max_pool_conn})"))?;

        let idle_ttl_secs = (conf.db_max_idle_time.max(1) as u64).saturating_mul(60);
        let pool_opts = PoolOpts::default()
            .with_constraints(constraints)
            .with_inactive_connection_ttl(Duration::from_secs(idle_ttl_secs));

        let mut builder = OptsBuilder::default()
            .ip_or_hostname(host)
            .tcp_port(conf.db_port as u16)
            .db_name(Some(db_name))
            .user(Some(db_user))
            .pool_opts(pool_opts);

        if !conf.db_password.is_empty() {
            builder = builder.pass(Some(conf.db_password.as_str()));
        }

        let opts = Opts::from(builder);
        let pool = Pool::new(opts);
        let semaphore = Arc::new(Semaphore::new(permits));
        let clean_host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let is_literal_ip = clean_host.parse::<IpAddr>().is_ok();

        Ok(Self {
            pool,
            semaphore,
            timeout,
            host: host.to_owned(),
            port: conf.db_port as u16,
            db_name: db_name.to_owned(),
            user: db_user.to_owned(),
            password: (!conf.db_password.is_empty()).then(|| conf.db_password.clone()),
            is_literal_ip,
        })
    }

    async fn acquire_conn(&self) -> Result<Conn> {
        match self.pool.get_conn().await {
            Ok(conn) => Ok(conn),
            Err(primary_err) => {
                if !self.is_literal_ip
                    && let Ok(ips) =
                        soga_common::http::resolve_host_with_fallback(&self.host).await
                {
                    for ip in ips {
                        let mut builder = OptsBuilder::default()
                            .ip_or_hostname(ip.to_string())
                            .tcp_port(self.port)
                            .db_name(Some(self.db_name.as_str()))
                            .user(Some(self.user.as_str()));
                        if let Some(ref pw) = self.password {
                            builder = builder.pass(Some(pw.as_str()));
                        }
                        if let Ok(conn) = Conn::new(Opts::from(builder)).await {
                            return Ok(conn);
                        }
                    }
                }
                Err(primary_err.into())
            }
        }
    }

    /// Returns the number of currently available concurrency permits.
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Acquire a concurrency permit and pooled MySQL connection within the operation deadline.
    pub async fn get_conn(&self) -> Result<(OwnedSemaphorePermit, Conn)> {
        let db = self.clone();
        tokio::time::timeout(self.timeout, async move {
            let permit = Arc::clone(&db.semaphore)
                .acquire_owned()
                .await
                .map_err(|_| anyhow!("database semaphore closed"))?;
            let conn = db
                .acquire_conn()
                .await
                .map_err(|e| anyhow!("mysql get_conn failed: {e}"))?;
            Ok((permit, conn))
        })
        .await
        .map_err(|_| anyhow!("database timeout"))?
    }

    /// Execute a `SELECT` query and map rows using `mysql_async::prelude::FromRow`.
    pub async fn query<T, Q>(&self, sql: Q) -> Result<Vec<T>>
    where
        T: FromRow + Send + 'static,
        Q: AsRef<str> + Send,
    {
        let sql_str = sql.as_ref().to_owned();
        let db = self.clone();
        tokio::time::timeout(self.timeout, async move {
            let _permit = Arc::clone(&db.semaphore)
                .acquire_owned()
                .await
                .map_err(|_| anyhow!("database semaphore closed"))?;
            let mut conn = db.acquire_conn().await?;
            let rows: Vec<T> = conn.query(sql_str).await?;
            Ok(rows)
        })
        .await
        .map_err(|_| anyhow!("database timeout"))?
    }

    /// Execute a `SELECT` query and return raw [`Row`] values for flexible polymorphic decoding.
    pub async fn query_rows(&self, sql: &str) -> Result<Vec<Row>> {
        let sql_str = sql.to_owned();
        let db = self.clone();
        tokio::time::timeout(self.timeout, async move {
            let _permit = Arc::clone(&db.semaphore)
                .acquire_owned()
                .await
                .map_err(|_| anyhow!("database semaphore closed"))?;
            let mut conn = db.acquire_conn().await?;
            let rows: Vec<Row> = conn.query(sql_str).await?;
            Ok(rows)
        })
        .await
        .map_err(|_| anyhow!("database timeout"))?
    }

    /// Execute a write / DDL SQL statement without returning rows.
    pub async fn exec_drop(&self, sql: &str) -> Result<()> {
        let sql_str = sql.to_owned();
        let db = self.clone();
        tokio::time::timeout(self.timeout, async move {
            let _permit = Arc::clone(&db.semaphore)
                .acquire_owned()
                .await
                .map_err(|_| anyhow!("database semaphore closed"))?;
            let mut conn = db.acquire_conn().await?;
            conn.query_drop(sql_str).await?;
            Ok(())
        })
        .await
        .map_err(|_| anyhow!("database timeout"))?
    }

    /// Execute a batch of SQL statements plus an optional primary/fallback statement pair
    /// (used for `detect_log` 4-column -> 5-column fallback) inside one `START TRANSACTION` / `COMMIT`.
    pub async fn exec_tx_with_fallback(
        &self,
        statements: &[String],
        fallback_pair: Option<(&str, &str)>,
    ) -> Result<()> {
        if statements.is_empty() && fallback_pair.is_none() {
            return Ok(());
        }
        let stmts = statements.to_vec();
        let fb = fallback_pair.map(|(p, f)| (p.to_owned(), f.to_owned()));
        let db = self.clone();
        tokio::time::timeout(self.timeout, async move {
            let _permit = Arc::clone(&db.semaphore)
                .acquire_owned()
                .await
                .map_err(|_| anyhow!("database semaphore closed"))?;
            let mut conn = db.acquire_conn().await?;
            let mut tx = conn.start_transaction(TxOpts::default()).await?;
            for stmt in stmts {
                if let Err(err) = tx.query_drop(stmt).await {
                    let _ = tx.rollback().await;
                    return Err(err.into());
                }
            }
            if let Some((primary_sql, fallback_sql)) = fb
                && tx.query_drop(primary_sql).await.is_err()
                && let Err(err) = tx.query_drop(fallback_sql).await
            {
                let _ = tx.rollback().await;
                return Err(err.into());
            }
            tx.commit().await?;
            Ok(())
        })
        .await
        .map_err(|_| anyhow!("database timeout"))?
    }

    /// Gracefully disconnect the underlying MySQL connection pool.
    pub async fn disconnect(self) -> Result<()> {
        self.pool.disconnect().await?;
        Ok(())
    }
}

/// Extract a UTF-8 string from column `idx` of a [`Row`], treating `NULL` as empty string `""`.
pub fn row_string(row: &Row, idx: usize) -> Result<String> {
    let val = row
        .as_ref(idx)
        .ok_or_else(|| anyhow!("invalid column value"))?;
    match val {
        Value::NULL => Ok(String::new()),
        Value::Bytes(bytes) => Ok(String::from_utf8_lossy(bytes).into_owned()),
        Value::Int(v) => Ok(v.to_string()),
        Value::UInt(v) => Ok(v.to_string()),
        Value::Float(v) => Ok(v.to_string()),
        Value::Double(v) => Ok(v.to_string()),
        _ => bail!("invalid column value"),
    }
}

/// Convert a [`mysql_async::Value`] into `Option<f64>`, returning `Ok(None)` for `NULL` or empty text.
pub(crate) fn mysql_value_to_opt_f64(val: &Value) -> Result<Option<f64>> {
    match val {
        Value::NULL => Ok(None),
        Value::Int(v) => Ok(Some(*v as f64)),
        Value::UInt(v) => Ok(Some(*v as f64)),
        Value::Float(v) => Ok(Some(*v as f64)),
        Value::Double(v) => Ok(Some(*v)),
        Value::Bytes(bytes) => {
            let s = std::str::from_utf8(bytes)
                .map_err(|_| anyhow!("invalid column value"))?
                .trim();
            if s.is_empty() {
                Ok(None)
            } else {
                s.parse::<f64>()
                    .map(Some)
                    .map_err(|_| anyhow!("invalid column value"))
            }
        }
        _ => bail!("invalid column value"),
    }
}

/// Extract an optional `f64` from column `idx` of a [`Row`], returning `Ok(None)` for `NULL` or empty text.
pub fn row_opt_f64(row: &Row, idx: usize) -> Result<Option<f64>> {
    let val = row
        .as_ref(idx)
        .ok_or_else(|| anyhow!("invalid column value"))?;
    mysql_value_to_opt_f64(val)
}

/// Extract an `f64` from column `idx` of a [`Row`], supporting `INT`, `BIGINT UNSIGNED`,
/// `FLOAT`, `DOUBLE`, `DECIMAL`/`VARCHAR` byte representations, and `NULL` (`0.0`).
pub fn row_f64(row: &Row, idx: usize) -> Result<f64> {
    Ok(row_opt_f64(row, idx)?.unwrap_or(0.0))
}

/// Extract an `i64` from column `idx` of a [`Row`], treating `NULL` as `0`.
pub fn row_i64(row: &Row, idx: usize) -> Result<i64> {
    let val = row
        .as_ref(idx)
        .ok_or_else(|| anyhow!("invalid column value"))?;
    match val {
        Value::NULL => Ok(0),
        Value::Int(v) => Ok(*v),
        Value::UInt(v) => Ok((*v).min(i64::MAX as u64) as i64),
        Value::Float(v) => Ok(*v as i64),
        Value::Double(v) => Ok(*v as i64),
        Value::Bytes(bytes) => {
            let s = std::str::from_utf8(bytes)
                .map_err(|_| anyhow!("invalid column value"))?
                .trim();
            if s.is_empty() {
                Ok(0)
            } else if let Ok(v) = s.parse::<i64>() {
                Ok(v)
            } else {
                s.parse::<f64>()
                    .map(|f| f as i64)
                    .map_err(|_| anyhow!("invalid column value"))
            }
        }
        _ => bail!("invalid column value"),
    }
}

/// Extract a `u64` from column `idx` of a [`Row`], clamping negative numbers and `NULL` to `0`.
pub fn row_u64(row: &Row, idx: usize) -> Result<u64> {
    let val = row
        .as_ref(idx)
        .ok_or_else(|| anyhow!("invalid column value"))?;
    match val {
        Value::NULL => Ok(0),
        Value::Int(v) => Ok((*v).max(0) as u64),
        Value::UInt(v) => Ok(*v),
        Value::Float(v) => Ok((*v).max(0.0) as u64),
        Value::Double(v) => Ok((*v).max(0.0) as u64),
        Value::Bytes(bytes) => {
            let s = std::str::from_utf8(bytes)
                .map_err(|_| anyhow!("invalid column value"))?
                .trim();
            if s.is_empty() {
                Ok(0)
            } else if let Ok(v) = s.parse::<u64>() {
                Ok(v)
            } else if let Ok(v) = s.parse::<i64>() {
                Ok(v.max(0) as u64)
            } else {
                s.parse::<f64>()
                    .map(|f| f.max(0.0) as u64)
                    .map_err(|_| anyhow!("invalid column value"))
            }
        }
        _ => bail!("invalid column value"),
    }
}

/// Extract a `u32` from column `idx` of a [`Row`], clamping to `[0, u32::MAX]`.
pub fn row_u32(row: &Row, idx: usize) -> Result<u32> {
    let v = row_u64(row, idx)?;
    Ok(v.min(u32::MAX as u64) as u32)
}

/// Escape single quotes and backslashes for safe MySQL string literals.
pub fn escape_sql_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\'' => out.push_str("''"),
            '\\' => out.push_str("\\\\"),
            '\0' => {}
            other => out.push(other),
        }
    }
    out
}
