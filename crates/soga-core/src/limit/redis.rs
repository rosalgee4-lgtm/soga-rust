use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use redis::aio::{MultiplexedConnection, PubSub};
use tokio::sync::Mutex;
use tracing::{error, info, warn};

pub const REDIS_CMD_TIMEOUT: Duration = Duration::from_secs(3);
pub const REDIS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const REDIS_PING_INTERVAL: Duration = Duration::from_secs(5);

#[allow(deprecated)]
fn ensure_rustls_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}

/// Formats `(addr, password, db, tls)` into a canonical `redis://` or `rediss://` connection URL
/// compatible with `redis-rs` (`tokio-rustls-comp`).
pub fn build_redis_url(addr: &str, password: &str, db: i64, tls: bool) -> Result<String> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        bail!("redis address is empty");
    }

    // If caller already supplied a full `redis://` or `rediss://` URL, respect it while applying
    // `tls = true` upgrade or password/db injection if absent.
    if trimmed.starts_with("redis://") || trimmed.starts_with("rediss://") {
        let mut parsed = url::Url::parse(trimmed).context("invalid redis URL")?;
        if tls && parsed.scheme() == "redis" {
            let _ = parsed.set_scheme("rediss");
        }
        if !password.is_empty() && parsed.password().is_none() {
            let _ = parsed.set_password(Some(password));
        }
        if (parsed.path().is_empty() || parsed.path() == "/") && db > 0 {
            parsed.set_path(&format!("/{db}"));
        }
        return Ok(parsed.into());
    }

    let scheme = if tls { "rediss" } else { "redis" };
    let host_port = if trimmed.starts_with('[') {
        if trimmed.contains("]:") {
            trimmed.to_owned()
        } else {
            format!("{trimmed}:6379")
        }
    } else if let Some((_, right)) = trimmed.split_once(':') {
        if right.contains(':') {
            // Bare IPv6 address without brackets/port
            format!("[{trimmed}]:6379")
        } else {
            trimmed.to_owned()
        }
    } else {
        format!("{trimmed}:6379")
    };

    let db_non_neg = db.max(0);
    if password.is_empty() {
        Ok(format!("{scheme}://{host_port}/{db_non_neg}"))
    } else {
        let encoded_pw = utf8_percent_encode(password, NON_ALPHANUMERIC);
        Ok(format!("{scheme}://:{encoded_pw}@{host_port}/{db_non_neg}"))
    }
}

/// Shared asynchronous Redis 8.0+ client wrapper () providing:
/// - Lazy single-flight [`MultiplexedConnection`] caching with automatic reset on broken pipe / timeout
/// - Dedicated [`PubSub`] & publish connection factories for `RedisSpeedLimiter`
/// - Startup Redis 8.0+ **`HSETEX`** capability probe
/// - 5-second **`PING`** health monitor toggling an atomic `paused` circuit breaker (fail-open to local limiters)
#[derive(Debug)]
pub struct RedisClient {
    url: String,
    client: redis::Client,
    multiplexed: Mutex<Option<MultiplexedConnection>>,
    paused: AtomicBool,
    hsetex_verified: AtomicBool,
}

impl RedisClient {
    pub fn new(addr: &str, password: &str, db: i64, tls: bool) -> Result<Arc<Self>> {
        ensure_rustls_provider();
        let url = build_redis_url(addr, password, db, tls)?;
        let client = redis::Client::open(url.as_str())
            .with_context(|| format!("failed to construct Redis client for '{addr}'"))?;

        Ok(Arc::new(Self {
            url,
            client,
            multiplexed: Mutex::new(None),
            paused: AtomicBool::new(false),
            hsetex_verified: AtomicBool::new(false),
        }))
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    #[inline]
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Relaxed);
    }

    #[inline]
    pub fn is_hsetex_verified(&self) -> bool {
        self.hsetex_verified.load(Ordering::Relaxed)
    }

    /// Opens a fresh dedicated [`MultiplexedConnection`] (used by the cached pool and `RedisSpeedLimiter` publisher)
    /// configured with [`REDIS_CONNECT_TIMEOUT`] (`5s`) and [`REDIS_CMD_TIMEOUT`] (`3s`).
    pub async fn open_multiplexed(&self) -> Result<MultiplexedConnection> {
        let cfg = redis::AsyncConnectionConfig::new()
            .set_connection_timeout(Some(REDIS_CONNECT_TIMEOUT))
            .set_response_timeout(Some(REDIS_CMD_TIMEOUT));
        let conn = tokio::time::timeout(
            REDIS_CONNECT_TIMEOUT,
            self.client.get_multiplexed_async_connection_with_config(&cfg),
        )
        .await
        .map_err(|_| anyhow::anyhow!("redis timeout"))?
        .context("redis multiplexed connection failed")?;
        Ok(conn)
    }

    /// Opens a fresh dedicated RESP2 [`PubSub`] connection (`SUBSCRIBE soga_speed_{db}`).
    pub async fn open_pubsub(&self) -> Result<PubSub> {
        let pubsub = tokio::time::timeout(REDIS_CONNECT_TIMEOUT, self.client.get_async_pubsub())
            .await
            .map_err(|_| anyhow::anyhow!("redis timeout"))?
            .context("redis pubsub connection failed")?;
        Ok(pubsub)
    }

    /// Returns a cloned handle to the shared [`MultiplexedConnection`], establishing one lazily on first use.
    pub async fn get_connection(&self) -> Result<MultiplexedConnection> {
        let mut guard = self.multiplexed.lock().await;
        if let Some(ref existing) = *guard {
            return Ok(existing.clone());
        }
        let fresh = self.open_multiplexed().await?;
        *guard = Some(fresh.clone());
        Ok(fresh)
    }

    /// Invalidates the cached [`MultiplexedConnection`] after a transport error so the next operation reconnects.
    pub async fn invalidate_connection(&self) {
        let mut guard = self.multiplexed.lock().await;
        *guard = None;
    }

    /// Startup Redis 8.0+ capability probe:
    /// Executes `HSETEX {probe_key} EX 1 FIELDS 1 probe 0` and verifies server support for field-level Hash TTL.
    pub async fn probe_hsetex(&self, limit_name: &str, probe_key: &str) -> Result<()> {
        let mut conn = match self.get_connection().await {
            Ok(c) => c,
            Err(err) => {
                self.mark_connect_failure(limit_name, &err);
                return Err(err);
            }
        };

        let probe_res = tokio::time::timeout(
            REDIS_CMD_TIMEOUT,
            redis::cmd("HSETEX")
                .arg(probe_key)
                .arg("EX")
                .arg(1)
                .arg("FIELDS")
                .arg(1)
                .arg("probe")
                .arg(0)
                .query_async::<redis::Value>(&mut conn),
        )
        .await;

        match probe_res {
            Ok(Ok(_)) => {
                self.hsetex_verified.store(true, Ordering::Relaxed);
                if self.paused.swap(false, Ordering::Relaxed) {
                    info!(
                        "redis {limit_name} limit connect success, resume {limit_name} limit"
                    );
                }
                Ok(())
            }
            Ok(Err(redis_err)) => {
                let msg = redis_err.to_string();
                let lower = msg.to_ascii_lowercase();
                if lower.contains("unknown command")
                    || lower.contains("wrong number of arguments")
                    || lower.contains("syntax error")
                    || lower.contains("err ")
                {
                    self.paused.store(true, Ordering::Relaxed);
                    error!("redis {limit_name} limit needs redis 8.0+: {redis_err}");
                    bail!("redis {limit_name} limit needs redis 8.0+: {redis_err}");
                }
                self.invalidate_connection().await;
                let err = anyhow::Error::new(redis_err);
                self.mark_connect_failure(limit_name, &err);
                Err(err)
            }
            Err(_) => {
                self.invalidate_connection().await;
                let err = anyhow::anyhow!("redis timeout");
                self.mark_connect_failure(limit_name, &err);
                Err(err)
            }
        }
    }

    fn mark_connect_failure(&self, limit_name: &str, err: &anyhow::Error) {
        if !self.paused.swap(true, Ordering::Relaxed) {
            warn!(
                "redis {limit_name} limit connect failed: {err}, pause {limit_name} limit"
            );
        }
    }

    /// Executes a single 5-second `PING` health probe, automatically toggling `paused`
    /// and running `probe_hsetex` once upon recovery if not yet verified.
    pub async fn health_check_ping(&self, limit_name: &str, probe_key: &str) -> bool {
        let mut conn = match self.get_connection().await {
            Ok(c) => c,
            Err(err) => {
                self.mark_connect_failure(limit_name, &err);
                return false;
            }
        };

        let ping_res = tokio::time::timeout(
            REDIS_CMD_TIMEOUT,
            redis::cmd("PING").query_async::<String>(&mut conn),
        )
        .await;

        match ping_res {
            Ok(Ok(_)) => {
                if !self.is_hsetex_verified() && self.probe_hsetex(limit_name, probe_key).await.is_err() {
                    return false;
                }
                if self.paused.swap(false, Ordering::Relaxed) {
                    info!(
                        "redis {limit_name} limit connect success, resume {limit_name} limit"
                    );
                }
                true
            }
            Ok(Err(e)) => {
                self.invalidate_connection().await;
                self.mark_connect_failure(limit_name, &anyhow::Error::new(e));
                false
            }
            Err(_) => {
                self.invalidate_connection().await;
                self.mark_connect_failure(limit_name, &anyhow::anyhow!("redis timeout"));
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[test]
    fn test_build_redis_url_plain_and_tls_and_ipv6() {
        assert_eq!(
            build_redis_url("127.0.0.1:6379", "", 2, false).unwrap(),
            "redis://127.0.0.1:6379/2"
        );
        assert_eq!(
            build_redis_url("redis.example.com", "p@ss:w/rd", 0, true).unwrap(),
            "rediss://:p%40ss%3Aw%2Frd@redis.example.com:6379/0"
        );
        assert_eq!(
            build_redis_url("2001:db8::1", "", 1, false).unwrap(),
            "redis://[2001:db8::1]:6379/1"
        );
    }

    /// Minimal RESP2 parser reading complete array commands (`*N\r\n$len\r\narg\r\n...`) from a TCP stream,
    /// handling `redis-rs 0.27` initial `CLIENT SETINFO` / `SELECT` handshake commands cleanly!
    async fn read_resp2_command(
        reader: &mut tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
    ) -> Option<Vec<String>> {
        use tokio::io::AsyncBufReadExt;
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.ok()?;
        if n == 0 {
            return None;
        }
        let argc: usize = line.trim().strip_prefix('*')?.parse().ok()?;
        let mut args = Vec::with_capacity(argc);
        for _ in 0..argc {
            line.clear();
            reader.read_line(&mut line).await.ok()?;
            let blen: usize = line.trim().strip_prefix('$')?.parse().ok()?;
            let mut raw = vec![0u8; blen + 2];
            tokio::io::AsyncReadExt::read_exact(reader, &mut raw)
                .await
                .ok()?;
            args.push(String::from_utf8_lossy(&raw[..blen]).into_owned());
        }
        Some(args)
    }

    #[tokio::test]
    async fn test_probe_hsetex_accepts_redis8_and_rejects_redis7_with_clear_error() {
        // 1. Mock Redis 7.x server rejecting HSETEX with `-ERR unknown command 'HSETEX'`
        let listener_v7 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_v7 = listener_v7.local_addr().unwrap();
        let srv_v7 = tokio::spawn(async move {
            let (sock, _) = listener_v7.accept().await.unwrap();
            let (rh, mut wh) = sock.into_split();
            let mut reader = tokio::io::BufReader::new(rh);
            while let Some(cmd) = read_resp2_command(&mut reader).await {
                let verb = cmd[0].to_ascii_uppercase();
                match verb.as_str() {
                    "CLIENT" | "SELECT" => {
                        wh.write_all(b"+OK\r\n").await.unwrap();
                    }
                    "HSETEX" => {
                        assert_eq!(cmd[1], "soga_conn_hsetex_probe");
                        wh.write_all(b"-ERR unknown command 'HSETEX'\r\n")
                            .await
                            .unwrap();
                        break;
                    }
                    _ => {
                        wh.write_all(b"+OK\r\n").await.unwrap();
                    }
                }
            }
        });

        let client_v7 = RedisClient::new(&addr_v7.to_string(), "", 0, false).unwrap();
        let err = client_v7
            .probe_hsetex("ip", "soga_conn_hsetex_probe")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("needs redis 8.0+"),
            "unexpected error message: {err}"
        );
        assert!(client_v7.is_paused());
        srv_v7.await.unwrap();

        // 2. Mock Redis 8.0+ server accepting HSETEX with `:1\r\n` and PING with `+PONG\r\n`
        let listener_v8 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_v8 = listener_v8.local_addr().unwrap();
        let srv_v8 = tokio::spawn(async move {
            let (sock, _) = listener_v8.accept().await.unwrap();
            let (rh, mut wh) = sock.into_split();
            let mut reader = tokio::io::BufReader::new(rh);
            while let Some(cmd) = read_resp2_command(&mut reader).await {
                match cmd[0].to_ascii_uppercase().as_str() {
                    "CLIENT" | "SELECT" => {
                        wh.write_all(b"+OK\r\n").await.unwrap();
                    }
                    "HSETEX" => {
                        assert_eq!(cmd[1], "soga_conn_hsetex_probe");
                        assert_eq!(cmd[4], "FIELDS");
                        wh.write_all(b":1\r\n").await.unwrap();
                    }
                    "PING" => {
                        wh.write_all(b"+PONG\r\n").await.unwrap();
                        break;
                    }
                    _ => {
                        wh.write_all(b"+OK\r\n").await.unwrap();
                    }
                }
            }
        });

        let client_v8 = RedisClient::new(&addr_v8.to_string(), "", 0, false).unwrap();
        client_v8
            .probe_hsetex("ip", "soga_conn_hsetex_probe")
            .await
            .unwrap();
        assert!(client_v8.is_hsetex_verified());
        assert!(!client_v8.is_paused());
        assert!(
            client_v8
                .health_check_ping("ip", "soga_conn_hsetex_probe")
                .await
        );
        srv_v8.await.unwrap();
    }

    #[tokio::test]
    async fn test_multiplexed_connection_honors_3s_response_timeout_over_default_500ms() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (rh, mut wh) = sock.into_split();
            let mut reader = tokio::io::BufReader::new(rh);
            while let Some(cmd) = read_resp2_command(&mut reader).await {
                match cmd[0].to_ascii_uppercase().as_str() {
                    "CLIENT" | "SELECT" => {
                        wh.write_all(b"+OK\r\n").await.unwrap();
                    }
                    "HSETEX" => {
                        // Delay 750ms (> redis 1.8 default 500ms response timeout, < REDIS_CMD_TIMEOUT 3s)
                        tokio::time::sleep(Duration::from_millis(750)).await;
                        wh.write_all(b":1\r\n").await.unwrap();
                        break;
                    }
                    _ => {
                        wh.write_all(b"+OK\r\n").await.unwrap();
                    }
                }
            }
        });

        let client = RedisClient::new(&addr.to_string(), "", 0, false).unwrap();
        client
            .probe_hsetex("ip", "soga_conn_hsetex_probe")
            .await
            .expect("750ms Redis response must succeed within 3s REDIS_CMD_TIMEOUT");
        assert!(client.is_hsetex_verified());
        srv.await.unwrap();
    }
}
