use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use dashmap::DashMap;
use rand::Rng;
use soga_config::RedisTcpLimitConf;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use super::LimitRejectReason;
use super::redis::{REDIS_CMD_TIMEOUT, REDIS_PING_INTERVAL, RedisClient};

const PROBE_KEY_TCP: &str = "soga_tcp_hsetex_probe";
const TCP_SYNC_INTERVAL: Duration = Duration::from_secs(2);
const TCP_FIELD_TTL_SECS: u64 = 10;
const IDLE_ENTRY_OBSERVE_WINDOW: Duration = Duration::from_secs(20);

#[derive(Clone, Copy, Debug)]
struct UserTcpSlot {
    local_tcp_count: u32,
    remote_tcp_count: u32,
    last_active: Instant,
}

/// Cross-node Redis 8.0+ (`HSETEX`) global concurrent TCP connection limiter (`soga_tcp_{uid}`) ():
/// - Assigns a random `u64instance_id` per limiter scope.
/// - Performs $O(1)$ lock-free shard admission checks (`local_tcp_count + remote_tcp_count < tcp_limit`).
/// - Synchronizes every **2 seconds** via a single mixed `redis::pipe()` issuing:
///   `HSETEX soga_tcp_{uid} EX 10 FIELDS 1 {instance_id} {local_tcp_count}` + `HGETALL soga_tcp_{uid}`
///   (or `HDEL soga_tcp_{uid} {instance_id}` when `local_tcp_count == 0`).
#[derive(Debug)]
pub struct RedisTcpLimiter {
    redis: Arc<RedisClient>,
    instance_id: u64,
    instance_id_str: String,
    users: DashMap<u32, UserTcpSlot>,
}

impl RedisTcpLimiter {
    pub fn new(conf: &RedisTcpLimitConf) -> Result<Arc<Self>> {
        let redis = RedisClient::new(&conf.addr, &conf.password, conf.db, conf.tls)?;
        let mut instance_id: u64 = rand::thread_rng().r#gen();
        if instance_id == 0 {
            instance_id = 1;
        }
        Ok(Arc::new(Self {
            redis,
            instance_id,
            instance_id_str: instance_id.to_string(),
            users: DashMap::new(),
        }))
    }

    pub fn instance_id(&self) -> u64 {
        self.instance_id
    }

    pub(crate) fn increment_local_count(&self, user_id: u32, delta: u32) {
        if user_id == 0 || delta == 0 {
            return;
        }
        let now = Instant::now();
        let mut entry = self.users.entry(user_id).or_insert(UserTcpSlot {
            local_tcp_count: 0,
            remote_tcp_count: 0,
            last_active: now,
        });
        entry.local_tcp_count = entry.local_tcp_count.saturating_add(delta);
        entry.last_active = now;
    }

    pub(crate) fn decrement_local_count(&self, user_id: u32) {
        if let Some(mut slot) = self.users.get_mut(&user_id) {
            slot.local_tcp_count = slot.local_tcp_count.saturating_sub(1);
            slot.last_active = Instant::now();
        }
    }

    pub fn is_paused(&self) -> bool {
        self.redis.is_paused()
    }

    pub fn cached_global_tcp_count(&self, user_id: u32) -> u32 {
        self.users
            .get(&user_id)
            .map(|e| e.local_tcp_count.saturating_add(e.remote_tcp_count))
            .unwrap_or(0)
    }

    /// Attempts an $O(1)$ admission check against cached global TCP counts.
    ///
    /// Even when `self.is_paused()` is `true` (transient Redis circuit-breaker outage) or `tcp_limit == 0`,
    /// `local_tcp_count` is still incremented on open and decremented on `Drop` so that when Redis
    /// recovers, the very next `sync_once()` reports all active TCP connections established during the outage.
    pub fn try_acquire(
        self: &Arc<Self>,
        user_id: u32,
        tcp_limit: u32,
    ) -> Result<RedisTcpPermit, LimitRejectReason> {
        if user_id == 0 {
            return Ok(RedisTcpPermit {
                limiter: None,
                user_id: 0,
            });
        }

        let paused = self.is_paused();
        let now = Instant::now();
        let mut entry = self.users.entry(user_id).or_insert(UserTcpSlot {
            local_tcp_count: 0,
            remote_tcp_count: 0,
            last_active: now,
        });

        if !paused && tcp_limit > 0 {
            let total = entry
                .local_tcp_count
                .saturating_add(entry.remote_tcp_count);
            if total >= tcp_limit {
                return Err(LimitRejectReason::GlobalTcpLimit);
            }
        }

        entry.local_tcp_count = entry.local_tcp_count.saturating_add(1);
        entry.last_active = now;

        Ok(RedisTcpPermit {
            limiter: Some(Arc::clone(self)),
            user_id,
        })
    }

    /// Executes one 2-second mixed `HSETEX EX 10` / `HDEL` + `HGETALL` pipeline sync pass (..).
    pub async fn sync_once(&self) -> Result<()> {
        if self.is_paused() {
            return Ok(());
        }

        let now = Instant::now();
        let mut queried_users: Vec<u32> = Vec::new();
        let mut stale_users: Vec<u32> = Vec::new();
        let mut pipe = redis::pipe();
        let mut has_commands = false;

        for entry in self.users.iter() {
            let uid = *entry.key();
            let slot = *entry.value();
            let redis_key = format!("soga_tcp_{uid}");

            if slot.local_tcp_count > 0 {
                pipe.cmd("HSETEX")
                    .arg(&redis_key)
                    .arg("EX")
                    .arg(TCP_FIELD_TTL_SECS)
                    .arg("FIELDS")
                    .arg(1)
                    .arg(&self.instance_id_str)
                    .arg(slot.local_tcp_count)
                    .ignore();

                pipe.cmd("HGETALL").arg(&redis_key);
                queried_users.push(uid);
                has_commands = true;
            } else {
                pipe.cmd("HDEL")
                    .arg(&redis_key)
                    .arg(&self.instance_id_str)
                    .ignore();
                has_commands = true;

                if now.saturating_duration_since(slot.last_active) < IDLE_ENTRY_OBSERVE_WINDOW {
                    pipe.cmd("HGETALL").arg(&redis_key);
                    queried_users.push(uid);
                } else {
                    stale_users.push(uid);
                }
            }
        }

        for uid in stale_users {
            self.users.remove_if(&uid, |_, s| {
                s.local_tcp_count == 0
                    && now.saturating_duration_since(s.last_active) >= IDLE_ENTRY_OBSERVE_WINDOW
            });
        }

        if !has_commands {
            return Ok(());
        }

        let mut conn = self.redis.get_connection().await?;
        if queried_users.is_empty() {
            let res = tokio::time::timeout(REDIS_CMD_TIMEOUT, pipe.query_async::<()>(&mut conn)).await;
            return match res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => {
                    self.redis.invalidate_connection().await;
                    warn!("redis tcp limit sync failed: {e}");
                    Err(anyhow::Error::new(e))
                }
                Err(_) => {
                    self.redis.invalidate_connection().await;
                    warn!("redis tcp limit sync failed: redis timeout");
                    anyhow::bail!("redis timeout");
                }
            };
        }

        let res = tokio::time::timeout(
            REDIS_CMD_TIMEOUT,
            pipe.query_async::<Vec<Vec<(String, String)>>>(&mut conn),
        )
        .await;

        let replies = match res {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                self.redis.invalidate_connection().await;
                // suffix at (xref)
                warn!("redis tcp limit sync failed: {e}");
                return Err(anyhow::Error::new(e));
            }
            Err(_) => {
                self.redis.invalidate_connection().await;
                warn!("redis tcp limit sync failed: redis timeout");
                anyhow::bail!("redis timeout");
            }
        };

        for (uid, pairs) in queried_users.into_iter().zip(replies.into_iter()) {
            let mut remote_sum = 0u32;
            for (field, val_str) in pairs {
                if field != self.instance_id_str
                    && let Ok(c) = val_str.parse::<u32>()
                {
                    remote_sum = remote_sum.saturating_add(c);
                }
            }
            if let Some(mut slot) = self.users.get_mut(&uid) {
                slot.remote_tcp_count = remote_sum;
            }
        }

        Ok(())
    }

    pub fn spawn_background_loops(
        self: &Arc<Self>,
        cancel: CancellationToken,
    ) -> Vec<JoinHandle<()>> {
        let mut handles = Vec::with_capacity(2);

        // Task 1: Startup HSETEX probe + 5s PING circuit breaker
        let lim_ping = Arc::clone(self);
        let cancel_ping = cancel.clone();
        handles.push(tokio::spawn(async move {
            if lim_ping.redis.probe_hsetex("tcp", PROBE_KEY_TCP).await.is_ok() {
                let _ = lim_ping.sync_once().await;
            }
            let mut ticker = tokio::time::interval(REDIS_PING_INTERVAL);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = cancel_ping.cancelled() => break,
                    _ = ticker.tick() => {
                        let was_paused = lim_ping.is_paused();
                        if lim_ping.redis.health_check_ping("tcp", PROBE_KEY_TCP).await && was_paused {
                            let _ = lim_ping.sync_once().await;
                        }
                    }
                }
            }
        }));

        // Task 2: 2s mixed HSETEX / HDEL / HGETALL batch pipeline
        let lim_sync = Arc::clone(self);
        let cancel_sync = cancel;
        handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(TCP_SYNC_INTERVAL);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = cancel_sync.cancelled() => break,
                    _ = ticker.tick() => {
                        let _ = lim_sync.sync_once().await;
                    }
                }
            }
        }));

        handles
    }
}

/// RAII global TCP connection permit.
#[derive(Debug)]
pub struct RedisTcpPermit {
    limiter: Option<Arc<RedisTcpLimiter>>,
    user_id: u32,
}

impl Drop for RedisTcpPermit {
    fn drop(&mut self) {
        if let Some(ref lim) = self.limiter
            && let Some(mut slot) = lim.users.get_mut(&self.user_id)
        {
            slot.local_tcp_count = slot.local_tcp_count.saturating_sub(1);
            slot.last_active = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    async fn read_resp2_cmd(
        reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    ) -> Option<Vec<String>> {
        let mut line = String::new();
        if reader.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        let argc: usize = line.trim().strip_prefix('*')?.parse().ok()?;
        let mut args = Vec::with_capacity(argc);
        for _ in 0..argc {
            line.clear();
            reader.read_line(&mut line).await.ok()?;
            let blen: usize = line.trim().strip_prefix('$')?.parse().ok()?;
            let mut raw = vec![0u8; blen + 2];
            reader.read_exact(&mut raw).await.ok()?;
            args.push(String::from_utf8_lossy(&raw[..blen]).into_owned());
        }
        Some(args)
    }

    #[tokio::test]
    async fn test_redis_tcp_pipeline_aggregates_remote_peers_and_enforces_global_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (rh, mut wh) = sock.into_split();
            let mut reader = BufReader::new(rh);
            while let Some(cmd) = read_resp2_cmd(&mut reader).await {
                match cmd[0].to_ascii_uppercase().as_str() {
                    "CLIENT" | "SELECT" => {
                        wh.write_all(b"+OK\r\n").await.unwrap();
                    }
                    "HSETEX" => {
                        assert_eq!(cmd[1], "soga_tcp_42");
                        assert_eq!(cmd[2], "EX");
                        assert_eq!(cmd[3], "10");
                        assert_eq!(cmd[4], "FIELDS");
                        wh.write_all(b":1\r\n").await.unwrap();
                    }
                    "HGETALL" => {
                        assert_eq!(cmd[1], "soga_tcp_42");
                        wh.write_all(
                            b"*4\r\n$6\r\npeer_a\r\n$1\r\n2\r\n$6\r\npeer_b\r\n$1\r\n2\r\n",
                        )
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

        let conf = RedisTcpLimitConf {
            enable: true,
            addr: addr.to_string(),
            password: String::new(),
            db: 0,
            tls: false,
        };
        let limiter = RedisTcpLimiter::new(&conf).unwrap();

        // Acquire 1 local TCP connection (limit = 5)
        let _p1 = limiter.try_acquire(42, 5).expect("1st local conn ok");
        // Sync with Redis -> discovers peer_a(2) + peer_b(2) = 4 remote conns -> global = 1 + 4 = 5!
        limiter.sync_once().await.unwrap();
        assert_eq!(limiter.cached_global_tcp_count(42), 5);

        // Next local TCP connection must be rejected with GlobalTcpLimit!
        assert_eq!(
            limiter.try_acquire(42, 5).unwrap_err(),
            LimitRejectReason::GlobalTcpLimit
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_redis_tcp_hdel_only_nil_pipeline_succeeds_without_invalidating_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Accept EXACTLY ONE TCP connection; if `invalidate_connection` were triggered on HDEL-only
            // Nil pipeline, the subsequent `PING` would try to open a 2nd TCP connection and fail!
            let (sock, _) = listener.accept().await.unwrap();
            let (rh, mut wh) = sock.into_split();
            let mut reader = BufReader::new(rh);
            let mut saw_hdel = false;
            while let Some(cmd) = read_resp2_cmd(&mut reader).await {
                match cmd[0].to_ascii_uppercase().as_str() {
                    "CLIENT" | "SELECT" => {
                        wh.write_all(b"+OK\r\n").await.unwrap();
                    }
                    "HDEL" => {
                        assert_eq!(cmd[1], "soga_tcp_77");
                        saw_hdel = true;
                        wh.write_all(b":0\r\n").await.unwrap();
                    }
                    "PING" => {
                        assert!(saw_hdel);
                        wh.write_all(b"+PONG\r\n").await.unwrap();
                        break;
                    }
                    _ => {
                        wh.write_all(b"+OK\r\n").await.unwrap();
                    }
                }
            }
        });

        let conf = RedisTcpLimitConf {
            enable: true,
            addr: addr.to_string(),
            password: String::new(),
            db: 0,
            tls: false,
        };
        let limiter = RedisTcpLimiter::new(&conf).unwrap();

        // Insert an expired idle entry (`local_tcp_count == 0`, `last_active` >= 20s ago) so `sync_once`
        // issues ONLY an `.ignore()`d `HDEL` command (`has_commands == true && queried_users.is_empty()`).
        limiter.users.insert(
            77,
            UserTcpSlot {
                local_tcp_count: 0,
                remote_tcp_count: 0,
                last_active: Instant::now() - (IDLE_ENTRY_OBSERVE_WINDOW + Duration::from_secs(5)),
            },
        );

        limiter.sync_once().await.unwrap();
        assert!(!limiter.users.contains_key(&77));

        // Verify the cached MultiplexedConnection is still healthy and reused on the same TCP socket
        let mut conn = limiter.redis.get_connection().await.unwrap();
        let pong: String = redis::cmd("PING").query_async(&mut conn).await.unwrap();
        assert_eq!(pong, "PONG");

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_redis_tcp_tracks_local_conns_while_paused_and_syncs_upon_recovery() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (reported_tx, reported_rx) = tokio::sync::oneshot::channel::<String>();
        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (rh, mut wh) = sock.into_split();
            let mut reader = BufReader::new(rh);
            let mut tx_opt = Some(reported_tx);
            while let Some(cmd) = read_resp2_cmd(&mut reader).await {
                match cmd[0].to_ascii_uppercase().as_str() {
                    "CLIENT" | "SELECT" => wh.write_all(b"+OK\r\n").await.unwrap(),
                    "HSETEX" => {
                        // HSETEX soga_tcp_55 EX 10 FIELDS 1 <instance_id> <count>
                        if cmd[1] == "soga_tcp_55"
                            && let Some(tx) = tx_opt.take()
                        {
                            let _ = tx.send(cmd[7].clone());
                        }
                        wh.write_all(b":1\r\n").await.unwrap();
                    }
                    "HGETALL" => {
                        wh.write_all(b"*0\r\n").await.unwrap();
                        break;
                    }
                    "PING" => wh.write_all(b"+PONG\r\n").await.unwrap(),
                    _ => wh.write_all(b"+OK\r\n").await.unwrap(),
                }
            }
        });

        let conf = RedisTcpLimitConf {
            enable: true,
            addr: addr.to_string(),
            password: String::new(),
            db: 0,
            tls: false,
        };
        let limiter = RedisTcpLimiter::new(&conf).unwrap();

        // Simulate Redis outage (`paused = true`): open 3 connections, close 1 -> 2 remain active!
        limiter.redis.set_paused(true);
        assert!(limiter.is_paused());
        let p1 = limiter.try_acquire(55, 2).expect("paused fail-open 1");
        let p2 = limiter.try_acquire(55, 2).expect("paused fail-open 2");
        let p3 = limiter
            .try_acquire(55, 2)
            .expect("paused skips global check so local limiter decides");
        drop(p3);
        assert_eq!(limiter.cached_global_tcp_count(55), 2);

        // Recover Redis via PING probe and run `sync_once()` -> must report exact live count `2`!
        assert!(
            limiter
                .redis
                .health_check_ping("tcp", PROBE_KEY_TCP)
                .await
        );
        assert!(!limiter.is_paused());
        limiter.sync_once().await.unwrap();

        let synced_count = reported_rx.await.unwrap();
        assert_eq!(synced_count, "2");

        drop((p1, p2));
        assert_eq!(limiter.cached_global_tcp_count(55), 0);
        server.await.unwrap();
    }
}
