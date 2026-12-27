use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use anyhow::Result;
use arc_swap::{ArcSwap, ArcSwapOption};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use soga_config::Conf;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::warn;

pub mod local;
pub mod sink;

use crate::soga_panel::SogaPanelService;
pub use crate::soga_panel::access_log::{
    AccessLogBatchItem, AccessLogCloseReason, AccessLogConn, AccessLogNetwork,
    AccessLogSessionGuard, AccessLogSessionParams, SOGA_PANEL_MAX_BATCH_SIZE, unix_epoch_ms,
};
use local::file::local_or_utc_datetime;
use sink::AccessLogSink;

/// Periodic active-connection delta flush cadence (`30 seconds`).
pub const ACCESS_LOG_PANEL_FLUSH_INTERVAL: Duration = Duration::from_secs(30);
/// Default bounded retry queue capacity (`10,000` records) for failed `soga_panel` access-log submissions.
pub const ACCESS_LOG_RETRY_QUEUE_CAP: usize = 10_000;

/// Sanitizes pipe (`|`), carriage-return (`\r`), and line-feed (`\n`) bytes into `_`,
/// preventing untrusted client `Host:` / SNI values from forging extra columns or injecting fake log lines.
pub fn sanitize_pipe_field(raw: &str) -> String {
    if !raw.bytes().any(|b| matches!(b, b'|' | b'\r' | b'\n')) {
        return raw.to_owned();
    }
    raw.chars()
        .map(|c| match c {
            '|' | '\r' | '\n' => '_',
            other => other,
        })
        .collect()
}

/// Canonical 8-field connection access log record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessLogRecord {
    pub timestamp_unix: i64,
    pub network: String,
    pub node_id: u32,
    pub user_id: u32,
    pub user_ip: String,
    pub host: String,
    pub dest_ip: String,
    pub dest_port: u16,
}

impl AccessLogRecord {
    /// Formats the 8-field pipe-separated line (`time|network|node_id|user_id|user_ip|host|dest_ip|dest_port`)
    /// with `|`, `\r`, `\n` sanitized to `_`.
    pub fn format_pipe_line(&self) -> String {
        let dt = local_or_utc_datetime(self.timestamp_unix);
        let time_str = format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            dt.year(),
            dt.month() as u8,
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        let net = sanitize_pipe_field(&self.network);
        let uip = sanitize_pipe_field(&self.user_ip);
        let host = sanitize_pipe_field(&self.host);
        let dip = sanitize_pipe_field(&self.dest_ip);

        format!(
            "{time_str}|{net}|{}|{}|{uip}|{host}|{dip}|{}",
            self.node_id, self.user_id, self.dest_port
        )
    }
}

/// Multi-sink access log fanout hub dispatching:
/// 1. Connection-open 8-field records immediately to the local sink (`file` or `clickhouse`).
/// 2. Live/closed connection sessions (`Arc<AccessLogConn>`) into the `30s` atomic delta snapshotter
///    , which atomically swaps `upload_bytes` / `download_bytes` to `0`, retains still-open
///    connections (`is_closed = false`), drains closed connections (`is_closed = true`), and submits
///     Protobuf batches to [`SogaPanelService`].
pub struct AccessLogHub {
    conf: ArcSwap<Conf>,
    local_sink: ArcSwap<Option<Arc<dyn AccessLogSink>>>,
    soga_panel_svc: ArcSwapOption<SogaPanelService>,
    active_conns: Mutex<Vec<Arc<AccessLogConn>>>,
    panel_retry_queue: Mutex<VecDeque<AccessLogBatchItem>>,
    panel_retry_cap: AtomicUsize,
    cancel: CancellationToken,
    panel_worker: Mutex<Option<(CancellationToken, JoinHandle<()>)>>,
    weak_self: OnceLock<Weak<Self>>,
}

impl AccessLogHub {
    pub async fn new(
        conf: Arc<Conf>,
        soga_panel_svc: Option<Arc<SogaPanelService>>,
    ) -> Result<Arc<Self>> {
        let has_panel = soga_panel_svc.is_some();
        let sink = local::build_local_sink(&conf.access_log).await?;
        let cancel = CancellationToken::new();
        let hub = Arc::new(Self {
            conf: ArcSwap::new(conf),
            local_sink: ArcSwap::from_pointee(sink),
            soga_panel_svc: ArcSwapOption::from(soga_panel_svc),
            active_conns: Mutex::new(Vec::new()),
            panel_retry_queue: Mutex::new(VecDeque::new()),
            panel_retry_cap: AtomicUsize::new(ACCESS_LOG_RETRY_QUEUE_CAP),
            cancel,
            panel_worker: Mutex::new(None),
            weak_self: OnceLock::new(),
        });
        let _ = hub.weak_self.set(Arc::downgrade(&hub));

        if has_panel {
            hub.ensure_panel_worker();
        }

        Ok(hub)
    }

    fn ensure_panel_worker(&self) {
        if self.cancel.is_cancelled() {
            return;
        }
        let mut guard = self.panel_worker.lock();
        if guard.is_some() {
            return;
        }
        let Some(weak_hub) = self.weak_self.get().cloned() else {
            return;
        };
        let worker_cancel = self.cancel.child_token();
        let worker_cancel_loop = worker_cancel.clone();
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(ACCESS_LOG_PANEL_FLUSH_INTERVAL);
            ticker.tick().await;

            loop {
                let is_shutdown = tokio::select! {
                    _ = worker_cancel_loop.cancelled() => true,
                    _ = ticker.tick() => false,
                };
                let Some(strong) = weak_hub.upgrade() else {
                    break;
                };
                strong.flush_panel_snapshot(is_shutdown).await;
                if is_shutdown {
                    break;
                }
            }
        });
        *guard = Some((worker_cancel, handle));
    }

    /// Dynamically attaches, replaces, or detaches the remote [`SogaPanelService`] during `SIGUSR1` hot reload.
    pub async fn set_soga_panel_service(&self, svc: Option<Arc<SogaPanelService>>) {
        match svc {
            Some(panel_svc) => {
                self.soga_panel_svc.store(Some(panel_svc));
                self.ensure_panel_worker();
            }
            None => {
                let old_worker = self.panel_worker.lock().take();
                if let Some((w_cancel, handle)) = old_worker {
                    w_cancel.cancel();
                    let _ = handle.await;
                }
                self.soga_panel_svc.store(None);
                self.active_conns.lock().clear();
                self.panel_retry_queue.lock().clear();
            }
        }
    }

    /// Pre-validates `new_conf.access_log` before `Services::reload` mutates any subsystem.
    pub fn validate_reload_conf(&self, new_conf: &Conf) -> Result<()> {
        let prev_conf = self.conf.load_full();
        if prev_conf.access_log != new_conf.access_log && new_conf.access_log.enable {
            local::validate_local_sink_conf(&new_conf.access_log)?;
        }
        Ok(())
    }

    pub async fn update_conf(&self, conf: Arc<Conf>) -> Result<()> {
        let prev_conf = self.conf.load_full();
        if let Some(panel_svc) = self.soga_panel_svc.load_full() {
            panel_svc.update_conf(Arc::clone(&conf));
        }

        if prev_conf.access_log != conf.access_log {
            let new_sink = local::build_local_sink(&conf.access_log).await?;
            let old_sink = self.local_sink.swap(Arc::new(new_sink));
            if let Some(ref prev) = *old_sink {
                prev.shutdown().await;
            }
        }
        self.conf.store(conf);
        Ok(())
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        let local_on = self.local_sink.load().is_some();
        let remote_on = self.is_remote_enabled();
        local_on || remote_on
    }

    #[inline]
    pub fn is_remote_enabled(&self) -> bool {
        self.soga_panel_svc
            .load()
            .as_ref()
            .is_some_and(|svc| svc.is_access_log_enabled())
    }

    fn push_active_conn(&self, conn: Arc<AccessLogConn>) {
        self.active_conns.lock().push(conn);
    }

    /// Opens a live connection access-log session ( ->):
    /// - Immediately enqueues the 8-field connection-open record to `local_sink` (`file` or `clickhouse`)
    ///   when local access logging is enabled.
    /// - Registers an [`Arc<AccessLogConn>`] in `active_conns` and returns `Some(AccessLogSessionGuard)`
    ///   when remote [`SogaPanelService`] access logging is enabled, so upload/download deltas and
    ///   connection close timestamps (`closed` / `idle timeout` / `kicked`) are reported via Protobuf.
    pub fn open_session(&self, params: AccessLogSessionParams) -> Option<AccessLogSessionGuard> {
        let local_guard = self.local_sink.load();
        let remote_on = self.is_remote_enabled();
        if local_guard.is_none() && !remote_on {
            return None;
        }

        let conn = AccessLogConn::new(params);
        if let Some(ref local) = **local_guard {
            local.enqueue(conn.to_local_record());
        }
        if remote_on {
            let arc_conn = Arc::new(conn);
            self.push_active_conn(Arc::clone(&arc_conn));
            Some(AccessLogSessionGuard::new(arc_conn))
        } else {
            None
        }
    }

    /// Convenience helper for opening a TCP connection access-log session from `dispatch/mod.rs`.
    #[inline]
    pub fn open_tcp_session(
        &self,
        node_id: u32,
        user_id: u32,
        user_ip: IpAddr,
        host: impl Into<String>,
        dest_ip: Option<IpAddr>,
        dest_port: u16,
    ) -> Option<AccessLogSessionGuard> {
        self.open_session(AccessLogSessionParams::new(
            AccessLogNetwork::Tcp,
            node_id,
            user_id,
            user_ip,
            host,
            dest_ip,
            dest_port,
        ))
    }

    /// Convenience helper for opening a UDP session access-log guard from `dispatch/mod.rs`.
    #[inline]
    pub fn open_udp_session(
        &self,
        node_id: u32,
        user_id: u32,
        user_ip: IpAddr,
        host: impl Into<String>,
        dest_ip: Option<IpAddr>,
        dest_port: u16,
    ) -> Option<AccessLogSessionGuard> {
        self.open_session(AccessLogSessionParams::new(
            AccessLogNetwork::Udp,
            node_id,
            user_id,
            user_ip,
            host,
            dest_ip,
            dest_port,
        ))
    }

    /// Backward-compatible one-shot connection access log recorder (`dispatch/mod.rs` legacy signature).
    pub fn record(&self, entry: AccessLogRecord) {
        let local_guard = self.local_sink.load();
        let remote_on = self.is_remote_enabled();

        if remote_on {
            let conn = Arc::new(AccessLogConn::from_legacy_record(&entry));
            self.push_active_conn(conn);
        }
        if let Some(ref local) = **local_guard {
            local.enqueue(entry);
        }
    }

    fn requeue_panel_items(&self, unsent: impl IntoIterator<Item = AccessLogBatchItem>) {
        let max_cap = self.panel_retry_cap.load(AtomicOrdering::Relaxed);
        if max_cap == 0 {
            return;
        }
        let mut guard = self.panel_retry_queue.lock();
        let newer: Vec<AccessLogBatchItem> = guard.drain(..).collect();
        for item in unsent {
            guard.push_back(item);
        }
        for item in newer {
            guard.push_back(item);
        }
        if guard.len() > max_cap {
            let dropped = guard.len() - max_cap;
            for _ in 0..dropped {
                guard.pop_front();
            }
            warn!(
                "soga_panel access log retry queue exceeded capacity ({max_cap}), dropped {dropped} oldest records"
            );
        }
    }

    /// Snapshots `active_conns` and drains any pending failed retry items:
    /// - Atomically swaps each connection's `upload_bytes` and `download_bytes` to `0`.
    /// - When `force_close_all == true` (shutdown), emits every connection with `is_closed = true`.
    /// - Otherwise, emits closed connections (`closed_at_ms != 0`) with `is_closed = true` and drops them,
    ///   while emitting still-open connections (`closed_at_ms == 0`) with `is_closed = false` (`event_time_ms = now_ms`)
    ///   and retaining them in `active_conns` for subsequent 30-second delta windows.
    /// - Prioritizes cached retry items ahead of new snapshot items and re-queues unsent items up to
    ///   [`ACCESS_LOG_RETRY_QUEUE_CAP`] on transient submission errors.
    pub async fn flush_panel_snapshot(&self, force_close_all: bool) {
        let Some(panel_svc) = self.soga_panel_svc.load_full() else {
            self.active_conns.lock().clear();
            self.panel_retry_queue.lock().clear();
            return;
        };

        let mut items: Vec<AccessLogBatchItem> =
            self.panel_retry_queue.lock().drain(..).collect();
        let taken = {
            let mut guard = self.active_conns.lock();
            std::mem::take(&mut *guard)
        };

        if items.is_empty() && taken.is_empty() {
            return;
        }

        if !taken.is_empty() {
            let now_ms = unix_epoch_ms();
            items.reserve(taken.len());
            let mut still_open = Vec::new();

            if force_close_all {
                for conn in taken {
                    let closed_ms = conn.closed_at_ms();
                    let up = conn.swap_upload_bytes();
                    let down = conn.swap_download_bytes();
                    let event_time_ms = if closed_ms != 0 { closed_ms } else { now_ms };
                    items.push(AccessLogBatchItem {
                        conn,
                        upload_bytes: up,
                        download_bytes: down,
                        event_time_ms,
                        is_closed: true,
                    });
                }
            } else {
                for conn in taken {
                    let closed_ms = conn.closed_at_ms();
                    let up = conn.swap_upload_bytes();
                    let down = conn.swap_download_bytes();
                    if closed_ms != 0 {
                        items.push(AccessLogBatchItem {
                            conn,
                            upload_bytes: up,
                            download_bytes: down,
                            event_time_ms: closed_ms,
                            is_closed: true,
                        });
                    } else {
                        still_open.push(Arc::clone(&conn));
                        items.push(AccessLogBatchItem {
                            conn,
                            upload_bytes: up,
                            download_bytes: down,
                            event_time_ms: now_ms,
                            is_closed: false,
                        });
                    }
                }

                if !still_open.is_empty() {
                    self.active_conns.lock().extend(still_open);
                }
            }
        }

        if panel_svc.is_access_log_enabled() && !items.is_empty() {
            let chunk_size = SOGA_PANEL_MAX_BATCH_SIZE.max(1);
            let mut offset = 0usize;
            while offset < items.len() {
                let end = (offset + chunk_size).min(items.len());
                if let Err(e) = panel_svc.submit_access_log_items(&items[offset..end]).await {
                    warn!("submit access log to soga_panel failed: {e:#}");
                    if !force_close_all {
                        self.requeue_panel_items(items.into_iter().skip(offset));
                    }
                    break;
                }
                offset = end;
            }
        }
    }

    pub async fn flush(&self) {
        let local_opt = self.local_sink.load_full();
        if let Some(ref local) = *local_opt {
            local.flush().await;
        }
        self.flush_panel_snapshot(false).await;
        if let Some(remote) = self.soga_panel_svc.load_full() {
            remote.flush_access_logs().await;
        }
    }

    pub async fn shutdown(&self) {
        self.cancel.cancel();
        let worker = self.panel_worker.lock().take();
        if let Some((w_cancel, h)) = worker {
            w_cancel.cancel();
            let _ = h.await;
        }
        self.flush_panel_snapshot(true).await;
        let local_opt = self.local_sink.load_full();
        if let Some(ref local) = *local_opt {
            local.shutdown().await;
        }
        if let Some(remote) = self.soga_panel_svc.load_full() {
            remote.flush_access_logs().await;
        }
    }
}

impl Drop for AccessLogHub {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some((w_cancel, h)) = self.panel_worker.get_mut().take() {
            w_cancel.cancel();
            h.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access_log::local::file::format_hourly_log_filename;
    use crate::soga_panel::access_log::{DecodedAccessLogBatch, decode_access_log_protobuf};
    use soga_config::{CliArgs, load_with_env};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_8_field_pipe_sanitization_and_hourly_filename_space_separator() {
        let rec = AccessLogRecord {
            timestamp_unix: 1_777_644_189,
            network: "tcp".to_owned(),
            node_id: 12,
            user_id: 10086,
            user_ip: "203.0.113.45".to_owned(),
            host: "evil.com|99999|injected\r\nfake_line".to_owned(),
            dest_ip: "142.250.189.196".to_owned(),
            dest_port: 443,
        };
        let line = rec.format_pipe_line();
        assert!(!line.contains('\r') && !line.contains('\n'));
        let parts: Vec<&str> = line.split('|').collect();
        assert_eq!(parts.len(), 8, "must always contain exact 8 pipe fields: {line}");
        assert_eq!(parts[1], "tcp");
        assert_eq!(parts[2], "12");
        assert_eq!(parts[3], "10086");
        assert_eq!(parts[4], "203.0.113.45");
        assert_eq!(parts[5], "evil.com_99999_injected__fake_line");
        assert_eq!(parts[6], "142.250.189.196");
        assert_eq!(parts[7], "443");

        // Local access log file name: `soga-access-YYYY-MM-DD HH:00:00.log` (space separator, NOT 'T')
        let (_, fname) = format_hourly_log_filename(1_777_644_189);
        assert!(fname.starts_with("soga-access-") && fname.ends_with(":00:00.log"));
        assert!(fname.contains(' ') && !fname.contains('T'), "unexpected filename: {fname}");
        assert_eq!(fname.len(), "soga-access-2026-08-05 15:00:00.log".len());
    }

    #[tokio::test]
    async fn test_local_file_sink_writes_and_flushes_hourly_log() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "soga_test_file_log_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let conf_str = format!(
            "node_id=1\naccess_log_enable=true\naccess_log_mode=local\naccess_log_dir={}",
            tmp_dir.display()
        );
        let conf = Arc::new(load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap());
        let hub = AccessLogHub::new(conf, None).await.unwrap();
        assert!(hub.is_enabled());

        let ts = 1_777_644_189i64;
        hub.record(AccessLogRecord {
            timestamp_unix: ts,
            network: "tcp".to_owned(),
            node_id: 1,
            user_id: 88,
            user_ip: "198.51.100.2".to_owned(),
            host: "www.cloudflare.com".to_owned(),
            dest_ip: "104.16.132.229".to_owned(),
            dest_port: 443,
        });
        hub.flush().await;

        let (_, expected_name) = format_hourly_log_filename(ts);
        let content = tokio::fs::read_to_string(tmp_dir.join(expected_name))
            .await
            .unwrap();
        assert!(content.contains("|tcp|1|88|198.51.100.2|www.cloudflare.com|104.16.132.229|443\n"));

        let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
    }

    #[tokio::test]
    async fn test_session_lifecycle_open_delta_and_close_protobuf_batches() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let batches = Arc::new(Mutex::new(Vec::<DecodedAccessLogBatch>::new()));
        let batches_srv = Arc::clone(&batches);

        let server = tokio::spawn(async move {
            // 1. GET /soga/getConfig
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await.unwrap();
                let body = r#"{"success":true,"data":{"access_log_enable":true}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            // 2. Two POST /soga/submitAccessLog snapshots:
            //    Snapshot #1 while connection is open (`is_closed = false`, delta #1)
            //    Snapshot #2 after connection closes (`is_closed = true`, delta #2)
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = Vec::with_capacity(2048);
                let mut chunk = [0u8; 512];
                let mut hpos_opt = None;
                let mut total_opt = None;
                loop {
                    let n = sock.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if total_opt.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        hpos_opt = Some(pos);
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
                        total_opt = Some(pos + 4 + clen);
                    }
                    if let Some(exp) = total_opt
                        && buf.len() >= exp
                    {
                        break;
                    }
                }
                let hpos = hpos_opt.unwrap();
                let total = total_opt.unwrap();
                let decoded = decode_access_log_protobuf(&buf[hpos + 4..total]).unwrap();
                batches_srv.lock().push(decoded);

                let body = r#"{"success":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let conf_str = format!(
            "node_id=9\nwebapi_url=https://site.example.org/\nsoga_panel_url=http://{addr}\nsoga_panel_key=secret123"
        );
        let conf = Arc::new(load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap());
        let panel_svc = SogaPanelService::new(Arc::clone(&conf)).unwrap();
        assert!(panel_svc.poll_config_once().await.unwrap());

        let hub = AccessLogHub::new(conf, Some(panel_svc)).await.unwrap();
        let guard = hub
            .open_tcp_session(
                9,
                777,
                "203.0.113.9".parse().unwrap(),
                "api.openai.com",
                Some("104.18.33.45".parse().unwrap()),
                443,
            )
            .expect("session guard created when soga_panel access log is enabled");
        let cid = guard.conn_id();
        assert_ne!(cid, 0);

        // Window 1: transfer 1,000 B up / 5,000 B down while still open -> flush snapshot #1
        guard.add_upload(1_000);
        guard.add_download(5_000);
        hub.flush().await;

        // Window 2: transfer another 2,500 B up / 8,000 B down, then close with IdleTimeout -> flush snapshot #2
        guard.add_upload(2_500);
        guard.add_download(8_000);
        guard.close_with_reason(AccessLogCloseReason::IdleTimeout);
        assert_eq!(guard.conn().close_reason().as_str(), "idle timeout");
        drop(guard);
        hub.flush().await;

        // Subsequent flush has 0 active connections -> no 3rd HTTP POST!
        hub.flush().await;
        server.await.unwrap();

        let captured = batches.lock();
        assert_eq!(captured.len(), 2);

        let b1 = &captured[0];
        assert_eq!(b1.site_url, "https://site.example.org");
        assert_eq!(b1.entries.len(), 1);
        assert_eq!(b1.entries[0].conn_id, cid);
        assert!(!b1.entries[0].is_closed);
        assert_eq!(b1.entries[0].upload_bytes, 1_000);
        assert_eq!(b1.entries[0].download_bytes, 5_000);

        let b2 = &captured[1];
        assert_eq!(b2.entries.len(), 1);
        assert_eq!(b2.entries[0].conn_id, cid);
        assert!(b2.entries[0].is_closed);
        assert_eq!(b2.entries[0].upload_bytes, 2_500);
        assert_eq!(b2.entries[0].download_bytes, 8_000);

        hub.shutdown().await;
    }

    #[tokio::test]
    async fn test_clickhouse_mergetree_ddl_headers_and_jsoneachrow_batching() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured_srv = Arc::clone(&captured);

        let server = tokio::spawn(async move {
            // Expect 3 requests: CREATE DATABASE, CREATE TABLE, INSERT INTO... FORMAT JSONEachRow
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = Vec::with_capacity(4096);
                let mut chunk = [0u8; 1024];
                let mut total_expected = None;
                loop {
                    let n = sock.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if total_expected.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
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
                captured_srv
                    .lock()
                    .push(String::from_utf8_lossy(&buf).into_owned());
                sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            }
        });

        let conf_str = format!(
            "node_id=1\n\
             access_log_enable=true\n\
             access_log_mode=clickhouse\n\
             access_log_clickhouse_addr={addr}\n\
             access_log_clickhouse_database=soga_logs\n\
             access_log_clickhouse_table=conn_events\n\
             access_log_clickhouse_user=ch_admin\n\
             access_log_clickhouse_password=ch_secret\n\
             access_log_clickhouse_batch_size=2\n\
             access_log_clickhouse_auto_create=true"
        );
        let conf = Arc::new(load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap());
        let hub = AccessLogHub::new(conf, None).await.unwrap();

        hub.record(AccessLogRecord {
            timestamp_unix: 1_777_000_001,
            network: "tcp".to_owned(),
            node_id: 5,
            user_id: 77,
            user_ip: "203.0.113.1".to_owned(),
            host: "openai.com".to_owned(),
            dest_ip: "104.18.33.45".to_owned(),
            dest_port: 443,
        });
        hub.record(AccessLogRecord {
            timestamp_unix: 1_777_000_002,
            network: "udp".to_owned(),
            node_id: 5,
            user_id: 78,
            user_ip: "203.0.113.2".to_owned(),
            host: "dns.google".to_owned(),
            dest_ip: "8.8.8.8".to_owned(),
            dest_port: 443,
        });
        hub.flush().await;
        server.await.unwrap();

        let reqs = captured.lock();
        assert_eq!(reqs.len(), 3);
        for r in reqs.iter() {
            let lower = r.to_ascii_lowercase();
            assert!(lower.contains("x-clickhouse-user: ch_admin"));
            assert!(lower.contains("x-clickhouse-key: ch_secret"));
        }
        assert!(reqs[0].contains("CREATE DATABASE IF NOT EXISTS `soga_logs`"));
        assert!(reqs[1].contains("CREATE TABLE IF NOT EXISTS `soga_logs`.`conn_events`"));
        assert!(reqs[1].contains("time DateTime"));
        assert!(reqs[1].contains("node_id Int32"));
        assert!(reqs[1].contains("user_id Int64"));
        assert!(reqs[1].contains("ENGINE = MergeTree PARTITION BY toYYYYMMDD(time) ORDER BY (time, user_id)"));
        assert!(reqs[2].contains(
            "INSERT INTO `soga_logs`.`conn_events` (time, network, node_id, user_id, user_ip, host, dest_ip, dest_port) FORMAT JSONEachRow\n"
        ));
        assert!(reqs[2].contains(r#""time":1777000001"#));
        assert!(reqs[2].contains(r#""host":"openai.com""#));
        assert!(reqs[2].contains(r#""host":"dns.google""#));
        assert!(!reqs[2].contains(r#""timestamp":"#));
    }

    #[tokio::test]
    async fn test_push_active_conn_above_5000_does_not_trigger_immediate_http_storm() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let submit_posts = Arc::new(AtomicUsize::new(0));
        let submit_posts_srv = Arc::clone(&submit_posts);

        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let counter = Arc::clone(&submit_posts_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]);
                    let body = if head.starts_with("GET /soga/getConfig") {
                        r#"{"success":true,"data":{"access_log_enable":true}}"#
                    } else {
                        counter.fetch_add(1, Ordering::SeqCst);
                        r#"{"success":true}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let conf_str = format!(
            "node_id=1\nwebapi_url=https://site.test/\nsoga_panel_url=http://{addr}\nsoga_panel_key=k"
        );
        let conf = Arc::new(load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap());
        let panel_svc = SogaPanelService::new(Arc::clone(&conf)).unwrap();
        assert!(panel_svc.poll_config_once().await.unwrap());

        let hub = AccessLogHub::new(conf, Some(panel_svc)).await.unwrap();
        let mut guards = Vec::with_capacity(SOGA_PANEL_MAX_BATCH_SIZE + 50);
        for i in 0..(SOGA_PANEL_MAX_BATCH_SIZE + 50) {
            let g = hub
                .open_tcp_session(
                    1,
                    (i as u32) + 1,
                    "198.51.100.1".parse().unwrap(),
                    "example.com",
                    None,
                    443,
                )
                .unwrap();
            guards.push(g);
        }

        // Wait 80ms (< 30s periodic interval): ZERO submitAccessLog POSTs must have fired!
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            submit_posts.load(Ordering::SeqCst),
            0,
            ">= 5000 active connections must not trigger per-connection immediate HTTP POST storms"
        );

        drop(guards);
        hub.shutdown().await;
        srv_task.abort();
    }

    #[tokio::test]
    async fn test_panel_access_log_bounded_retry_queue_evicts_oldest_and_resends_in_order() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let fail_mode = Arc::new(AtomicBool::new(true));
        let fail_mode_srv = Arc::clone(&fail_mode);
        let received_batches = Arc::new(Mutex::new(Vec::<DecodedAccessLogBatch>::new()));
        let received_srv = Arc::clone(&received_batches);

        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let should_fail = fail_mode_srv.load(Ordering::SeqCst);
                let batches_out = Arc::clone(&received_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(2048);
                    let mut chunk = [0u8; 512];
                    let mut hpos_opt = None;
                    let mut total_opt = None;
                    loop {
                        let n = sock.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if total_opt.is_none()
                            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            hpos_opt = Some(pos);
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
                            total_opt = Some(pos + 4 + clen);
                        }
                        if let Some(exp) = total_opt
                            && buf.len() >= exp
                        {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf);
                    if head.starts_with("GET /soga/getConfig") {
                        let body = r#"{"success":true,"data":{"access_log_enable":true}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if should_fail {
                        let body = r#"{"success":false,"msg":"temporary upstream jitter"}"#;
                        let resp = format!(
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        if let (Some(hpos), Some(total)) = (hpos_opt, total_opt)
                            && let Ok(decoded) =
                                decode_access_log_protobuf(&buf[hpos + 4..total])
                        {
                            batches_out.lock().push(decoded);
                        }
                        let body = r#"{"success":true}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let conf_str = format!(
            "node_id=3\nwebapi_url=https://site.retry.test/\nsoga_panel_url=http://{addr}\nsoga_panel_key=k"
        );
        let conf = Arc::new(load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap());
        let panel_svc = SogaPanelService::new(Arc::clone(&conf)).unwrap();
        assert!(panel_svc.poll_config_once().await.unwrap());

        let hub = AccessLogHub::new(conf, Some(panel_svc)).await.unwrap();
        // Bound retry queue to 2 records to deterministically verify FIFO eviction of oldest entries
        hub.panel_retry_cap.store(2, AtomicOrdering::Relaxed);

        // Flush #1 while failing: user 101 & user 102 closed -> both buffered in retry queue (len = 2)
        for uid in [101u32, 102u32] {
            let g = hub
                .open_tcp_session(
                    3,
                    uid,
                    "203.0.113.1".parse().unwrap(),
                    format!("u{uid}.example.com"),
                    None,
                    443,
                )
                .unwrap();
            g.add_upload(u64::from(uid) * 10);
            drop(g);
        }
        hub.flush_panel_snapshot(false).await;
        assert_eq!(hub.panel_retry_queue.lock().len(), 2);

        // Flush #2 while still failing: user 103 arrives -> total 3 > cap 2 -> oldest (user 101) evicted!
        {
            let g = hub
                .open_tcp_session(
                    3,
                    103,
                    "203.0.113.1".parse().unwrap(),
                    "u103.example.com",
                    None,
                    443,
                )
                .unwrap();
            g.add_upload(1030);
            drop(g);
        }
        hub.flush_panel_snapshot(false).await;
        assert_eq!(hub.panel_retry_queue.lock().len(), 2);

        // Recover server and record user 104: cached [102, 103] MUST be sent BEFORE new [104]!
        fail_mode.store(false, Ordering::SeqCst);
        {
            let g = hub
                .open_tcp_session(
                    3,
                    104,
                    "203.0.113.1".parse().unwrap(),
                    "u104.example.com",
                    None,
                    443,
                )
                .unwrap();
            g.add_upload(1040);
            drop(g);
        }
        hub.flush_panel_snapshot(false).await;
        assert!(hub.panel_retry_queue.lock().is_empty());

        let delivered_uids: Vec<u32> = received_batches
            .lock()
            .iter()
            .flat_map(|b| b.entries.iter().map(|e| e.user_id as u32))
            .collect();
        assert_eq!(delivered_uids, vec![102, 103, 104]);

        hub.shutdown().await;
        srv_task.abort();
    }
}
