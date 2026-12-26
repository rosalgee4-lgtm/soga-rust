use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use time::{OffsetDateTime, UtcOffset};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::warn;

use crate::access_log::AccessLogRecord;
use crate::access_log::sink::{AccessLogSink, SinkBoxFuture};

/// 64 KiB ( = 65,536 B) user-space write buffer reducing syscall overhead.
pub const ACCESS_LOG_FILE_BUF_CAPACITY: usize = 64 * 1024;
/// Bounded local access log queue capacity (`0x2000` = 8,192 in).
pub const FILE_CHANNEL_CAPACITY: usize = 8_192;
const FILE_FLUSH_INTERVAL: Duration = Duration::from_secs(1);

enum FileWorkerCmd {
    Record(AccessLogRecord),
    Flush(oneshot::Sender<()>),
    Shutdown(oneshot::Sender<()>),
}

#[inline]
pub(crate) fn local_or_utc_datetime(timestamp_unix: i64) -> OffsetDateTime {
    let utc = OffsetDateTime::from_unix_timestamp(timestamp_unix)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH);
    if let Ok(local_offset) = UtcOffset::current_local_offset() {
        utc.to_offset(local_offset)
    } else {
        utc
    }
}

/// Computes the hourly rotation bucket (`unix_secs - (unix_secs % 3600)` in the active offset)
pub fn format_hourly_log_filename(timestamp_unix: i64) -> (i64, String) {
    let dt = local_or_utc_datetime(timestamp_unix);
    let hour_key = (dt.year() as i64) * 1_000_000
        + (dt.month() as i64) * 10_000
        + (dt.day() as i64) * 100
        + (dt.hour() as i64);
    let name = format!(
        "soga-access-{:04}-{:02}-{:02} {:02}:00:00.log",
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour()
    );
    (hour_key, name)
}

/// Deletes archived `soga-access-*.log` files in `dir` whose `mtime` is older than `retention`.
pub fn cleanup_expired_access_logs(dir: &Path, retention: Duration) -> usize {
    if retention.is_zero() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0usize;

    for entry in entries.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !fname.starts_with("soga-access-") || !fname.ends_with(".log") {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        if let Ok(modified) = meta.modified()
            && let Ok(age) = now.duration_since(modified)
            && age > retention
            && fs::remove_file(&path).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

struct RotatingWriterState {
    dir: PathBuf,
    retention: Duration,
    current_hour_key: Option<i64>,
    writer: Option<BufWriter<File>>,
    dirty: bool,
}

impl RotatingWriterState {
    fn new(dir: PathBuf, retention_hours: i64) -> Result<Self> {
        fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create access_log_dir '{}'", dir.display()))?;
        let retention = if retention_hours > 0 {
            Duration::from_secs((retention_hours as u64).saturating_mul(3600))
        } else {
            Duration::ZERO
        };
        let _ = cleanup_expired_access_logs(&dir, retention);

        Ok(Self {
            dir,
            retention,
            current_hour_key: None,
            writer: None,
            dirty: false,
        })
    }

    fn write_record(&mut self, rec: &AccessLogRecord) -> Result<()> {
        let (hour_key, filename) = format_hourly_log_filename(rec.timestamp_unix);

        if self.current_hour_key != Some(hour_key) || self.writer.is_none() {
            if let Some(ref mut prev) = self.writer {
                let _ = prev.flush();
            }
            let _ = cleanup_expired_access_logs(&self.dir, self.retention);

            let path = self.dir.join(filename);
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .with_context(|| format!("failed to open access log '{}'", path.display()))?;
            self.writer = Some(BufWriter::with_capacity(ACCESS_LOG_FILE_BUF_CAPACITY, file));
            self.current_hour_key = Some(hour_key);
        }

        let line = rec.format_pipe_line();
        if let Some(ref mut w) = self.writer {
            w.write_all(line.as_bytes())?;
            w.write_all(b"\n")?;
            self.dirty = true;
        }
        Ok(())
    }

    fn flush_if_dirty(&mut self) {
        if self.dirty
            && let Some(ref mut w) = self.writer
        {
            if let Err(err) = w.flush() {
                // template at (xref)
                warn!("flush access log failed: {err}");
            } else {
                self.dirty = false;
            }
        }
    }
}

/// Hourly rotating `64 KiB` buffered local file access log sink.
pub struct FileAccessLogSink {
    tx: mpsc::Sender<FileWorkerCmd>,
    dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
    worker: parking_lot::Mutex<Option<JoinHandle<()>>>,
}

impl FileAccessLogSink {
    pub fn new(dir: impl Into<PathBuf>, retention_hours: i64) -> Result<Self> {
        let dir_path = dir.into();
        let mut state = RotatingWriterState::new(dir_path, retention_hours)?;
        let (tx, mut rx) = mpsc::channel::<FileWorkerCmd>(FILE_CHANNEL_CAPACITY);
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let dropped_worker = std::sync::Arc::clone(&dropped);

        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(FILE_FLUSH_INTERVAL);
            ticker.tick().await;

            loop {
                tokio::select! {
                    maybe_cmd = rx.recv() => {
                        let Some(cmd) = maybe_cmd else {
                            state.flush_if_dirty();
                            break;
                        };
                        match cmd {
                            FileWorkerCmd::Record(rec) => {
                                if let Err(err) = state.write_record(&rec) {
                                    warn!("write local access log failed: {err}");
                                }
                                // Opportunistically drain queued records before flushing
                                while let Ok(next_cmd) = rx.try_recv() {
                                    match next_cmd {
                                        FileWorkerCmd::Record(r) => {
                                            if let Err(err) = state.write_record(&r) {
                                                warn!("write local access log failed: {err}");
                                            }
                                        }
                                        FileWorkerCmd::Flush(ack) => {
                                            state.flush_if_dirty();
                                            let _ = ack.send(());
                                        }
                                        FileWorkerCmd::Shutdown(ack) => {
                                            state.flush_if_dirty();
                                            let _ = ack.send(());
                                            return;
                                        }
                                    }
                                }
                            }
                            FileWorkerCmd::Flush(ack) => {
                                state.flush_if_dirty();
                                let _ = ack.send(());
                            }
                            FileWorkerCmd::Shutdown(ack) => {
                                state.flush_if_dirty();
                                let _ = ack.send(());
                                break;
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        state.flush_if_dirty();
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

impl AccessLogSink for FileAccessLogSink {
    fn mode_name(&self) -> &'static str {
        "local"
    }

    fn enqueue(&self, record: AccessLogRecord) {
        if self.tx.try_send(FileWorkerCmd::Record(record)).is_err() {
            self.dropped
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn flush<'a>(&'a self) -> SinkBoxFuture<'a, ()> {
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            if self.tx.send(FileWorkerCmd::Flush(tx)).await.is_ok() {
                let _ = rx.await;
            }
        })
    }

    fn shutdown<'a>(&'a self) -> SinkBoxFuture<'a, ()> {
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            if self.tx.send(FileWorkerCmd::Shutdown(tx)).await.is_ok() {
                let _ = rx.await;
            }
            let handle = self.worker.lock().take();
            if let Some(h) = handle {
                let _ = h.await;
            }
        })
    }
}
