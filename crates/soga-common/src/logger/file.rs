use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use tracing_subscriber::fmt::MakeWriter;

const ROLLING_BUF_CAPACITY: usize = 8 * 1024;
const MAIN_LOG_PREFIX: &str = "soga-";
const MAIN_LOG_SUFFIX: &str = ".log";
const MAIN_LOG_FILENAME_LEN: usize = 19; // "soga-YYYY-MM-DD.log"

const ACCESS_LOG_PREFIX: &str = "soga-access-";
const ACCESS_LOG_SUFFIX: &str = ":00:00.log";
const ACCESS_LOG_FILENAME_LEN: usize = 35; // "soga-access-YYYY-MM-DDTHH:00:00.log"

/// Normalize configured log directory string (`"false"` or empty disables file logging;
/// trailing `'/'` characters are stripped while preserving root `"/"`).
pub(crate) fn normalize_log_dir(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("false") {
        return None;
    }
    let stripped = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        Some(PathBuf::from("/"))
    } else {
        Some(PathBuf::from(stripped))
    }
}

/// Converts a UNIX epoch second timestamp to local `(year, month, day, hour, minute, second)`
/// using thread-safe `localtime_r` on Unix (avoiding multi-threaded `time::UtcOffset` issues).
pub fn local_ymdhms(unix_secs: i64) -> (i32, u8, u8, u8, u8, u8) {
    #[cfg(unix)]
    {
        let ts = unix_secs as libc::time_t;
        let mut tm = std::mem::MaybeUninit::<libc::tm>::zeroed();
        // SAFETY: `ts` and `tm` are valid stack pointers; `localtime_r` is thread-safe.
        let ptr = unsafe { libc::localtime_r(&ts, tm.as_mut_ptr()) };
        if !ptr.is_null() {
            // SAFETY: `localtime_r` returned non-null, so `tm` is initialized.
            let tm = unsafe { tm.assume_init() };
            let year = tm.tm_year.saturating_add(1900);
            let month = (tm.tm_mon + 1).clamp(1, 12) as u8;
            let day = tm.tm_mday.clamp(1, 31) as u8;
            let hour = tm.tm_hour.clamp(0, 23) as u8;
            let min = tm.tm_min.clamp(0, 59) as u8;
            let sec = tm.tm_sec.clamp(0, 60) as u8;
            return (year, month, day, hour, min, sec);
        }
    }

    let dt = time::OffsetDateTime::from_unix_timestamp(unix_secs)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    (
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
    )
}

pub(crate) fn current_unix_secs() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

struct OpenDailyFile {
    date: (i32, u8, u8),
    writer: BufWriter<File>,
}

struct RollingFileInner {
    dir: Option<PathBuf>,
    retention_days: u32,
    open_file: Option<OpenDailyFile>,
    failed_date: Option<(i32, u8, u8)>,
}

enum OpenOutcome {
    None,
    Opened(PathBuf),
    Failed(PathBuf, io::Error),
}

impl RollingFileInner {
    fn new(dir: Option<PathBuf>, retention_days: u32) -> Self {
        Self {
            dir,
            retention_days,
            open_file: None,
            failed_date: None,
        }
    }

    fn reconfigure(&mut self, dir: Option<PathBuf>, retention_days: u32) {
        if let Some(mut open) = self.open_file.take() {
            let _ = open.writer.flush();
        }
        self.dir = dir;
        self.retention_days = retention_days;
        self.failed_date = None;
    }

    fn write_at(&mut self, buf: &[u8], today: (i32, u8, u8)) -> OpenOutcome {
        let Some(ref dir) = self.dir else {
            return OpenOutcome::None;
        };

        let needs_rotate = match self.open_file {
            Some(ref current) => current.date != today,
            None => true,
        };

        let mut outcome = OpenOutcome::None;
        if needs_rotate {
            if let Some(mut prev) = self.open_file.take() {
                let _ = prev.writer.flush();
            }
            if self.failed_date == Some(today) {
                return OpenOutcome::None;
            }

            let file_path = dir.join(format!(
                "soga-{:04}-{:02}-{:02}.log",
                today.0, today.1, today.2
            ));
            let opened = fs::create_dir_all(dir).and_then(|()| {
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .write(true)
                    .open(&file_path)
            });

            match opened {
                Ok(file) => {
                    self.failed_date = None;
                    self.open_file = Some(OpenDailyFile {
                        date: today,
                        writer: BufWriter::with_capacity(ROLLING_BUF_CAPACITY, file),
                    });
                    outcome = OpenOutcome::Opened(file_path);
                }
                Err(err) => {
                    self.failed_date = Some(today);
                    return OpenOutcome::Failed(file_path, err);
                }
            }
        }

        if let Some(ref mut current) = self.open_file {
            let _ = current.writer.write_all(buf);
        }

        outcome
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(ref mut current) = self.open_file {
            current.writer.flush()?;
        }
        Ok(())
    }
}

/// Dual-destination writer writing formatted log records to an optional 8 KiB buffered
/// daily-rotating file (`{dir}/soga-YYYY-MM-DD.log`) and `stdout`.
#[derive(Clone)]
pub struct DualWriter {
    inner: Arc<Mutex<RollingFileInner>>,
    write_stdout: bool,
    emit_events: bool,
}

impl Default for DualWriter {
    fn default() -> Self {
        Self::new(None, 7)
    }
}

impl DualWriter {
    pub fn new(dir: Option<PathBuf>, retention_days: u32) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RollingFileInner::new(dir, retention_days))),
            write_stdout: true,
            emit_events: true,
        }
    }

    /// Builder switch allowing unit tests to silence `stdout` mirroring or recursive tracing events.
    pub fn with_stdout(mut self, enabled: bool) -> Self {
        self.write_stdout = enabled;
        self
    }

    pub fn with_events(mut self, enabled: bool) -> Self {
        self.emit_events = enabled;
        self
    }

    /// Hot-switches the target rolling log directory and retention days (`SIGUSR1` safe).
    pub fn reconfigure(&self, log_file_dir: &str, retention_days: u32) {
        let normalized = normalize_log_dir(log_file_dir);
        self.inner.lock().reconfigure(normalized, retention_days);
    }

    pub fn current_dir(&self) -> Option<PathBuf> {
        self.inner.lock().dir.clone()
    }

    pub fn retention_days(&self) -> u32 {
        self.inner.lock().retention_days
    }

    /// Writes a log buffer using an explicit `(year, month, day)` local date (exposed for testing
    /// midnight rotation deterministically).
    pub fn write_with_date(&self, buf: &[u8], date: (i32, u8, u8)) -> io::Result<usize> {
        let outcome = {
            let mut guard = self.inner.lock();
            guard.write_at(buf, date)
        };

        if self.write_stdout {
            let stdout = io::stdout();
            let mut out_lock = stdout.lock();
            out_lock.write_all(buf)?;
        }

        if self.emit_events {
            match outcome {
                OpenOutcome::None => {}
                OpenOutcome::Opened(path) => {
                    // Verified: "INFO log file:..." (file.rs:61)
                    tracing::info!("log file: {}", path.display());
                }
                OpenOutcome::Failed(path, err) => {
                    // Verified: "ERROR open log file... failed:..." (file.rs:65)
                    tracing::error!("open log file {} failed: {}", path.display(), err);
                }
            }
        }

        Ok(buf.len())
    }

    pub fn flush_all(&self) -> io::Result<()> {
        let file_res = self.inner.lock().flush();
        let stdout_res = if self.write_stdout {
            io::stdout().flush()
        } else {
            Ok(())
        };
        file_res.and(stdout_res)
    }
}

impl Write for DualWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let (y, m, d, _, _, _) = local_ymdhms(current_unix_secs());
        self.write_with_date(buf, (y, m, d))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_all()
    }
}

impl<'a> MakeWriter<'a> for DualWriter {
    type Writer = DualWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn parse_two_digits(b: &[u8]) -> Option<u8> {
    if b.len() != 2 || !b[0].is_ascii_digit() || !b[1].is_ascii_digit() {
        return None;
    }
    Some((b[0] - b'0') * 10 + (b[1] - b'0'))
}

fn parse_four_digits(b: &[u8]) -> Option<i32> {
    if b.len() != 4 || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(
        i32::from(b[0] - b'0') * 1000
            + i32::from(b[1] - b'0') * 100
            + i32::from(b[2] - b'0') * 10
            + i32::from(b[3] - b'0'),
    )
}

fn validate_ymd(year: i32, month: u8, day: u8) -> bool {
    let Ok(m) = time::Month::try_from(month) else {
        return false;
    };
    time::Date::from_calendar_date(year, m, day).is_ok()
}

/// Parses exact `soga-YYYY-MM-DD.log` (19 bytes) filenames into `(year, month, day)`.
pub(crate) fn parse_main_log_filename(name: &str) -> Option<(i32, u8, u8)> {
    if name.len() != MAIN_LOG_FILENAME_LEN {
        return None;
    }
    let mid = name
        .strip_prefix(MAIN_LOG_PREFIX)?
        .strip_suffix(MAIN_LOG_SUFFIX)?;
    let b = mid.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let year = parse_four_digits(&b[0..4])?;
    let month = parse_two_digits(&b[5..7])?;
    let day = parse_two_digits(&b[8..10])?;
    if !validate_ymd(year, month, day) {
        return None;
    }
    Some((year, month, day))
}

/// Parses exact `soga-access-YYYY-MM-DDTHH:00:00.log` (and legacy space separator)
/// filenames into `(year, month, day, hour)`.
pub(crate) fn parse_access_log_filename(name: &str) -> Option<(i32, u8, u8, u8)> {
    if name.len() != ACCESS_LOG_FILENAME_LEN {
        return None;
    }
    let mid = name
        .strip_prefix(ACCESS_LOG_PREFIX)?
        .strip_suffix(ACCESS_LOG_SUFFIX)?;
    let b = mid.as_bytes();
    if b.len() != 13 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b' ') {
        return None;
    }
    let year = parse_four_digits(&b[0..4])?;
    let month = parse_two_digits(&b[5..7])?;
    let day = parse_two_digits(&b[8..10])?;
    let hour = parse_two_digits(&b[11..13])?;
    if hour > 23 || !validate_ymd(year, month, day) {
        return None;
    }
    Some((year, month, day, hour))
}

pub(crate) fn cleanup_logs_at(
    log_file_dir: &Path,
    log_retention_days: u32,
    access_log_dir: Option<&Path>,
    access_retention_hours: u32,
    now_unix_secs: i64,
) -> anyhow::Result<usize> {
    let mut removed = 0usize;

    if log_retention_days > 0
        && let Some(dir_str) = log_file_dir.to_str()
        && normalize_log_dir(dir_str).is_some()
    {
        let cutoff_secs = now_unix_secs.saturating_sub(i64::from(log_retention_days) * 86_400);
        let (cy, cm, cd, _, _, _) = local_ymdhms(cutoff_secs);
        let cutoff_ymd = (cy, cm, cd);

        match fs::read_dir(log_file_dir) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_dir() {
                        continue;
                    }
                    let file_name = entry.file_name();
                    let Some(name_str) = file_name.to_str() else {
                        continue;
                    };
                    let Some(file_ymd) = parse_main_log_filename(name_str) else {
                        continue;
                    };
                    if file_ymd < cutoff_ymd {
                        let path = entry.path();
                        match fs::remove_file(&path) {
                            Ok(()) => {
                                removed += 1;
                                // Verified: "INFO remove log file: soga-2020-01-01.log"
                                tracing::info!("remove log file: {}", name_str);
                            }
                            Err(err) => {
                                // Matches file.rs:92 WARN level (`meta@`)
                                tracing::warn!("remove log file {} failed: {}", name_str, err);
                            }
                        }
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }

    if access_retention_hours > 0
        && let Some(access_dir) = access_log_dir
        && !access_dir.as_os_str().is_empty()
        && access_dir
            .to_str()
            .is_none_or(|s| normalize_log_dir(s).is_some())
    {
        let cutoff_secs = now_unix_secs.saturating_sub(i64::from(access_retention_hours) * 3_600);
        let (cy, cm, cd, ch, _, _) = local_ymdhms(cutoff_secs);
        let cutoff_ymdh = (cy, cm, cd, ch);

        match fs::read_dir(access_dir) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_dir() {
                        continue;
                    }
                    let file_name = entry.file_name();
                    let Some(name_str) = file_name.to_str() else {
                        continue;
                    };
                    let Some(file_ymdh) = parse_access_log_filename(name_str) else {
                        continue;
                    };
                    if file_ymdh < cutoff_ymdh {
                        let path = entry.path();
                        match fs::remove_file(&path) {
                            Ok(()) => {
                                removed += 1;
                                // Matches file.rs:91 INFO level ("remove access log file:...")
                                tracing::info!("remove access log file: {}", name_str);
                            }
                            Err(err) => {
                                // Matches file.rs:92 WARN level (`meta@`)
                                tracing::warn!(
                                    "remove access log file {} failed: {}",
                                    name_str,
                                    err
                                );
                            }
                        }
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }

    Ok(removed)
}

/// Prunes expired main logs (`soga-YYYY-MM-DD.log`) older than `log_retention_days`
/// and local access logs (`soga-access-YYYY-MM-DDTHH:00:00.log`) older than
/// `access_retention_hours`. Returns the number of deleted files.
pub fn cleanup_logs(
    log_file_dir: &Path,
    log_retention_days: u32,
    access_log_dir: Option<&Path>,
    access_retention_hours: u32,
) -> anyhow::Result<usize> {
    let now_secs = crate::ntp::now_secs() as i64;
    cleanup_logs_at(
        log_file_dir,
        log_retention_days,
        access_log_dir,
        access_retention_hours,
        now_secs,
    )
}
