pub mod file;

use std::fmt;
use std::io::IsTerminal;
use std::str::FromStr;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::Context;
use parking_lot::Mutex;
use tracing::{Event, Level, Subscriber};
use tracing_appender::non_blocking::{NonBlockingBuilder, WorkerGuard};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Registry, reload};

pub use self::file::{DualWriter, cleanup_logs, local_ymdhms};

const NON_BLOCKING_QUEUE_CAPACITY: usize = 128_000;

/// Supported soga runtime log levels (`"error"`, `"warn"`, `"info"`, `"debug"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
}

impl LogLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }

    /// Parses a `log_level` configuration value, strictly recognizing `"error" | "warn" | "info" | "debug"`
    /// and falling back to `Info` on any other value.
    pub fn from_conf_str(s: &str) -> Self {
        s.parse::<Self>().unwrap_or(Self::Info)
    }

    /// Formats the `tracing_subscriber::EnvFilter` directive silencing third-party crates
    /// while enabling the `soga*` crate namespace at `self`.
    pub fn filter_directive(self) -> String {
        format!("off,soga={self}")
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseLogLevelError(pub String);

impl fmt::Display for ParseLogLevelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown log level '{}'", self.0)
    }
}

impl std::error::Error for ParseLogLevelError {}

impl FromStr for LogLevel {
    type Err = ParseLogLevelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "error" => Ok(Self::Error),
            "warn" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            _ => Err(ParseLogLevelError(s.to_owned())),
        }
    }
}

/// Parses `log_level` strictly against `"error" | "warn" | "info" | "debug"`, falling back to `Info`.
pub fn parse_log_level(s: &str) -> LogLevel {
    LogLevel::from_conf_str(s)
}

/// Returns `true` iff `stdout` is an interactive terminal AND `NO_COLOR` is unset,
/// guaranteeing piped/container-redirected logs never contain `\x1b[...m` ANSI escapes.
pub fn ansi_enabled() -> bool {
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

type ReloadFilterHandle = reload::Handle<EnvFilter, Registry>;

struct GlobalLogger {
    reload_handle: ReloadFilterHandle,
    dual_writer: DualWriter,
    worker_guard: Mutex<Option<WorkerGuard>>,
}

static GLOBAL_LOGGER: OnceLock<GlobalLogger> = OnceLock::new();

/// Guard handle that flushes buffered file/stdout writers (and optionally drains the
/// `tracing-appender` background worker within a bounded timeout) on drop.
pub struct LoggerGuard {
    shutdown_worker: bool,
}

impl LoggerGuard {
    /// Creates a guard that flushes the global `DualWriter` on drop without terminating
    /// the background worker thread.
    pub fn new() -> Self {
        Self {
            shutdown_worker: false,
        }
    }

    /// Creates a process-exit guard that takes and drops the global `WorkerGuard` within a
    /// bounded 1-second timeout to drain queued messages before `main` exits.
    pub fn process_exit_guard() -> Self {
        Self {
            shutdown_worker: true,
        }
    }

    pub fn flush(&self) {
        flush();
    }
}

impl Default for LoggerGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for LoggerGuard {
    fn drop(&mut self) {
        if self.shutdown_worker
            && let Some(global) = GLOBAL_LOGGER.get()
            && let Some(guard) = global.worker_guard.lock().take()
        {
            let (tx, rx) = crossbeam_channel::bounded(1);
            let join_res = std::thread::Builder::new()
                .name("soga-log-drain".to_owned())
                .spawn(move || {
                    drop(guard);
                    let _ = tx.send(());
                });
            if join_res.is_ok() {
                let _ = rx.recv_timeout(Duration::from_secs(1));
            }
        }
        flush();
    }
}

/// Flushes the global `DualWriter` file buffer and `stdout`.
pub fn flush() {
    if let Some(global) = GLOBAL_LOGGER.get() {
        let _ = global.dual_writer.flush_all();
    }
}

/// Custom event formatter matching `soga v3.1.0` output ():
/// `YYYY-MM-DD HH:MM:SS <5-char right-aligned level> <message>` in local time with no target.
struct SogaEventFormatter {
    ansi: bool,
}

impl SogaEventFormatter {
    fn level_label(level: &Level) -> (&'static str, &'static str) {
        match *level {
            Level::TRACE => ("TRACE", "\x1b[35m"),
            Level::DEBUG => ("DEBUG", "\x1b[34m"),
            Level::INFO => (" INFO", "\x1b[32m"),
            Level::WARN => (" WARN", "\x1b[33m"),
            Level::ERROR => ("ERROR", "\x1b[31m"),
        }
    }

    fn format_timestamp(unix_secs: i64) -> String {
        let (y, m, d, hh, mm, ss) = file::local_ymdhms(unix_secs);
        format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}")
    }
}

impl<S, N> FormatEvent<S, N> for SogaEventFormatter
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let ts = Self::format_timestamp(file::current_unix_secs());
        let (label, color) = Self::level_label(event.metadata().level());
        if self.ansi {
            write!(writer, "{ts} {color}{label}\x1b[0m ")?;
        } else {
            write!(writer, "{ts} {label} ")?;
        }
        ctx.format_fields(writer.by_ref(), event)?;
        writeln!(writer)
    }
}

fn init_or_get_global() -> anyhow::Result<&'static GlobalLogger> {
    if let Some(existing) = GLOBAL_LOGGER.get() {
        return Ok(existing);
    }

    let initial_filter = EnvFilter::try_new(LogLevel::Info.filter_directive())
        .context("failed to build initial EnvFilter")?;
    let (filter_layer, reload_handle) = reload::Layer::new(initial_filter);

    let dual_writer = DualWriter::new(None, 7);
    let (non_blocking, worker_guard) = NonBlockingBuilder::default()
        .buffered_lines_limit(NON_BLOCKING_QUEUE_CAPACITY)
        .lossy(false)
        .finish(dual_writer.clone());

    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_writer(non_blocking)
        .event_format(SogaEventFormatter {
            ansi: ansi_enabled(),
        });

    // Ignore error if an external test harness already set a global subscriber.
    let _ = Registry::default()
        .with(filter_layer)
        .with(fmt_layer)
        .try_init();

    let logger = GlobalLogger {
        reload_handle,
        dual_writer,
        worker_guard: Mutex::new(Some(worker_guard)),
    };

    let _ = GLOBAL_LOGGER.set(logger);
    Ok(GLOBAL_LOGGER.get().expect("GLOBAL_LOGGER initialized"))
}

/// Early boot logger initialization (`off,soga=info`, stdout-only until [`apply_conf`] is called).
/// Safe and idempotent if called more than once.
pub fn init_early() -> anyhow::Result<()> {
    let global = init_or_get_global()?;
    let filter = EnvFilter::try_new(LogLevel::Info.filter_directive())
        .context("failed to build early EnvFilter")?;
    global
        .reload_handle
        .reload(filter)
        .context("failed to reload early log filter")?;
    Ok(())
}

/// Hot-reloads the `tracing` filter directive (`off,soga={level}`) and reconfigures
/// the daily rolling log directory and retention period without panicking on repeated
/// `SIGUSR1` reloads.
pub fn apply_conf(level: &str, log_file_dir: &str, retention_days: u32) -> anyhow::Result<()> {
    let global = init_or_get_global()?;

    let parsed_level = LogLevel::from_conf_str(level);
    let directive = parsed_level.filter_directive();
    let new_filter = EnvFilter::try_new(&directive)
        .with_context(|| format!("invalid log filter directive '{directive}'"))?;

    global
        .reload_handle
        .reload(new_filter)
        .context("failed to hot-reload tracing filter")?;

    global.dual_writer.reconfigure(log_file_dir, retention_days);

    if retention_days > 0
        && let Some(dir) = global.dual_writer.current_dir()
    {
        let _ = cleanup_logs(&dir, retention_days, None, 0);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "soga_common_logger_test_{}_{}_{}",
                tag,
                std::process::id(),
                id
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_log_level_parse_display_and_ansi_enabled() {
        assert_eq!("ERROR".parse::<LogLevel>().unwrap(), LogLevel::Error);
        assert_eq!("Warn".parse::<LogLevel>().unwrap(), LogLevel::Warn);
        assert_eq!("info".parse::<LogLevel>().unwrap(), LogLevel::Info);
        assert_eq!("DEBUG".parse::<LogLevel>().unwrap(), LogLevel::Debug);

        for non_standard in ["off", "none", "false", "trace", "warning", "err", "bogus"] {
            assert!(
                non_standard.parse::<LogLevel>().is_err(),
                "expected strict rejection for '{non_standard}'"
            );
            assert_eq!(parse_log_level(non_standard), LogLevel::Info);
            assert_eq!(LogLevel::from_conf_str(non_standard), LogLevel::Info);
        }

        assert_eq!(LogLevel::Debug.filter_directive(), "off,soga=debug");
        assert_eq!(LogLevel::Error.filter_directive(), "off,soga=error");

        if !std::io::stdout().is_terminal() {
            assert!(!ansi_enabled(), "non-TTY stdout must never emit ANSI codes");
        }
    }

    #[test]
    fn test_dual_writer_daily_rotation_and_hot_reconfigure() {
        let dir1 = TempTestDir::new("rot1");
        let dir2 = TempTestDir::new("rot2");

        let mut writer = DualWriter::new(Some(dir1.path().to_path_buf()), 7)
            .with_stdout(false)
            .with_events(false);

        writer
            .write_with_date(b"day1-line1\n", (2026, 3, 25))
            .expect("write day1");
        writer
            .write_with_date(b"day1-line2\n", (2026, 3, 25))
            .expect("write day1 again");
        writer.flush().expect("flush day1");

        let f1 = dir1.path().join("soga-2026-03-25.log");
        assert_eq!(
            fs::read_to_string(&f1).expect("read day1"),
            "day1-line1\nday1-line2\n"
        );

        // Cross midnight -> new daily file opened automatically
        writer
            .write_with_date(b"day2-line1\n", (2026, 3, 26))
            .expect("write day2");
        writer.flush().expect("flush day2");

        let f2 = dir1.path().join("soga-2026-03-26.log");
        assert_eq!(fs::read_to_string(&f2).expect("read day2"), "day2-line1\n");

        // Hot-switch directory (simulating SIGUSR1)
        writer.reconfigure(dir2.path().to_str().unwrap(), 14);
        assert_eq!(writer.retention_days(), 14);
        writer
            .write_with_date(b"dir2-line1\n", (2026, 3, 26))
            .expect("write dir2");
        writer.flush().expect("flush dir2");

        let f3 = dir2.path().join("soga-2026-03-26.log");
        assert_eq!(fs::read_to_string(&f3).expect("read dir2"), "dir2-line1\n");

        // Disable file logging via "false"
        writer.reconfigure("false", 7);
        assert!(writer.current_dir().is_none());
        writer
            .write_with_date(b"stdout-only\n", (2026, 3, 27))
            .expect("write disabled");
    }

    #[test]
    fn test_cleanup_logs_prunes_expired_main_and_access_logs_only() {
        let main_dir = TempTestDir::new("clean_main");
        let access_dir = TempTestDir::new("clean_access");

        // Fixed reference epoch: 2026-05-10 15:30:00 UTC -> compute local YMDH for test files
        let ref_epoch: i64 = 1_778_427_000;
        let (ry, rm, rd, _, _, _) = file::local_ymdhms(ref_epoch);
        let (old_y, old_m, old_d, _, _, _) = file::local_ymdhms(ref_epoch - 10 * 86_400);
        let (edge_y, edge_m, edge_d, _, _, _) = file::local_ymdhms(ref_epoch - 7 * 86_400);
        let (keep_y, keep_m, keep_d, _, _, _) = file::local_ymdhms(ref_epoch - 2 * 86_400);

        let expired_main = main_dir
            .path()
            .join(format!("soga-{old_y:04}-{old_m:02}-{old_d:02}.log"));
        let boundary_main = main_dir
            .path()
            .join(format!("soga-{edge_y:04}-{edge_m:02}-{edge_d:02}.log"));
        let recent_main = main_dir
            .path()
            .join(format!("soga-{keep_y:04}-{keep_m:02}-{keep_d:02}.log"));
        let today_main = main_dir
            .path()
            .join(format!("soga-{ry:04}-{rm:02}-{rd:02}.log"));
        let unrelated_file = main_dir.path().join("soga.conf");
        let bogus_log = main_dir.path().join("soga-2020-99-99.log");

        for p in [
            &expired_main,
            &boundary_main,
            &recent_main,
            &today_main,
            &unrelated_file,
            &bogus_log,
        ] {
            fs::write(p, b"test").expect("create main test file");
        }

        let (a_old_y, a_old_m, a_old_d, a_old_h, _, _) =
            file::local_ymdhms(ref_epoch - 80 * 3_600);
        let (a_edge_y, a_edge_m, a_edge_d, a_edge_h, _, _) =
            file::local_ymdhms(ref_epoch - 72 * 3_600);
        let (a_keep_y, a_keep_m, a_keep_d, a_keep_h, _, _) =
            file::local_ymdhms(ref_epoch - 12 * 3_600);

        let expired_access = access_dir.path().join(format!(
            "soga-access-{a_old_y:04}-{a_old_m:02}-{a_old_d:02}T{a_old_h:02}:00:00.log"
        ));
        let boundary_access = access_dir.path().join(format!(
            "soga-access-{a_edge_y:04}-{a_edge_m:02}-{a_edge_d:02}T{a_edge_h:02}:00:00.log"
        ));
        let recent_access = access_dir.path().join(format!(
            "soga-access-{a_keep_y:04}-{a_keep_m:02}-{a_keep_d:02}T{a_keep_h:02}:00:00.log"
        ));
        let invalid_access = access_dir
            .path()
            .join("soga-access-2020-01-01T25:00:00.log");

        for p in [
            &expired_access,
            &boundary_access,
            &recent_access,
            &invalid_access,
        ] {
            fs::write(p, b"access").expect("create access test file");
        }

        let deleted = file::cleanup_logs_at(
            main_dir.path(),
            7,
            Some(access_dir.path()),
            72,
            ref_epoch,
        )
        .expect("cleanup_logs_at");

        assert_eq!(deleted, 2);
        assert!(!expired_main.exists(), "10-day-old main log must be pruned");
        assert!(boundary_main.exists(), "exact cutoff date must be kept");
        assert!(recent_main.exists());
        assert!(today_main.exists());
        assert!(unrelated_file.exists());
        assert!(bogus_log.exists());

        assert!(
            !expired_access.exists(),
            "80-hour-old access log must be pruned"
        );
        assert!(boundary_access.exists(), "exact cutoff hour must be kept");
        assert!(recent_access.exists());
        assert!(invalid_access.exists());
    }

    #[test]
    fn test_init_early_and_repeated_apply_conf_no_panic() {
        let dir1 = TempTestDir::new("reload1");
        let dir2 = TempTestDir::new("reload2");

        init_early().expect("first init_early");
        init_early().expect("second idempotent init_early");

        apply_conf("debug", dir1.path().to_str().unwrap(), 7).expect("apply_conf debug");
        apply_conf("warn", dir2.path().to_str().unwrap(), 3).expect("apply_conf warn SIGUSR1");
        apply_conf("trace", "false", 0).expect("apply_conf disable file");
        apply_conf("error", "", 7).expect("apply_conf error");

        let guard = LoggerGuard::new();
        guard.flush();
    }

    #[test]
    fn test_soga_event_formatter_exact_layout_and_level_padding() {
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone, Default)]
        struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

        struct CaptureGuard(Arc<Mutex<Vec<u8>>>);

        impl std::io::Write for CaptureGuard {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> MakeWriter<'a> for CaptureWriter {
            type Writer = CaptureGuard;
            fn make_writer(&'a self) -> Self::Writer {
                CaptureGuard(Arc::clone(&self.0))
            }
        }

        let buf = CaptureWriter::default();
        let subscriber = Registry::default().with(
            tracing_subscriber::fmt::layer()
                .with_writer(buf.clone())
                .event_format(SogaEventFormatter { ansi: false }),
        );

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("soga v3.1.0");
            tracing::warn!("pull failed");
            tracing::error!("flag needs an argument: -h");
            tracing::debug!("raise open files limit 1024 -> 524288");
        });

        let out = String::from_utf8(buf.0.lock().unwrap().clone()).expect("utf8");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].ends_with("  INFO soga v3.1.0"), "line={}", lines[0]);
        assert!(lines[1].ends_with("  WARN pull failed"), "line={}", lines[1]);
        assert!(
            lines[2].ends_with(" ERROR flag needs an argument: -h"),
            "line={}",
            lines[2]
        );
        assert!(
            lines[3].ends_with(" DEBUG raise open files limit 1024 -> 524288"),
            "line={}",
            lines[3]
        );
        for line in lines {
            // "YYYY-MM-DD HH:MM:SS <5-char level> <msg>" -> no 'T', no target
            assert_eq!(&line[10..11], " ");
            assert_eq!(&line[19..20], " ");
            assert_eq!(&line[25..26], " ");
            assert!(!line.contains("soga_common"));
        }
    }
}
