mod app;
mod runner;

use std::ffi::OsStr;
use std::num::NonZeroUsize;
use std::sync::Arc;

use soga_common::logger::{self, LoggerGuard};
use soga_config::{
    CliArgs, EXIT_CODE_CLI_ERROR, EXIT_CODE_CONFIG_ERROR, EXIT_CODE_OK, SOGA_VERSION,
};

#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(target_os = "linux")]
#[repr(transparent)]
pub struct JemallocConfPtr(pub *const std::ffi::c_char);

#[cfg(target_os = "linux")]
// SAFETY: Holds an immutable `'static` pointer to a NUL-terminated C string read by jemalloc initialization.
unsafe impl Sync for JemallocConfPtr {}

/// `soga v3.1.0` jemalloc memory/CPU tuning (`soga` / `*`, `jemalloc 5.4.0`):
/// - `background_thread:true`: asynchronous background page purging (`jemalloc_bg_thd`) off Tokio worker threads
/// - `dirty_decay_ms:10`: return dirty freed pages to Linux kernel after 10ms (vs 10,000ms default)
/// - `muzzy_decay_ms:0`: disable lazy muzzy retention so RSS drops immediately after traffic bursts
/// - `narenas:8`: cap arena count at 8 instead of `4 * num_cpus` to prevent multi-core arena RSS bloat
#[cfg(target_os = "linux")]
#[allow(non_upper_case_globals)]
#[unsafe(export_name = "_rjem_malloc_conf")]
pub static malloc_conf: JemallocConfPtr = JemallocConfPtr(
    c"background_thread:true,dirty_decay_ms:10,muzzy_decay_ms:0,narenas:8".as_ptr(),
);

/// Categorized CLI dispatch decision produced during Stage 2 of the bootstrap pipeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliAction {
    /// Proceed with normal daemon startup using parsed [`CliArgs`].
    Run(CliArgs),
    /// Print `SOGA_VERSION` (`3.1.0`) and exit with [`EXIT_CODE_OK`] (`0`).
    PrintVersion,
    /// Log CLI parse error via `tracing::error!` and exit with [`EXIT_CODE_CLI_ERROR`] (`2`).
    CliError(String),
}

/// Resolves command-line arguments (including `argv[0]`) into a [`CliAction`].
///
/// Note: [`soga_config::parse_cli_args`] consumes `argv[0]` internally, so callers must pass
/// the full argument iterator starting with the program name (e.g. `std::env::args_os()`).
pub fn resolve_cli_action<I, S>(args: I) -> CliAction
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    match soga_config::parse_cli_args(args) {
        Ok(cli) => {
            if cli.version {
                return CliAction::PrintVersion;
            }
            if cli.worker_threads == Some(0) {
                return CliAction::CliError(
                    "invalid -worker-threads: 0: worker threads must be at least 1".to_owned(),
                );
            }
            CliAction::Run(cli)
        }
        // Verified: `-h`, `--help`, `-V` are NOT special-cased;
        // they produce "flag needs an argument: -..." (or "flag provided but not defined: -..." with a value).
        Err(err) => CliAction::CliError(err.to_string()),
    }
}

/// Computes the Tokio worker thread count (`cli.worker_threads.unwrap_or(max(8, 2 * num_cpus))`).
pub fn resolve_worker_threads(configured: Option<usize>) -> usize {
    match configured {
        Some(threads) if threads > 0 => threads,
        _ => std::thread::available_parallelism()
            .map(NonZeroUsize::get)
            .unwrap_or(1)
            .saturating_mul(2)
            .max(8),
    }
}

#[allow(deprecated)]
fn install_rustls_ring_provider() -> anyhow::Result<()> {
    if rustls::crypto::CryptoProvider::get_default().is_none()
        && rustls::crypto::ring::default_provider()
            .install_default()
            .is_err()
        && rustls::crypto::CryptoProvider::get_default().is_none()
    {
        anyhow::bail!("failed to install default rustls ring CryptoProvider");
    }
    Ok(())
}

/// Executes the 10-stage `soga v3.1.0` bootstrap sequence and returns the
/// process exit code (`0`, `1`, or `2`) while ensuring [`LoggerGuard`] drains before exit.
fn bootstrap() -> i32 {
    // Stage 1: Initialize early console tracing logger (`off,soga=info`) and bind the
    // bounded-timeout process-exit drain guard so every exit path flushes queued logs.
    let _ = logger::init_early();
    let _log_guard = LoggerGuard::process_exit_guard();

    // Stage 2: Parse CLI arguments (`soga_config::parse_cli_args` skips `argv[0]` internally).
    let cli = match resolve_cli_action(std::env::args_os()) {
        CliAction::PrintVersion => {
            println!("{SOGA_VERSION}");
            return EXIT_CODE_OK;
        }
        CliAction::CliError(msg) => {
            // Verified: logged to stdout as ERROR with no usage text and no stderr output.
            tracing::error!("{msg}");
            return EXIT_CODE_CLI_ERROR;
        }
        CliAction::Run(cli) => cli,
    };

    // Stage 3: Emit release startup banner (`"soga v3.1.0"`, INFO verified).
    tracing::info!("soga v{SOGA_VERSION}");

    // Stage 4: Load & validate configuration from disk, environment variables, and CLI overrides.
    let conf = match soga_config::load(&cli) {
        Ok(conf) => conf,
        Err(err) => {
            // Verified: stdout only ERROR, exit 1 (no stderr output).
            tracing::error!("load config failed: {err:#}");
            return EXIT_CODE_CONFIG_ERROR;
        }
    };

    // Stage 5: Apply formal dual-destination logger configuration (`log_level`, `log_file_dir`,
    // `log_file_retention_days`), holding `_log_guard` alive until `bootstrap()` returns.
    let retention_days =
        u32::try_from(conf.log.log_file_retention_days.max(0)).unwrap_or(u32::MAX);
    if let Err(err) = logger::apply_conf(
        &conf.log.log_level,
        &conf.log.log_file_dir,
        retention_days,
    ) {
        tracing::warn!("apply logger config failed: {err:#}");
    }

    // Stage 6: Raise process open-file descriptor soft limit (`RLIMIT_NOFILE`) non-fatally.
    app::raise_open_files_limit();

    // Stage 7: Install global `rustlsring` CryptoProvider.
    if let Err(err) = install_rustls_ring_provider() {
        tracing::error!("{err:#}");
        return EXIT_CODE_CONFIG_ERROR;
    }

    // Stage 8: Build multi-threaded Tokio runtime (`max(8, 2 * num_cpus)` default workers).
    let worker_threads = resolve_worker_threads(cli.worker_threads);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .thread_name("soga-worker")
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            tracing::error!("build tokio runtime failed: {err:#}");
            return EXIT_CODE_CONFIG_ERROR;
        }
    };

    // Stage 9: Run top-level async supervisor until termination signal or fatal startup error.
    let run_result = runtime.block_on(app::run(cli, Arc::new(conf)));
    if let Err(err) = run_result {
        tracing::error!("soga startup failed: {err:#}");
        drop(runtime);
        return EXIT_CODE_CONFIG_ERROR;
    }

    // Stage 10: Emit shutdown marker (`INFO soga exit`, verified), drop Tokio runtime, and flush logger guard cleanly.
    tracing::info!("soga exit");
    drop(runtime);
    EXIT_CODE_OK
}

fn main() {
    let exit_code = bootstrap();
    std::process::exit(exit_code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_cli_action_help_version_errors_and_preserve_first_flag() {
        // Verified: -h, --help, -V report "flag needs an argument" (exit 2)
        assert_eq!(
            resolve_cli_action(["soga", "-h"]),
            CliAction::CliError("flag needs an argument: -h".to_owned())
        );
        assert_eq!(
            resolve_cli_action(["soga", "--help"]),
            CliAction::CliError("flag needs an argument: -help".to_owned())
        );
        assert_eq!(
            resolve_cli_action(["soga", "-V"]),
            CliAction::CliError("flag needs an argument: -V".to_owned())
        );
        assert_eq!(
            resolve_cli_action(["soga", "--x"]),
            CliAction::CliError("flag needs an argument: -x".to_owned())
        );
        assert_eq!(
            resolve_cli_action(["soga", "--x=1"]),
            CliAction::CliError("flag provided but not defined: -x".to_owned())
        );

        // Version flags exit 0
        assert_eq!(resolve_cli_action(["soga", "-v"]), CliAction::PrintVersion);
        assert_eq!(
            resolve_cli_action(["soga", "--version"]),
            CliAction::PrintVersion
        );
        assert_eq!(
            resolve_cli_action(["soga", "-version"]),
            CliAction::PrintVersion
        );

        // `-v=false` continues normal execution
        match resolve_cli_action(["soga", "-v=false", "-c", "/tmp/test_soga.conf"]) {
            CliAction::Run(cli) => {
                assert!(!cli.version);
                assert_eq!(cli.config_path, "/tmp/test_soga.conf");
            }
            other => panic!("expected CliAction::Run, got {other:?}"),
        }

        // Valid CLI flags preserve the very first flag after argv[0]
        match resolve_cli_action([
            "soga",
            "-c",
            "/etc/soga/custom.conf",
            "--worker-threads=12",
            "-nodes=vless:1;trojan:2",
        ]) {
            CliAction::Run(cli) => {
                assert_eq!(cli.config_path, "/etc/soga/custom.conf");
                assert_eq!(cli.worker_threads, Some(12));
                assert_eq!(
                    cli.overrides,
                    vec![("nodes".to_owned(), "vless:1;trojan:2".to_owned())]
                );
            }
            other => panic!("expected CliAction::Run, got {other:?}"),
        }

        // Invalid flags, missing value, non-numeric worker-threads, and zero worker-threads -> CliError (exit 2)
        assert_eq!(
            resolve_cli_action(["soga", "--unknown-flag"]),
            CliAction::CliError("flag needs an argument: -unknown-flag".to_owned())
        );
        assert_eq!(
            resolve_cli_action(["soga", "--unknown-flag=1"]),
            CliAction::CliError("flag provided but not defined: -unknown-flag".to_owned())
        );
        assert!(matches!(
            resolve_cli_action(["soga", "-c"]),
            CliAction::CliError(msg) if msg.contains("flag needs an argument")
        ));
        assert!(matches!(
            resolve_cli_action(["soga", "--worker-threads", "nan"]),
            CliAction::CliError(msg) if msg.contains("invalid -worker-threads")
        ));
        assert!(matches!(
            resolve_cli_action(["soga", "--worker-threads=0"]),
            CliAction::CliError(msg) if msg.contains("invalid -worker-threads: 0")
        ));
    }

    #[test]
    fn test_resolve_worker_threads_formula_and_override() {
        assert_eq!(resolve_worker_threads(Some(16)), 16);
        assert_eq!(resolve_worker_threads(Some(1)), 1);
        assert!(resolve_worker_threads(None) >= 8);
        assert!(resolve_worker_threads(Some(0)) >= 8);
    }

    #[test]
    fn test_install_rustls_ring_provider_idempotent() {
        install_rustls_ring_provider().expect("first install");
        install_rustls_ring_provider().expect("idempotent second install");
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
    }
}
