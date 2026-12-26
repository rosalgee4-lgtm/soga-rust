use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use soga_common::{logger, ntp};
use soga_config::{CliArgs, Conf};
use soga_core::Services;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::runner::panel::PanelRunner;

/// Hourly background log retention pruning cadence (`3,600` seconds).
const LOG_CLEANUP_INTERVAL: Duration = Duration::from_secs(3600);

/// Raises the process `RLIMIT_NOFILE` soft limit to `rlim_max` when `rlim_cur < rlim_max`.
/// Never panics or aborts on failure.
pub fn raise_open_files_limit() {
    #[cfg(unix)]
    {
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `rlim` is a valid writable `libc::rlimit` struct on the stack.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut rlim) } != 0 {
            let err = std::io::Error::last_os_error();
            tracing::debug!("get open files limit failed: {err}");
            return;
        }

        let old_soft = rlim.rlim_cur;
        if rlim.rlim_cur < rlim.rlim_max {
            rlim.rlim_cur = rlim.rlim_max;
            // SAFETY: `rlim` is a valid initialized `libc::rlimit` struct.
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const rlim) } == 0 {
                tracing::debug!("raise open files limit {} -> {}", old_soft, rlim.rlim_cur);
            } else {
                let err = std::io::Error::last_os_error();
                tracing::debug!("set open files limit failed: {err}");
            }
        }
    }
}

/// Extracts normalized `(main_log_dir, main_retention_days, local_access_log_dir, access_retention_hours)`
/// from a [`Conf`] snapshot for [`logger::cleanup_logs`].
pub(crate) fn extract_cleanup_targets(conf: &Conf) -> (PathBuf, u32, Option<PathBuf>, u32) {
    let main_dir = PathBuf::from(&conf.log.log_file_dir);
    let main_days = u32::try_from(conf.log.log_file_retention_days.max(0)).unwrap_or(u32::MAX);

    let (access_dir, access_hours) = if conf.access_log.enable
        && conf.access_log.mode == "local"
        && !conf.access_log.dir.is_empty()
        && conf.access_log.retention_hours > 0
    {
        (
            Some(PathBuf::from(&conf.access_log.dir)),
            u32::try_from(conf.access_log.retention_hours).unwrap_or(u32::MAX),
        )
    } else {
        (None, 0)
    };

    (main_dir, main_days, access_dir, access_hours)
}

async fn run_log_cleanup_pass(conf: &Conf) {
    let (main_dir, main_days, access_dir, access_hours) = extract_cleanup_targets(conf);
    if main_days == 0 && access_hours == 0 {
        return;
    }

    let join_res = tokio::task::spawn_blocking(move || {
        logger::cleanup_logs(&main_dir, main_days, access_dir.as_deref(), access_hours)
    })
    .await;

    match join_res {
        Ok(Ok(_deleted)) => {}
        Ok(Err(err)) => {
            tracing::warn!("cleanup expired log files failed: {err:#}");
        }
        Err(err) => {
            tracing::warn!("cleanup expired log files task panicked: {err}");
        }
    }
}

/// Spawns the hourly background log retention pruner, reading the live `Arc<Conf>`
/// from [`Services::current_conf`] on each tick so `SIGUSR1` retention updates apply automatically.
fn spawn_hourly_log_cleanup_task(
    services: Arc<Services>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        // Perform an initial non-blocking pass for any expired local access logs at startup.
        let initial_conf = services.current_conf();
        run_log_cleanup_pass(&initial_conf).await;

        let start = tokio::time::Instant::now() + LOG_CLEANUP_INTERVAL;
        let mut ticker = tokio::time::interval_at(start, LOG_CLEANUP_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = ticker.tick() => {
                    let conf = services.current_conf();
                    run_log_cleanup_pass(&conf).await;
                }
            }
        }
    })
}

/// Executes a transactional `SIGUSR1` hot-reload (`app.rs:115..136`):
///
/// 1. Re-parses `soga.conf`, OS environment variables, and CLI overrides via [`soga_config::load`].
/// 2. Pre-builds and validates the new [`soga_panel::Panel`] client and its `Panel × Protocol`
///    support matrix for all `new_conf.nodes` **before** mutating `Services` or stopping any node.
/// 3. Reloads [`Services`] transactionally (`Services::reload`).
/// 4. Hot-reloads the logger level, rolling file directory, and retention days (`logger::apply_conf`).
/// 5. Reconciles added, removed, and retained `NodeSpec`s inside [`PanelRunner`].
///
/// On any validation or reload error in steps 1–3, logs an error and preserves 100% of active
/// listeners, shared services, and node runners untouched.
async fn reload_transactional(
    cli: &CliArgs,
    services: &Arc<Services>,
    panel_runner: &mut Option<PanelRunner>,
) {
    let loaded_conf = match soga_config::load(cli) {
        Ok(c) => Arc::new(c),
        Err(err) => {
            tracing::error!("reload config failed, keep current config: {err:#}");
            return;
        }
    };

    let prepared_panel = match PanelRunner::prepare_panel(&loaded_conf) {
        Ok(panel) => panel,
        Err(err) => {
            tracing::error!("reload config failed, keep current config: {err:#}");
            return;
        }
    };

    if let Err(err) = services.reload(loaded_conf.clone()).await {
        tracing::error!("reload config failed, keep current config: {err:#}");
        return;
    }

    let retention_days =
        u32::try_from(loaded_conf.log.log_file_retention_days.max(0)).unwrap_or(u32::MAX);
    if let Err(err) = logger::apply_conf(
        &loaded_conf.log.log_level,
        &loaded_conf.log.log_file_dir,
        retention_days,
    ) {
        tracing::warn!("reload logger config warning: {err:#}");
    }

    match panel_runner {
        Some(runner) => {
            runner
                .reload_with_panel(loaded_conf, prepared_panel)
                .await;
        }
        None => match PanelRunner::start(loaded_conf.clone(), services.clone()).await {
            Ok(runner) => *panel_runner = Some(runner),
            Err(err) => {
                tracing::error!(
                    "start panel {} failed: {err:#}",
                    loaded_conf.panel.panel_type
                );
                return;
            }
        },
    }
    tracing::info!("config reloaded");
}

/// Top-level async supervisor:
/// - Spawns background NTPv4 clock calibration (`soga_common::ntp::spawn_sync_task`),
/// - Initializes global shared [`Services`],
/// - Launches hourly rotated-log retention cleanup,
/// - Launches [`PanelRunner`] across all `conf.nodes`, and
/// - Multiplexes `SIGINT`, `SIGTERM`, `SIGHUP` (graceful shutdown) and `SIGUSR1` (transactional hot-reload).
pub async fn run(cli: CliArgs, conf: Arc<Conf>) -> Result<()> {
    // 0. Register built-in 16-upstream DNS fallback before constructing any HTTP client or Panel.
    soga_core::dns::default::register_global_dns_fallback();

    // 1. Register all 4 Unix signal streams upfront before spawning network listeners.
    #[cfg(unix)]
    let (mut sigint, mut sigterm, mut sighup, mut sigusr1) = {
        use tokio::signal::unix::{SignalKind, signal};
        let sigint = signal(SignalKind::interrupt()).context("register SIGINT handler failed")?;
        let sigterm = signal(SignalKind::terminate()).context("register SIGTERM handler failed")?;
        let sighup = signal(SignalKind::hangup()).context("register SIGHUP handler failed")?;
        let sigusr1 =
            signal(SignalKind::user_defined1()).context("register SIGUSR1 handler failed")?;
        (sigint, sigterm, sighup, sigusr1)
    };

    // 2. Spawn background 3600s NTP consensus calibration loop.
    let (ntp_shutdown_tx, ntp_shutdown_rx) = watch::channel(false);
    let ntp_handle = ntp::spawn_sync_task(ntp_shutdown_rx);

    // 3. Initialize shared core services (DNS, Router, Geo, CertManager, Limiters, AccessLog, SogaPanel).
    let services = match Services::new(conf.clone()).await {
        Ok(svc) => svc,
        Err(err) => {
            let _ = ntp_shutdown_tx.send(true);
            let _ = ntp_handle.await;
            return Err(err.context("initialize core services failed"));
        }
    };

    // 4. Launch PanelRunner managing one NodeRunner per configured `NodeSpec`.
    // Verified: on panel startup failure (e.g. `type=dj` or empty `webapi_url`),
    // log "start panel {type} failed: {err}" at ERROR and keep running until signal (then "soga exit").
    let mut panel_runner = match PanelRunner::start(conf.clone(), services.clone()).await {
        Ok(runner) => Some(runner),
        Err(err) => {
            tracing::error!("start panel {} failed: {err:#}", conf.panel.panel_type);
            None
        }
    };

    // 5. Spawn hourly rotated log cleanup background task.
    let cleanup_cancel = CancellationToken::new();
    let cleanup_handle = spawn_hourly_log_cleanup_task(services.clone(), cleanup_cancel.clone());

    // 6. Enter 4-signal supervisor loop (`SIGINT` / `SIGTERM` / `SIGHUP` -> shutdown, `SIGUSR1` -> reload).
    #[cfg(unix)]
    loop {
        tokio::select! {
            _ = sigint.recv() => {
                break;
            }
            _ = sigterm.recv() => {
                break;
            }
            _ = sighup.recv() => {
                break;
            }
            _ = sigusr1.recv() => {
                reload_transactional(&cli, &services, &mut panel_runner).await;
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }

    // 7. Ordered graceful teardown: stop periodic cleanup -> flush & stop all NodeRunners -> stop Services -> stop NTP.
    cleanup_cancel.cancel();
    let _ = cleanup_handle.await;

    if let Some(ref mut runner) = panel_runner {
        runner.shutdown().await;
    }
    services.shutdown().await;

    let _ = ntp_shutdown_tx.send(true);
    let _ = ntp_handle.await;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use soga_config::load_with_env;

    #[test]
    fn test_raise_open_files_limit_idempotent_and_non_panicking() {
        #[cfg(unix)]
        {
            let read_rlimit = || -> libc::rlimit {
                let mut rlim = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                // SAFETY: `rlim` is a valid stack struct.
                let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut rlim) };
                assert_eq!(rc, 0, "getrlimit(RLIMIT_NOFILE) must succeed");
                rlim
            };

            let before = read_rlimit();
            raise_open_files_limit();
            let after_first = read_rlimit();
            assert!(
                after_first.rlim_cur >= before.rlim_cur,
                "soft limit must not decrease ({} -> {})",
                before.rlim_cur,
                after_first.rlim_cur
            );

            // Second invocation must be completely idempotent and non-panicking.
            raise_open_files_limit();
            let after_second = read_rlimit();
            assert_eq!(
                after_second.rlim_cur, after_first.rlim_cur,
                "repeated raise_open_files_limit() must be idempotent"
            );
        }
    }

    #[test]
    fn test_extract_cleanup_targets_local_vs_clickhouse_and_disabled() {
        // Default: main log retention 7 days, access_log disabled
        let conf_default =
            load_with_env(&CliArgs::default(), Some("node_id=1"), &[]).expect("default conf");
        let (main_dir, main_days, access_dir, access_hours) =
            extract_cleanup_targets(&conf_default);
        assert_eq!(main_dir, PathBuf::from("/etc/soga"));
        assert_eq!(main_days, 7);
        assert!(access_dir.is_none());
        assert_eq!(access_hours, 0);

        // Local access_log enabled -> includes access_log_dir & retention_hours
        let conf_local = load_with_env(
            &CliArgs::default(),
            Some(
                "node_id=1\nlog_file_dir=/var/log/soga/\nlog_file_retention_days=14\naccess_log_enable=true\naccess_log_mode=local\naccess_log_dir=/var/log/soga/access/\naccess_log_retention_hours=48",
            ),
            &[],
        )
        .expect("local access conf");
        let (main_dir2, main_days2, access_dir2, access_hours2) =
            extract_cleanup_targets(&conf_local);
        assert_eq!(main_dir2, PathBuf::from("/var/log/soga"));
        assert_eq!(main_days2, 14);
        assert_eq!(access_dir2, Some(PathBuf::from("/var/log/soga/access")));
        assert_eq!(access_hours2, 48);

        // ClickHouse access_log mode -> local file retention cleanup skipped
        let conf_ch = load_with_env(
            &CliArgs::default(),
            Some(
                "node_id=1\naccess_log_enable=true\naccess_log_mode=clickhouse\naccess_log_clickhouse_addr=127.0.0.1:8123\naccess_log_retention_hours=72",
            ),
            &[],
        )
        .expect("clickhouse access conf");
        let (_, _, access_dir3, access_hours3) = extract_cleanup_targets(&conf_ch);
        assert!(access_dir3.is_none());
        assert_eq!(access_hours3, 0);
    }
}
