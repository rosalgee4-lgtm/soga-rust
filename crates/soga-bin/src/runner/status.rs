use std::sync::Mutex;
use std::time::Instant;

use anyhow::Result;
use soga_core::NodeRuntime;
use soga_panel::NodeStatusReport;

/// Previous cumulative non-loopback network byte snapshot used to compute instantaneous
/// `net_in_speed` and `net_out_speed` (Bytes/s) across status reporting intervals.
#[derive(Clone, Copy, Debug)]
struct NetByteSample {
    captured_at: Instant,
    net_in_bytes: u64,
    net_out_bytes: u64,
}

/// Stateful per-node host & connection status collector ( ->).
///
/// Tracks the previous `(timestamp, net_in_bytes, net_out_bytes)` across ticks to derive
/// exact instantaneous `net_in_speed` and `net_out_speed` in Bytes/s while delegating
/// blocking `/proc` / `sysinfo` inspection to [`NodeStatusReport::collect`] (10-second timeout
/// on Tokio's `spawn_blocking` pool) and attaching live `(tcp_conns, udp_conns, online_users)`
/// from [`NodeRuntime::connection_stats`].
#[derive(Debug, Default)]
pub struct StatusCollector {
    prev_sample: Mutex<Option<NetByteSample>>,
}

impl StatusCollector {
    pub fn new() -> Self {
        Self {
            prev_sample: Mutex::new(None),
        }
    }

    /// Computes instantaneous Bytes/s throughput (`(delta_bytes * 1e9) / elapsed_ns`) from two
    /// cumulative byte counters and an elapsed nanosecond window, saturating safely on counter
    /// resets or zero/sub-nanosecond intervals.
    #[inline]
    pub fn compute_speed_bps(prev_bytes: u64, curr_bytes: u64, elapsed_nanos: u128) -> u64 {
        if elapsed_nanos == 0 || curr_bytes <= prev_bytes {
            return 0;
        }
        let delta = u128::from(curr_bytes - prev_bytes);
        let bps = delta.saturating_mul(1_000_000_000u128) / elapsed_nanos;
        u64::try_from(bps).unwrap_or(u64::MAX)
    }

    /// Applies stateful network delta-speed calculation at monotonic `now` and optionally
    /// populates `(tcp_conns, udp_conns, online_users)` onto `report`.
    pub fn record_snapshot_at(
        &self,
        report: &mut NodeStatusReport,
        now: Instant,
        connection_stats: Option<(u32, u32, usize)>,
    ) {
        let mut guard = self
            .prev_sample
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        match *guard {
            None => {
                report.net_in_speed = 0;
                report.net_out_speed = 0;
                *guard = Some(NetByteSample {
                    captured_at: now,
                    net_in_bytes: report.net_in_bytes,
                    net_out_bytes: report.net_out_bytes,
                });
            }
            Some(prev) => {
                let elapsed_nanos = now
                    .checked_duration_since(prev.captured_at)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);

                report.net_in_speed =
                    Self::compute_speed_bps(prev.net_in_bytes, report.net_in_bytes, elapsed_nanos);
                report.net_out_speed = Self::compute_speed_bps(
                    prev.net_out_bytes,
                    report.net_out_bytes,
                    elapsed_nanos,
                );

                let next_timestamp = if now >= prev.captured_at {
                    now
                } else {
                    prev.captured_at
                };
                *guard = Some(NetByteSample {
                    captured_at: next_timestamp,
                    net_in_bytes: report.net_in_bytes,
                    net_out_bytes: report.net_out_bytes,
                });
            }
        }

        if let Some((tcp_conns, udp_conns, online_users)) = connection_stats {
            report.tcp_conns = tcp_conns;
            report.udp_conns = udp_conns;
            report.online_users = online_users;
        }
    }

    /// Collects live host metrics (`10s` timeout `spawn_blockingsysinfo`) without an attached
    /// [`NodeRuntime`] (used during initial startup status push to prime the `t0` byte baseline).
    pub async fn collect_host_only(&self) -> Result<NodeStatusReport> {
        let mut report = NodeStatusReport::collect().await?;
        self.record_snapshot_at(&mut report, Instant::now(), None);
        Ok(report)
    }

    /// Collects live host metrics (`10s` timeout `spawn_blockingsysinfo`), computes exact
    /// delta `net_in_speed` / `net_out_speed` (Bytes/s), and fills `tcp_conns`, `udp_conns`,
    /// and `online_users` from [`NodeRuntime::connection_stats`].
    pub async fn collect_for_node(&self, runtime: &NodeRuntime) -> Result<NodeStatusReport> {
        let mut report = NodeStatusReport::collect().await?;
        let conn_stats = runtime.connection_stats();
        self.record_snapshot_at(&mut report, Instant::now(), Some(conn_stats));
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_status_collector_byte_delta_speed_and_connection_stats() {
        let collector = StatusCollector::new();
        let t0 = Instant::now();

        // Tick 0: establishes baseline -> speeds are 0, connection stats populated
        let mut r0 = NodeStatusReport {
            net_in_bytes: 1_000_000,
            net_out_bytes: 2_000_000,
            ..Default::default()
        };
        collector.record_snapshot_at(&mut r0, t0, Some((12, 5, 3)));
        assert_eq!(r0.net_in_speed, 0);
        assert_eq!(r0.net_out_speed, 0);
        assert_eq!(r0.tcp_conns, 12);
        assert_eq!(r0.udp_conns, 5);
        assert_eq!(r0.online_users, 3);

        // Tick 1 (+2.0s): +10 MiB RX (10,485,760 B) -> 5,242,880 B/s; +4 MiB TX (4,194,304 B) -> 2,097,152 B/s
        let t1 = t0 + Duration::from_secs(2);
        let mut r1 = NodeStatusReport {
            net_in_bytes: 1_000_000 + 10_485_760,
            net_out_bytes: 2_000_000 + 4_194_304,
            ..Default::default()
        };
        collector.record_snapshot_at(&mut r1, t1, Some((40, 18, 9)));
        assert_eq!(r1.net_in_speed, 5_242_880);
        assert_eq!(r1.net_out_speed, 2_097_152);
        assert_eq!(r1.tcp_conns, 40);
        assert_eq!(r1.udp_conns, 18);
        assert_eq!(r1.online_users, 9);

        // Tick 2 (+500ms): +1,500 B RX -> 3,000 B/s; +250 B TX -> 500 B/s
        let t2 = t1 + Duration::from_millis(500);
        let mut r2 = NodeStatusReport {
            net_in_bytes: r1.net_in_bytes + 1_500,
            net_out_bytes: r1.net_out_bytes + 250,
            ..Default::default()
        };
        collector.record_snapshot_at(&mut r2, t2, Some((7, 2, 1)));
        assert_eq!(r2.net_in_speed, 3_000);
        assert_eq!(r2.net_out_speed, 500);

        // Tick 3 (same timestamp -> 0 elapsed_ns): safe zero speed, no division by zero
        let mut r3 = NodeStatusReport {
            net_in_bytes: r2.net_in_bytes + 9999,
            net_out_bytes: r2.net_out_bytes + 9999,
            ..Default::default()
        };
        collector.record_snapshot_at(&mut r3, t2, None);
        assert_eq!(r3.net_in_speed, 0);
        assert_eq!(r3.net_out_speed, 0);

        // Tick 4 (+1.0s with NIC counter reset/wraparound `curr < prev`): saturates to 0 safely
        let t4 = t2 + Duration::from_secs(1);
        let mut r4 = NodeStatusReport {
            net_in_bytes: 100,
            net_out_bytes: 50,
            ..Default::default()
        };
        collector.record_snapshot_at(&mut r4, t4, Some((0, 0, 0)));
        assert_eq!(r4.net_in_speed, 0);
        assert_eq!(r4.net_out_speed, 0);
    }

    #[tokio::test]
    async fn test_live_sysinfo_host_snapshot_sanity() {
        let collector = StatusCollector::new();
        let first = collector
            .collect_host_only()
            .await
            .expect("first live sysinfo snapshot");

        assert!(first.mem_total > 0, "expected mem_total > 0");
        assert!(
            first.mem_used <= first.mem_total,
            "mem_used ({}) should not exceed mem_total ({})",
            first.mem_used,
            first.mem_total
        );
        assert!(first.disk_total > 0, "expected disk_total > 0");
        assert!(
            (0.0..=100.0).contains(&first.cpu),
            "cpu usage {} out of [0, 100]",
            first.cpu
        );
        assert_eq!(first.net_in_speed, 0);
        assert_eq!(first.net_out_speed, 0);

        tokio::time::sleep(Duration::from_millis(25)).await;
        let second = collector
            .collect_host_only()
            .await
            .expect("second live sysinfo snapshot");
        assert!(second.mem_total > 0);
        assert!(second.disk_total > 0);
    }
}
