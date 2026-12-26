use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use quinn::congestion::{BbrConfig, Controller, ControllerFactory, ControllerMetrics};

/// Maximum Brutal congestion window (`64 MiB`).
pub const MAX_BRUTAL_WINDOW: u64 = 64 * 1024 * 1024;

const BASE_DATAGRAM_SIZE: u64 = 1200;
const SLOT_COUNT: usize = 5;
const SENT_HISTORY_LEN: usize = 128;
const MIN_ACK_SAMPLE_PKTS: u64 = 50;
const INITIAL_RTT_FALLBACK: Duration = Duration::from_millis(50);

/// Negotiates a Hysteria2 Brutal target send rate in bytes/sec from `(local_tx_bps, peer_rx_bps)`:
/// - `min(local_tx_bps, peer_rx_bps)` when both `> 0`;
/// - `0` whenever either side is `0` (disabling Brutal and falling back to standard QUIC congestion control).
#[inline]
pub fn negotiate_brutal_bps(local_tx_bps: u64, peer_rx_bps: u64) -> u64 {
    if local_tx_bps == 0 || peer_rx_bps == 0 {
        0
    } else {
        local_tx_bps.min(peer_rx_bps)
    }
}

/// Computes the server->client negotiated Brutal TX rate after `/auth`.
#[inline]
pub fn negotiate_inbound_brutal_bps(
    server_tx_bps: u64,
    client_cc_rx: u64,
    ignore_client_bandwidth: bool,
) -> u64 {
    if ignore_client_bandwidth {
        0
    } else {
        negotiate_brutal_bps(server_tx_bps, client_cc_rx)
    }
}

/// Computes the client->server negotiated Brutal TX rate after `/auth`.
/// When `server_cc_rx` is `None` (`"Hysteria-CC-RX: auto"`) or `Some(0)`, falls back to standard CC (`0`).
#[inline]
pub fn negotiate_outbound_brutal_bps(client_tx_bps: u64, server_cc_rx: Option<u64>) -> u64 {
    match server_cc_rx {
        None => 0,
        Some(srv_rx) => negotiate_brutal_bps(client_tx_bps, srv_rx),
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct AckLossSlot {
    sec: u64,
    valid: bool,
    ack_bytes: u64,
    loss_bytes: u64,
}

/// Factory building [`BrutalController`] instances sharing a dynamic per-connection `AtomicU64` rate.
#[derive(Clone, Debug)]
pub struct BrutalConfig {
    target_bps: Arc<AtomicU64>,
    initial_window: u64,
}

impl BrutalConfig {
    pub fn new(target_bps: Arc<AtomicU64>) -> Self {
        Self {
            target_bps,
            initial_window: 14_720u64.clamp(2 * BASE_DATAGRAM_SIZE, 10 * BASE_DATAGRAM_SIZE),
        }
    }

    pub fn with_fixed_bps(bps: u64) -> Self {
        Self::new(Arc::new(AtomicU64::new(bps)))
    }

    /// Returns a standard Quinn [`BbrConfig`] factory for explicit BBR fallback configurations.
    pub fn bbr_fallback_factory() -> Arc<BbrConfig> {
        Arc::new(BbrConfig::default())
    }

    #[inline]
    pub fn rate_handle(&self) -> &Arc<AtomicU64> {
        &self.target_bps
    }

    #[inline]
    pub fn set_bps(&self, bps: u64) {
        self.target_bps.store(bps, Ordering::Release);
    }

    #[inline]
    pub fn bps(&self) -> u64 {
        self.target_bps.load(Ordering::Acquire)
    }
}

impl Default for BrutalConfig {
    fn default() -> Self {
        Self::with_fixed_bps(0)
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BrutalController::new(
            Arc::clone(&self.target_bps),
            self.initial_window,
            now,
            current_mtu,
        ))
    }
}

/// Hysteria2 Brutal Congestion Controller computing
/// `window = (bps * rtt) / ack_rate` (loss compensation capped at `1.25x`) clamped to `[2 * mtu, 64 MiB]`,
/// with automatic RFC 9002 slow-start / AIMD congestion control fallback when `bps == 0`.
#[derive(Clone, Debug)]
pub struct BrutalController {
    target_bps: Arc<AtomicU64>,
    epoch: Instant,
    mtu: u64,
    smoothed_rtt: Duration,
    min_rtt: Duration,
    has_rtt_sample: bool,
    tracked_in_flight: u64,
    sent_history: [(u64, Instant); SENT_HISTORY_LEN],
    slots: [AckLossSlot; SLOT_COUNT],
    current_sec: u64,
    // Standard QUIC fallback state used while `target_bps == 0`
    fallback_initial_window: u64,
    fallback_window: u64,
    fallback_ssthresh: u64,
    fallback_recovery_start: Option<Instant>,
    fallback_bytes_acked: u64,
}

impl BrutalController {
    pub fn new(
        target_bps: Arc<AtomicU64>,
        initial_window: u64,
        now: Instant,
        current_mtu: u16,
    ) -> Self {
        let mtu = u64::from(current_mtu).max(1);
        let init_win = initial_window.max(2 * mtu);
        Self {
            target_bps,
            epoch: now,
            mtu,
            smoothed_rtt: INITIAL_RTT_FALLBACK,
            min_rtt: INITIAL_RTT_FALLBACK,
            has_rtt_sample: false,
            tracked_in_flight: 0,
            sent_history: [(u64::MAX, now); SENT_HISTORY_LEN],
            slots: [AckLossSlot::default(); SLOT_COUNT],
            current_sec: 0,
            fallback_initial_window: init_win,
            fallback_window: init_win,
            fallback_ssthresh: u64::MAX,
            fallback_recovery_start: None,
            fallback_bytes_acked: 0,
        }
    }

    #[inline]
    pub fn target_bps(&self) -> u64 {
        self.target_bps.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn smoothed_rtt(&self) -> Duration {
        self.smoothed_rtt
    }

    #[inline]
    pub fn min_rtt(&self) -> Duration {
        self.min_rtt
    }

    fn slot_mut(&mut self, now: Instant) -> &mut AckLossSlot {
        let sec = now.saturating_duration_since(self.epoch).as_secs();
        self.current_sec = self.current_sec.max(sec);
        let idx = (sec as usize) % SLOT_COUNT;
        let slot = &mut self.slots[idx];
        if !slot.valid || slot.sec != sec {
            *slot = AckLossSlot {
                sec,
                valid: true,
                ack_bytes: 0,
                loss_bytes: 0,
            };
        }
        slot
    }

    fn observed_ack_loss(&self) -> (u64, u64) {
        let mut ack_sum = 0u64;
        let mut loss_sum = 0u64;
        for slot in &self.slots {
            if slot.valid && self.current_sec.saturating_sub(slot.sec) < SLOT_COUNT as u64 {
                ack_sum = ack_sum.saturating_add(slot.ack_bytes);
                loss_sum = loss_sum.saturating_add(slot.loss_bytes);
            }
        }
        (ack_sum, loss_sum)
    }

    fn update_rtt(&mut self, sample: Duration) {
        if sample.is_zero() {
            return;
        }
        if !self.has_rtt_sample {
            self.smoothed_rtt = sample;
            self.min_rtt = sample;
            self.has_rtt_sample = true;
        } else {
            self.min_rtt = self.min_rtt.min(sample);
            self.smoothed_rtt = (self.smoothed_rtt * 7 + sample) / 8;
        }
    }

    /// Feeds an explicit ACK + RTT sample into the controller (used by `on_end_acks` and tests).
    pub fn record_ack_sample(
        &mut self,
        now: Instant,
        sent: Option<Instant>,
        acked_bytes: u64,
        app_limited: bool,
        rtt_sample: Option<Duration>,
    ) {
        if let Some(sample) = rtt_sample {
            self.update_rtt(sample);
        }
        if acked_bytes > 0 {
            let slot = self.slot_mut(now);
            slot.ack_bytes = slot.ack_bytes.saturating_add(acked_bytes);
        }

        // Update standard fallback congestion window (RFC 9002 NewReno/AIMD)
        let in_recovery = match (sent, self.fallback_recovery_start) {
            (Some(s), Some(rec)) => s <= rec,
            _ => false,
        };
        if !app_limited && !in_recovery && acked_bytes > 0 {
            if self.fallback_window < self.fallback_ssthresh {
                self.fallback_window = self
                    .fallback_window
                    .saturating_add(acked_bytes)
                    .min(MAX_BRUTAL_WINDOW);
                if self.fallback_window >= self.fallback_ssthresh {
                    self.fallback_bytes_acked = self.fallback_window - self.fallback_ssthresh;
                }
            } else {
                self.fallback_bytes_acked = self.fallback_bytes_acked.saturating_add(acked_bytes);
                if self.fallback_bytes_acked >= self.fallback_window {
                    self.fallback_bytes_acked -= self.fallback_window;
                    self.fallback_window = self
                        .fallback_window
                        .saturating_add(self.mtu)
                        .min(MAX_BRUTAL_WINDOW);
                }
            }
        }
    }

    /// Computes Brutal target window: `window = (bps * rtt_us / 1_000_000) / ack_rate`
    /// with loss compensation capped at `1.25x` (`min_ack = (total * 4 / 5).max(1)`),
    /// clamped to `[2 * mtu, 64 MiB]`.
    pub fn compute_brutal_window(&self, bps: u64) -> u64 {
        let min_win = (2 * self.mtu).min(MAX_BRUTAL_WINDOW);
        let rtt_us = self.smoothed_rtt.max(self.min_rtt).as_micros();
        let mut win = (u128::from(bps) * rtt_us) / 1_000_000;

        let (ack_sum, loss_sum) = self.observed_ack_loss();
        let total = ack_sum.saturating_add(loss_sum);
        if total >= MIN_ACK_SAMPLE_PKTS.saturating_mul(self.mtu) && loss_sum > 0 {
            // Cap ACK-rate loss compensation at 1.25x (`min_ack = (total * 4 / 5).max(1)`).
            let min_ack = ((u128::from(total) * 4) / 5).max(1);
            let eff_ack = u128::from(ack_sum).max(min_ack);
            win = (win * u128::from(total)) / eff_ack;
        }

        let clamped = win.min(u128::from(MAX_BRUTAL_WINDOW)) as u64;
        clamped.max(min_win).min(MAX_BRUTAL_WINDOW)
    }
}

impl Controller for BrutalController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.tracked_in_flight = self.tracked_in_flight.saturating_add(bytes);
        let idx = (last_packet_number as usize) & (SENT_HISTORY_LEN - 1);
        self.sent_history[idx] = (last_packet_number, now);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        let newly_acked = self.tracked_in_flight.saturating_sub(in_flight);
        self.tracked_in_flight = in_flight;

        let mut sent_ts = None;
        let mut rtt_sample = None;
        if let Some(pn) = largest_packet_num_acked {
            let (rec_pn, ts) = self.sent_history[(pn as usize) & (SENT_HISTORY_LEN - 1)];
            if rec_pn == pn && now >= ts {
                sent_ts = Some(ts);
                rtt_sample = Some(now.saturating_duration_since(ts));
            }
        }

        self.record_ack_sample(now, sent_ts, newly_acked, app_limited, rtt_sample);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.tracked_in_flight = self.tracked_in_flight.saturating_sub(lost_bytes);
        if lost_bytes > 0 {
            let slot = self.slot_mut(now);
            slot.loss_bytes = slot.loss_bytes.saturating_add(lost_bytes);
        }

        if self.fallback_recovery_start.is_none_or(|rec| sent > rec) {
            self.fallback_recovery_start = Some(now);
            let min_win = 2 * self.mtu;
            self.fallback_window = (self.fallback_window / 2).max(min_win);
            self.fallback_ssthresh = self.fallback_window;
            if is_persistent_congestion {
                self.fallback_window = min_win;
            }
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu).max(1);
        self.fallback_window = self.fallback_window.max(2 * self.mtu);
    }

    fn window(&self) -> u64 {
        let bps = self.target_bps();
        if bps == 0 {
            self.fallback_window
        } else {
            self.compute_brutal_window(bps)
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.window();
        let bps = self.target_bps();
        if bps > 0 {
            m.pacing_rate = Some(bps.saturating_mul(8));
        } else {
            m.ssthresh = Some(self.fallback_ssthresh);
        }
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        let bps = self.target_bps();
        if bps == 0 {
            self.fallback_initial_window
        } else {
            self.compute_brutal_window(bps)
        }
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_negotiate_brutal_bps_disables_brutal_when_either_side_is_zero() {
        assert_eq!(negotiate_brutal_bps(0, 0), 0);
        assert_eq!(negotiate_brutal_bps(100_000_000, 0), 0);
        assert_eq!(negotiate_brutal_bps(0, 100_000_000), 0);
        assert_eq!(negotiate_brutal_bps(50_000_000, 20_000_000), 20_000_000);

        assert_eq!(negotiate_inbound_brutal_bps(100_000_000, 0, false), 0);
        assert_eq!(negotiate_inbound_brutal_bps(0, 50_000_000, false), 0);
        assert_eq!(
            negotiate_inbound_brutal_bps(100_000_000, 25_000_000, false),
            25_000_000
        );
        assert_eq!(
            negotiate_inbound_brutal_bps(100_000_000, 25_000_000, true),
            0
        );

        assert_eq!(negotiate_outbound_brutal_bps(50_000_000, Some(0)), 0);
        assert_eq!(negotiate_outbound_brutal_bps(0, Some(50_000_000)), 0);
        assert_eq!(negotiate_outbound_brutal_bps(50_000_000, None), 0);
        assert_eq!(
            negotiate_outbound_brutal_bps(50_000_000, Some(15_000_000)),
            15_000_000
        );
    }

    #[test]
    fn test_compute_brutal_window_exact_bdp_and_1_25x_loss_cap() {
        let t0 = Instant::now();
        let mut ctrl = BrutalController::new(
            Arc::new(AtomicU64::new(10_000_000)),
            12_000,
            t0,
            1200,
        );

        // Zero loss at 40ms RTT & 10 MB/s: exact BDP = 10_000_000 * 0.040 = 400_000 bytes (no 1.25x inflation).
        ctrl.record_ack_sample(
            t0 + Duration::from_millis(100),
            Some(t0 + Duration::from_millis(60)),
            80_000,
            false,
            Some(Duration::from_millis(40)),
        );
        assert_eq!(ctrl.window(), 400_000);

        // 20% packet loss (80k ACKed, 20k lost = 100k total): 400_000 / 0.8 = 500_000 bytes (1.25x).
        ctrl.on_congestion_event(
            t0 + Duration::from_millis(110),
            t0 + Duration::from_millis(70),
            false,
            20_000,
        );
        assert_eq!(ctrl.window(), 500_000);

        // Heavy 75% packet loss (80k ACKed, 240k lost = 320k total): must stay clamped at 1.25x (500_000 bytes),
        // never exploding to 6.25x!
        ctrl.on_congestion_event(
            t0 + Duration::from_millis(120),
            t0 + Duration::from_millis(80),
            false,
            220_000,
        );
        assert_eq!(ctrl.window(), 500_000);
    }
}
