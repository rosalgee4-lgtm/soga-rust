use std::any::Any;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use quinn::congestion::{BbrConfig, Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;

/// Maximum Brutal congestion window (`64 MiB`).
pub const MAX_BRUTAL_WINDOW: u64 = 64 * 1024 * 1024;

const SLOT_COUNT: usize = 5;
const SENT_HISTORY_LEN: usize = 128;
const MIN_ACK_SAMPLE_PKTS: u64 = 50;
const INITIAL_RTT_FALLBACK: Duration = Duration::from_millis(50);

/// Negotiates a Hysteria2 Brutal target send rate in bytes/sec from `(local_tx_bps, peer_rx_bps)`
/// where both values represent explicit positive rate caps (`0` disables Brutal).
#[inline]
pub fn negotiate_brutal_bps(local_tx_bps: u64, peer_rx_bps: u64) -> u64 {
    if local_tx_bps == 0 || peer_rx_bps == 0 {
        0
    } else {
        local_tx_bps.min(peer_rx_bps)
    }
}

/// Computes the server->client negotiated Brutal TX rate after `/auth`:
/// - Returns `0` (BBR) when `ignore_client_bandwidth == true` or `client_cc_rx == 0`;
/// - Returns `client_cc_rx` when `server_tx_bps == 0` (server TX unthrottled);
/// - Returns `server_tx_bps.min(client_cc_rx)` when both are `> 0`.
#[inline]
pub fn negotiate_inbound_brutal_bps(
    server_tx_bps: u64,
    client_cc_rx: u64,
    ignore_client_bandwidth: bool,
) -> u64 {
    if ignore_client_bandwidth || client_cc_rx == 0 {
        0
    } else if server_tx_bps == 0 {
        client_cc_rx
    } else {
        server_tx_bps.min(client_cc_rx)
    }
}

/// Computes the client->server negotiated Brutal TX rate after `/auth`:
/// - `None` (`"Hysteria-CC-RX: auto"`) -> `0` (disable Brutal, fall back to BBR);
/// - `Some(0)` (server RX unthrottled) -> `client_tx_bps` (`> 0` runs Brutal, `0` runs BBR);
/// - `Some(srv_rx)` (`srv_rx > 0`) -> `0` if `client_tx_bps == 0`, else `client_tx_bps.min(srv_rx)`.
#[inline]
pub fn negotiate_outbound_brutal_bps(client_tx_bps: u64, server_cc_rx: Option<u64>) -> u64 {
    match server_cc_rx {
        None => 0,
        Some(0) => client_tx_bps,
        Some(srv_rx) => {
            if client_tx_bps == 0 {
                0
            } else {
                client_tx_bps.min(srv_rx)
            }
        }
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
}

impl BrutalConfig {
    pub fn new(target_bps: Arc<AtomicU64>) -> Self {
        Self { target_bps }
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
            0,
            now,
            current_mtu,
        ))
    }
}

/// Hysteria2 Brutal Congestion Controller computing
/// `window = (bps * rtt) / ack_rate` (loss compensation capped at `1.25x`) clamped to `[2 * mtu, 64 MiB]`,
/// delegating directly to an embedded [`BbrConfig`] controller when `target_bps == 0`.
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
    bbr: Box<dyn Controller>,
}

impl Clone for BrutalController {
    fn clone(&self) -> Self {
        Self {
            target_bps: Arc::clone(&self.target_bps),
            epoch: self.epoch,
            mtu: self.mtu,
            smoothed_rtt: self.smoothed_rtt,
            min_rtt: self.min_rtt,
            has_rtt_sample: self.has_rtt_sample,
            tracked_in_flight: self.tracked_in_flight,
            sent_history: self.sent_history,
            slots: self.slots,
            current_sec: self.current_sec,
            bbr: self.bbr.clone_box(),
        }
    }
}

impl fmt::Debug for BrutalController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrutalController")
            .field("target_bps", &self.target_bps())
            .field("mtu", &self.mtu)
            .field("smoothed_rtt", &self.smoothed_rtt)
            .field("min_rtt", &self.min_rtt)
            .field("tracked_in_flight", &self.tracked_in_flight)
            .field("bbr_window", &self.bbr.window())
            .finish()
    }
}

impl BrutalController {
    pub fn new(
        target_bps: Arc<AtomicU64>,
        _initial_window: u64,
        now: Instant,
        current_mtu: u16,
    ) -> Self {
        let mtu = u64::from(current_mtu).max(1);
        let bbr = Self::bbr_factory().build(now, current_mtu);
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
            bbr,
        }
    }

    #[inline]
    fn bbr_factory() -> Arc<BbrConfig> {
        Arc::new(BbrConfig::default())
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

    /// Feeds an explicit ACK + RTT sample into the Brutal rate/loss tracker (used by `on_end_acks` and tests).
    pub fn record_ack_sample(
        &mut self,
        now: Instant,
        _sent: Option<Instant>,
        acked_bytes: u64,
        _app_limited: bool,
        rtt_sample: Option<Duration>,
    ) {
        if let Some(sample) = rtt_sample {
            self.update_rtt(sample);
        }
        if acked_bytes > 0 {
            let slot = self.slot_mut(now);
            slot.ack_bytes = slot.ack_bytes.saturating_add(acked_bytes);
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
        if self.target_bps() == 0 {
            self.bbr.on_sent(now, bytes, last_packet_number);
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.update_rtt(rtt.get());
        if self.target_bps() == 0 {
            self.bbr.on_ack(now, sent, bytes, app_limited, rtt);
        }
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
        if self.target_bps() == 0 {
            self.bbr
                .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        }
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
        if self.target_bps() == 0 {
            self.bbr
                .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu).max(1);
        if self.target_bps() == 0 {
            self.bbr.on_mtu_update(new_mtu);
        }
    }

    fn window(&self) -> u64 {
        let bps = self.target_bps();
        if bps == 0 {
            self.bbr.window()
        } else {
            self.compute_brutal_window(bps)
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        let bps = self.target_bps();
        if bps == 0 {
            self.bbr.metrics()
        } else {
            let mut m = ControllerMetrics::default();
            m.congestion_window = self.compute_brutal_window(bps);
            m.pacing_rate = Some(bps.saturating_mul(8));
            m
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        let bps = self.target_bps();
        if bps == 0 {
            self.bbr.initial_window()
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
    fn test_negotiate_brutal_bps_peer_zero_means_unlimited_and_embedded_bbr_fallback() {
        assert_eq!(negotiate_brutal_bps(0, 0), 0);
        assert_eq!(negotiate_brutal_bps(100_000_000, 0), 0);
        assert_eq!(negotiate_brutal_bps(0, 100_000_000), 0);
        assert_eq!(negotiate_brutal_bps(50_000_000, 20_000_000), 20_000_000);

        // Inbound: client_cc_rx == 0 or ignore_client_bandwidth -> 0 (BBR);
        // server_tx_bps == 0 (unlimited) with client_cc_rx > 0 -> client_cc_rx!
        assert_eq!(negotiate_inbound_brutal_bps(100_000_000, 0, false), 0);
        assert_eq!(negotiate_inbound_brutal_bps(0, 0, false), 0);
        assert_eq!(
            negotiate_inbound_brutal_bps(0, 50_000_000, false),
            50_000_000
        );
        assert_eq!(
            negotiate_inbound_brutal_bps(100_000_000, 25_000_000, false),
            25_000_000
        );
        assert_eq!(
            negotiate_inbound_brutal_bps(25_000_000, 100_000_000, false),
            25_000_000
        );
        assert_eq!(
            negotiate_inbound_brutal_bps(100_000_000, 25_000_000, true),
            0
        );
        assert_eq!(negotiate_inbound_brutal_bps(0, 25_000_000, true), 0);

        // Outbound: None ("auto") -> 0 (BBR); Some(0) (server RX unlimited) -> client_tx_bps!
        assert_eq!(
            negotiate_outbound_brutal_bps(50_000_000, Some(0)),
            50_000_000
        );
        assert_eq!(negotiate_outbound_brutal_bps(0, Some(0)), 0);
        assert_eq!(negotiate_outbound_brutal_bps(0, Some(50_000_000)), 0);
        assert_eq!(negotiate_outbound_brutal_bps(50_000_000, None), 0);
        assert_eq!(
            negotiate_outbound_brutal_bps(50_000_000, Some(15_000_000)),
            15_000_000
        );

        // Embedded Bbr delegation when `target_bps == 0`: must match standalone `BbrConfig::default()`
        let t0 = Instant::now();
        let mut ref_bbr = Arc::new(BbrConfig::default()).build(t0, 1200);
        let mut ctrl = Arc::new(BrutalConfig::with_fixed_bps(0)).build(t0, 1200);
        assert_eq!(ctrl.initial_window(), ref_bbr.initial_window());
        assert_eq!(ctrl.window(), ref_bbr.window());

        ctrl.on_sent(t0, 3600, 1);
        ref_bbr.on_sent(t0, 3600, 1);
        ctrl.on_congestion_event(t0 + Duration::from_millis(30), t0, false, 1200);
        ref_bbr.on_congestion_event(t0 + Duration::from_millis(30), t0, false, 1200);
        ctrl.on_mtu_update(1400);
        ref_bbr.on_mtu_update(1400);
        assert_eq!(ctrl.window(), ref_bbr.window());
        assert_eq!(ctrl.initial_window(), ref_bbr.initial_window());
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
