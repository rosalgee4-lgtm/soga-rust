use std::collections::{BTreeMap, HashMap};
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use bytes::Bytes;
use parking_lot::Mutex;
use soga_crypto::AeadCipher;
use soga_crypto::aead::AEAD_TAG_LEN;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::protocol::mieru::entropy::{LowEntropyMode, TrafficPattern, low_entropy_encoded_len};
use crate::protocol::mieru::secret::{MIERU_NONCE_LEN, generate_tagged_nonce};
use crate::protocol::mieru::segment::{
    DecodedSegment, MIERU_MIN_PACKET_LEN, ProtocolType, SegmentMetadata, seal_stream_segment,
};
use crate::protocol::mieru::stream::{
    LogicalStreamHandle, LogicalStreamShared, MieruLogicalStream, StreamWriteEvent,
};
use crate::protocol::mieru::tcp::now_unix_secs;
use crate::protocol::mieru::tunnel::{
    MIERU_SESSION_HANDSHAKE_TIMEOUT, accept_mieru_session_stream_with_timeout,
};
use crate::{ConnectionMeta, InboundOutcome};

/// Idle eviction window for Mieru v3 native UDP sessions (`60` seconds).
pub const MIERU_UDP_IDLE_TIMEOUT_SECS: u64 = 60;

/// Maximum concurrent logical sub-sessions per client UDP peer session (`256`).
pub const MAX_UDP_SESSIONS_PER_CLIENT: usize = 256;

/// Initial congestion window in segments (`64`).
pub const MIERU_UDP_INIT_CWND: usize = 64;
/// Minimum congestion window in segments (`16`).
pub const MIERU_UDP_MIN_CWND: usize = 16;
/// Maximum congestion window in segments (`4096`).
pub const MIERU_UDP_MAX_CWND: usize = 4096;
/// Hard cap on unacknowledged in-flight UDP segments per peer session (`256`).
pub const MIERU_UDP_MAX_INFLIGHT: usize = 256;
/// Default initial retransmission timeout for unacknowledged UDP segments.
pub const MIERU_UDP_INITIAL_RTO: Duration = Duration::from_millis(400);
/// Default maximum UDP plaintext fragment size when low-entropy mode is off (`1200` bytes).
pub const MIERU_UDP_DEFAULT_MAX_FRAGMENT: usize = 1200;

const MIERU_UDP_MAX_RTO: Duration = Duration::from_millis(2000);
const MIERU_UDP_MAX_RETRIES: u8 = 8;
const MIERU_UDP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
/// Safe wire UDP payload ceiling (`1500 MTU - 40B IPv6 - 8B UDP = 1452B`) preventing IP fragmentation.
const MIERU_UDP_WIRE_PAYLOAD_CAP: usize = 1452;
/// Per-logical-session outbound write queue capacity.
const PER_SUB_WRITE_QUEUE_CAP: usize = 64;

/// Maximum buffered out-of-order segments per UDP logical session.
const MAX_REORDER_BUFFER: usize = 128;

#[inline]
fn wrapping_seq_lt(a: u32, b: u32) -> bool {
    a != b && b.wrapping_sub(a) < (1u32 << 31)
}

/// Computes the MTU-safe UDP plaintext `max_frag` for `pattern`:
/// `mode * 164 + 492` (`656B`, `820B`, `984B`, `1148B`) for low-entropy modes `1..=4`,
/// and `1200B` when low-entropy mode is disabled.
#[inline]
pub fn udp_max_fragment_for_pattern(pattern: Option<&TrafficPattern>) -> usize {
    pattern
        .map(TrafficPattern::max_udp_data_fragment)
        .unwrap_or(MIERU_UDP_DEFAULT_MAX_FRAGMENT)
}

fn seal_udp_segment(
    cipher: &AeadCipher,
    nonce: &mut [u8; MIERU_NONCE_LEN],
    meta: SegmentMetadata,
    plaintext: &[u8],
    pattern: Option<&TrafficPattern>,
    enable_low_entropy: bool,
) -> Result<Bytes> {
    let wire_body_len = if enable_low_entropy
        && !plaintext.is_empty()
        && let Some(pat) = pattern
        && pat.low_entropy_mode != LowEntropyMode::Off
    {
        low_entropy_encoded_len(plaintext.len(), pat.low_entropy_mode as u8)?
    } else {
        plaintext.len()
    };

    let fixed_overhead = MIERU_MIN_PACKET_LEN
        + if plaintext.is_empty() {
            0
        } else {
            wire_body_len + AEAD_TAG_LEN
        };
    let pad_budget = MIERU_UDP_WIRE_PAYLOAD_CAP.saturating_sub(fixed_overhead);

    let mut clamped_storage: TrafficPattern;
    let effective_pattern = match pattern {
        Some(pat) => {
            if usize::from(pat.max_middle_padding) + usize::from(pat.max_end_padding) > pad_budget {
                clamped_storage = pat.clone();
                let mid = usize::from(pat.max_middle_padding).min(pad_budget / 3) as u8;
                let end = usize::from(pat.max_end_padding)
                    .min(pad_budget.saturating_sub(usize::from(mid)))
                    as u8;
                clamped_storage.max_middle_padding = mid;
                clamped_storage.max_end_padding = end;
                Some(&clamped_storage)
            } else {
                Some(pat)
            }
        }
        None => {
            if 64 + 128 > pad_budget {
                clamped_storage = TrafficPattern::default();
                let mid = 64usize.min(pad_budget / 3) as u8;
                let end = 128usize.min(pad_budget.saturating_sub(usize::from(mid))) as u8;
                clamped_storage.max_middle_padding = mid;
                clamped_storage.max_end_padding = end;
                Some(&clamped_storage)
            } else {
                None
            }
        }
    };

    seal_stream_segment(
        cipher,
        nonce,
        true,
        meta,
        plaintext,
        effective_pattern,
        enable_low_entropy,
    )
}

/// Maximum time to hold an out-of-order `CloseSessionRequest` waiting for missing prior segments (`1s`, `Q2`).
const PENDING_CLOSE_WAIT_CAP: Duration = Duration::from_secs(1);
/// Maximum time to defer sending a graceful local `CloseSessionRequest` while prior data segments are unACKed (`3s`).
const GRACEFUL_CLOSE_INFLIGHT_CAP: Duration = Duration::from_secs(3);

struct UdpLogicalSlot {
    handle: LogicalStreamHandle,
    tx_seq: Arc<AtomicU32>,
    next_expected_rx_seq: u32,
    reorder_buf: BTreeMap<u32, Bytes>,
    pending_close: Option<(u32, Instant)>,
    open_waiter: Option<oneshot::Sender<Result<()>>>,
    last_tx_at: Instant,
    local_write_closed: bool,
    close_queued: bool,
    peer_closed: bool,
}

impl UdpLogicalSlot {
    fn check_pending_close(&mut self) -> bool {
        if let Some((close_seq, _)) = self.pending_close
            && !wrapping_seq_lt(self.next_expected_rx_seq, close_seq)
        {
            self.pending_close = None;
            self.peer_closed = true;
            self.handle.mark_remote_closed();
            return true;
        }
        false
    }

    fn flush_reordered(&mut self) -> bool {
        while let Some(next_chunk) = self.reorder_buf.remove(&self.next_expected_rx_seq) {
            if !self.handle.try_deliver(next_chunk.clone()) {
                self.reorder_buf.insert(self.next_expected_rx_seq, next_chunk);
                break;
            }
            self.next_expected_rx_seq = self.next_expected_rx_seq.wrapping_add(1);
        }
        self.check_pending_close()
    }

    fn feed_ordered(&mut self, seq: u32, payload: Bytes) -> bool {
        if seq == self.next_expected_rx_seq {
            if !self.handle.try_deliver(payload) {
                return false;
            }
            self.next_expected_rx_seq = self.next_expected_rx_seq.wrapping_add(1);
            if let Some((_, ref mut dl)) = self.pending_close {
                *dl = Instant::now() + PENDING_CLOSE_WAIT_CAP;
            }
            self.flush_reordered()
        } else if seq.wrapping_sub(self.next_expected_rx_seq) < (1u32 << 30)
            && self.reorder_buf.len() < MAX_REORDER_BUFFER
        {
            if let std::collections::btree_map::Entry::Vacant(v) = self.reorder_buf.entry(seq) {
                v.insert(payload);
                if let Some((close_seq, ref mut dl)) = self.pending_close
                    && wrapping_seq_lt(seq, close_seq)
                {
                    *dl = Instant::now() + PENDING_CLOSE_WAIT_CAP;
                }
            }
            false
        } else {
            false
        }
    }

    #[inline]
    fn advertised_window(&self) -> u16 {
        let win = self
            .handle
            .shared
            .advertised_window_segments(MIERU_UDP_MAX_CWND);
        if win == 0 {
            self.handle.shared.window_zeroed.store(true, Ordering::Release);
        }
        win
    }
}

#[derive(Clone, Debug)]
enum InflightKind {
    OpenSessionResponse,
    Data {
        payload: Bytes,
        low_entropy: bool,
    },
    CloseSessionRequest,
}

impl InflightKind {
    #[inline]
    const fn is_data(&self) -> bool {
        matches!(self, Self::Data { .. })
    }

    #[inline]
    const fn max_retries(&self) -> u8 {
        MIERU_UDP_MAX_RETRIES
    }
}

struct InflightSegment {
    session_id: u32,
    seq: u32,
    kind: InflightKind,
    sent_at: Instant,
    rto: Duration,
    retries: u8,
}

struct UdpSendWindow {
    cwnd: usize,
    peer_windows: HashMap<u32, usize>,
    last_ack_progress: HashMap<u32, Instant>,
    total_inflight: usize,
    data_inflight: usize,
    by_session: HashMap<u32, BTreeMap<u32, InflightSegment>>,
}

impl UdpSendWindow {
    fn new() -> Self {
        Self {
            cwnd: MIERU_UDP_INIT_CWND,
            peer_windows: HashMap::new(),
            last_ack_progress: HashMap::new(),
            total_inflight: 0,
            data_inflight: 0,
            by_session: HashMap::new(),
        }
    }

    #[inline]
    fn global_window_limit(&self) -> usize {
        self.cwnd
            .clamp(MIERU_UDP_MIN_CWND, MIERU_UDP_MAX_CWND)
            .min(MIERU_UDP_MAX_INFLIGHT)
    }

    #[inline]
    fn can_send_global(&self) -> bool {
        self.data_inflight < self.global_window_limit()
    }

    #[inline]
    fn peer_window_for(&self, sid: u32) -> usize {
        self.peer_windows
            .get(&sid)
            .copied()
            .unwrap_or(MIERU_UDP_MAX_CWND)
    }

    #[inline]
    fn last_progress_for(&self, sid: u32) -> Option<Instant> {
        self.last_ack_progress.get(&sid).copied()
    }

    #[inline]
    fn summary_peer_window(&self) -> usize {
        self.peer_windows
            .values()
            .copied()
            .max()
            .unwrap_or(MIERU_UDP_MAX_CWND)
    }

    #[inline]
    fn session_inflight(&self, sid: u32) -> usize {
        self.by_session.get(&sid).map_or(0, BTreeMap::len)
    }

    #[inline]
    fn session_data_inflight(&self, sid: u32) -> usize {
        self.by_session
            .get(&sid)
            .map_or(0, |m| m.values().filter(|s| s.kind.is_data()).count())
    }

    #[inline]
    fn has_inflight_for_session(&self, sid: u32) -> bool {
        self.session_inflight(sid) > 0
    }

    #[inline]
    fn can_send_for_session(&self, sid: u32) -> bool {
        self.can_send_global() && self.session_data_inflight(sid) < self.peer_window_for(sid)
    }

    fn record_sent(&mut self, seg: InflightSegment) {
        let is_data = seg.kind.is_data();
        let prev = self
            .by_session
            .entry(seg.session_id)
            .or_default()
            .insert(seg.seq, seg);
        match prev {
            None => {
                self.total_inflight += 1;
                if is_data {
                    self.data_inflight += 1;
                }
            }
            Some(old) => match (old.kind.is_data(), is_data) {
                (false, true) => self.data_inflight += 1,
                (true, false) => self.data_inflight = self.data_inflight.saturating_sub(1),
                _ => {}
            },
        }
    }

    fn remove_session(&mut self, sid: u32) -> bool {
        self.peer_windows.remove(&sid);
        self.last_ack_progress.remove(&sid);
        if let Some(map) = self.by_session.remove(&sid) {
            let n = map.len();
            let n_data = map.values().filter(|s| s.kind.is_data()).count();
            self.total_inflight = self.total_inflight.saturating_sub(n);
            self.data_inflight = self.data_inflight.saturating_sub(n_data);
            return n > 0;
        }
        false
    }

    fn clear_all(&mut self) {
        self.by_session.clear();
        self.peer_windows.clear();
        self.last_ack_progress.clear();
        self.total_inflight = 0;
        self.data_inflight = 0;
    }

    /// Updates per-session `peer_window` and acknowledges segments with `seq < unack_seq`.
    /// Returns `(should_wake_writer, session_inflight_now_empty)`.
    fn on_ack(&mut self, sid: u32, unack_seq: u32, advertised_win: u16) -> (bool, bool) {
        let prev_can_send_sid = self.can_send_for_session(sid);
        let prev_can_send_global = self.can_send_global();
        self.peer_windows.insert(sid, usize::from(advertised_win));

        let mut acked = 0usize;
        let mut acked_data = 0usize;
        let mut now_empty = true;
        if let Some(map) = self.by_session.get_mut(&sid) {
            let acked_seqs: Vec<u32> = map
                .keys()
                .copied()
                .filter(|&seq| wrapping_seq_lt(seq, unack_seq))
                .collect();
            for seq in acked_seqs {
                if let Some(removed) = map.remove(&seq) {
                    acked += 1;
                    if removed.kind.is_data() {
                        acked_data += 1;
                    }
                }
            }
            now_empty = map.is_empty();
            if now_empty {
                self.by_session.remove(&sid);
            }
        }
        self.total_inflight = self.total_inflight.saturating_sub(acked);
        self.data_inflight = self.data_inflight.saturating_sub(acked_data);
        if acked > 0 {
            self.last_ack_progress.insert(sid, Instant::now());
        }
        if acked_data > 0 {
            self.cwnd = (self.cwnd + acked_data).clamp(MIERU_UDP_MIN_CWND, MIERU_UDP_MAX_CWND);
        }
        let wake = acked > 0
            || (!prev_can_send_sid && self.can_send_for_session(sid))
            || (!prev_can_send_global && self.can_send_global());
        (wake, now_empty)
    }

    fn next_rto_instant(&self) -> Option<Instant> {
        self.by_session
            .values()
            .flat_map(|m| m.values())
            .map(|seg| seg.sent_at + seg.rto)
            .min()
    }

    fn collect_expired_for_retransmit(
        &mut self,
        now: Instant,
    ) -> (Vec<(u32, u32, InflightKind)>, Vec<u32>) {
        let mut retransmits = Vec::new();
        let mut dead_sids = Vec::new();
        let mut saw_data_timeout = false;

        for (&sid, map) in &mut self.by_session {
            for seg in map.values_mut() {
                if now >= seg.sent_at + seg.rto {
                    if seg.kind.is_data() {
                        saw_data_timeout = true;
                    }
                    if seg.retries >= seg.kind.max_retries() {
                        if !dead_sids.contains(&sid) {
                            dead_sids.push(sid);
                        }
                    } else {
                        seg.retries += 1;
                        seg.rto = (seg.rto * 2).min(MIERU_UDP_MAX_RTO);
                        seg.sent_at = now;
                        retransmits.push((seg.session_id, seg.seq, seg.kind.clone()));
                    }
                }
            }
        }

        if saw_data_timeout {
            // Multiplicative congestion backoff (`cwnd * 0.7`, clamped to `[16, 4096]`).
            self.cwnd =
                ((self.cwnd as f64 * 0.7) as usize).clamp(MIERU_UDP_MIN_CWND, MIERU_UDP_MAX_CWND);
        }

        if !dead_sids.is_empty() {
            for &dead_sid in &dead_sids {
                self.remove_session(dead_sid);
            }
            retransmits.retain(|(sid, _, _)| !dead_sids.contains(sid));
        }

        (retransmits, dead_sids)
    }
}

struct NewSubStreamReg {
    sid: u32,
    rx: mpsc::Receiver<StreamWriteEvent>,
    shared: Arc<LogicalStreamShared>,
}

struct SubStreamQueue {
    rx: mpsc::Receiver<StreamWriteEvent>,
    shared: Arc<LogicalStreamShared>,
    pending_data: Option<Bytes>,
    zero_win_probe_due: Option<Instant>,
    deferred_close: Option<(bool, Instant)>,
}

#[allow(clippy::too_many_arguments)]
async fn transmit_udp_data_segment(
    is_server: bool,
    peer_addr: SocketAddr,
    username: &str,
    cipher_swap: &ArcSwap<AeadCipher>,
    pattern: Option<&TrafficPattern>,
    socket: &UdpSocket,
    sessions: &Mutex<HashMap<u32, UdpLogicalSlot>>,
    send_window: &Mutex<UdpSendWindow>,
    low_ent: bool,
    rto_base: Duration,
    session_id: u32,
    payload: Bytes,
) {
    let slot_info = sessions.lock().get_mut(&session_id).and_then(|s| {
        (!s.local_write_closed).then(|| {
            s.last_tx_at = Instant::now();
            (
                s.tx_seq.fetch_add(1, Ordering::Relaxed),
                s.next_expected_rx_seq,
                s.advertised_window(),
            )
        })
    });
    if let Some((seq, unack_seq, win_sz)) = slot_info {
        send_window.lock().record_sent(InflightSegment {
            session_id,
            seq,
            kind: InflightKind::Data {
                payload: payload.clone(),
                low_entropy: low_ent,
            },
            sent_at: Instant::now(),
            rto: rto_base,
            retries: 0,
        });
        let proto = if is_server {
            ProtocolType::DataServerToClient
        } else {
            ProtocolType::DataClientToServer
        };
        let meta =
            SegmentMetadata::new_data(proto, session_id, seq, unack_seq, win_sz, now_unix_secs());
        let mut pkt_nonce = generate_tagged_nonce(Some(username.as_bytes()), pattern);
        let cipher_cur = cipher_swap.load_full();
        if let Ok(dgram) =
            seal_udp_segment(&cipher_cur, &mut pkt_nonce, meta, &payload, pattern, low_ent)
        {
            let _ = socket.send_to(&dgram, peer_addr).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn transmit_udp_close_event(
    peer_addr: SocketAddr,
    username: &str,
    cipher_swap: &ArcSwap<AeadCipher>,
    pattern: Option<&TrafficPattern>,
    socket: &UdpSocket,
    sessions: &Mutex<HashMap<u32, UdpLogicalSlot>>,
    send_window: &Mutex<UdpSendWindow>,
    rto_base: Duration,
    session_id: u32,
    is_full_close: bool,
) -> bool {
    enum CloseAction {
        SendReliableRequest(u32),
        SendImmediateResponse(u32),
        None,
    }

    let (action, remove_sub_queue) = {
        let mut guard = sessions.lock();
        if let Some(slot) = guard.get_mut(&session_id) {
            if !slot.local_write_closed {
                slot.local_write_closed = true;
                slot.close_queued = true;
                let seq = slot.tx_seq.fetch_add(1, Ordering::Relaxed);
                if slot.peer_closed {
                    guard.remove(&session_id);
                    (CloseAction::SendImmediateResponse(seq), true)
                } else {
                    (CloseAction::SendReliableRequest(seq), is_full_close)
                }
            } else {
                slot.close_queued = true;
                let done =
                    slot.peer_closed || !send_window.lock().has_inflight_for_session(session_id);
                if done {
                    guard.remove(&session_id);
                }
                (CloseAction::None, is_full_close || done)
            }
        } else {
            (CloseAction::None, true)
        }
    };

    match action {
        CloseAction::SendReliableRequest(seq) => {
            send_window.lock().record_sent(InflightSegment {
                session_id,
                seq,
                kind: InflightKind::CloseSessionRequest,
                sent_at: Instant::now(),
                rto: rto_base,
                retries: 0,
            });
            let meta = SegmentMetadata::new_session_ctrl(
                ProtocolType::CloseSessionRequest,
                session_id,
                seq,
                now_unix_secs(),
            );
            let mut pkt_nonce = generate_tagged_nonce(Some(username.as_bytes()), pattern);
            let cipher_cur = cipher_swap.load_full();
            if let Ok(dgram) =
                seal_udp_segment(&cipher_cur, &mut pkt_nonce, meta, &[], pattern, false)
            {
                let _ = socket.send_to(&dgram, peer_addr).await;
            }
        }
        CloseAction::SendImmediateResponse(seq) => {
            send_window.lock().remove_session(session_id);
            let meta = SegmentMetadata::new_session_ctrl(
                ProtocolType::CloseSessionResponse,
                session_id,
                seq,
                now_unix_secs(),
            );
            let mut pkt_nonce = generate_tagged_nonce(Some(username.as_bytes()), pattern);
            let cipher_cur = cipher_swap.load_full();
            if let Ok(dgram) =
                seal_udp_segment(&cipher_cur, &mut pkt_nonce, meta, &[], pattern, false)
            {
                let _ = socket.send_to(&dgram, peer_addr).await;
            }
        }
        CloseAction::None => {}
    }

    remove_sub_queue
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_session_writer(
    is_server: bool,
    peer_addr: SocketAddr,
    username: String,
    cipher_w: Arc<ArcSwap<AeadCipher>>,
    pattern_w: Option<Arc<TrafficPattern>>,
    socket_w: Arc<UdpSocket>,
    sessions_w: Arc<Mutex<HashMap<u32, UdpLogicalSlot>>>,
    send_win_w: Arc<Mutex<UdpSendWindow>>,
    win_notify_w: Arc<Notify>,
    reopen_sids_w: Arc<Mutex<Vec<u32>>>,
    mut new_sub_rx: mpsc::UnboundedReceiver<NewSubStreamReg>,
    low_ent_w: Arc<AtomicBool>,
    active_w: Option<Arc<AtomicU64>>,
    closed_w: Arc<AtomicBool>,
    cancel_w: CancellationToken,
    exited_w: Option<Arc<AtomicBool>>,
    rto_base: Duration,
    keepalive_interval: Duration,
) {
    let mut sub_queues: HashMap<u32, SubStreamQueue> = HashMap::new();
    let mut reopen_ack_repeats: HashMap<u32, (u8, Instant)> = HashMap::new();
    let mut new_sub_closed = false;
    let mut rr_cursor: usize = 0;
    const ZERO_WINDOW_PROBE_INTERVAL: Duration = Duration::from_millis(200);

    loop {
        if cancel_w.is_cancelled() {
            break;
        }

        while let Ok(reg) = new_sub_rx.try_recv() {
            sub_queues.insert(
                reg.sid,
                SubStreamQueue {
                    rx: reg.rx,
                    shared: reg.shared,
                    pending_data: None,
                    zero_win_probe_due: None,
                    deferred_close: None,
                },
            );
        }

        // 0a. Expire any out-of-order `CloseSessionRequest` slots whose missing prior data never arrived within 1s (`Q2`).
        let expired_pending_closes: Vec<(u32, u32)> = {
            let now = Instant::now();
            let mut guard = sessions_w.lock();
            let expired_sids: Vec<u32> = guard
                .iter()
                .filter_map(|(&sid, slot)| {
                    slot.pending_close
                        .and_then(|(_, dl)| (now >= dl).then_some(sid))
                })
                .collect();
            let mut out = Vec::with_capacity(expired_sids.len());
            for sid in expired_sids {
                if let Some(mut slot) = guard.remove(&sid) {
                    let truncated = slot.pending_close.is_some_and(|(close_seq, _)| {
                        wrapping_seq_lt(slot.next_expected_rx_seq, close_seq)
                    });
                    if truncated {
                        slot.handle.mark_aborted();
                    } else {
                        slot.peer_closed = true;
                        slot.handle.mark_remote_closed();
                    }
                    let resp_seq = slot.tx_seq.fetch_add(1, Ordering::Relaxed);
                    out.push((sid, resp_seq));
                }
            }
            out
        };
        if !expired_pending_closes.is_empty() {
            let cipher_cur = cipher_w.load_full();
            for (sid, resp_seq) in expired_pending_closes {
                sub_queues.remove(&sid);
                send_win_w.lock().remove_session(sid);
                let resp = SegmentMetadata::new_session_ctrl(
                    ProtocolType::CloseSessionResponse,
                    sid,
                    resp_seq,
                    now_unix_secs(),
                );
                let mut pkt_nonce =
                    generate_tagged_nonce(Some(username.as_bytes()), pattern_w.as_deref());
                if let Ok(dgram) =
                    seal_udp_segment(&cipher_cur, &mut pkt_nonce, resp, &[], pattern_w.as_deref(), false)
                {
                    let _ = socket_w.send_to(&dgram, peer_addr).await;
                }
            }
        }

        // 0b. Proactive window-reopen ACK emission (+ 2 bounded follow-up repeats so lost reopen ACKs recover against any peer!).
        let mut reopened_sids: Vec<u32> = std::mem::take(&mut *reopen_sids_w.lock());
        for &sid in &reopened_sids {
            reopen_ack_repeats.insert(sid, (2, Instant::now() + ZERO_WINDOW_PROBE_INTERVAL));
        }
        {
            let now = Instant::now();
            let mut finished_repeats = Vec::new();
            for (&sid, (left, due)) in &mut reopen_ack_repeats {
                if now >= *due {
                    if !reopened_sids.contains(&sid) {
                        reopened_sids.push(sid);
                    }
                    *left = left.saturating_sub(1);
                    if *left == 0 {
                        finished_repeats.push(sid);
                    } else {
                        *due = now + ZERO_WINDOW_PROBE_INTERVAL * 2;
                    }
                }
            }
            for sid in finished_repeats {
                reopen_ack_repeats.remove(&sid);
            }
        }
        if !reopened_sids.is_empty() {
            let cipher_cur = cipher_w.load_full();
            let ack_proto = if is_server {
                ProtocolType::AckServerToClient
            } else {
                ProtocolType::AckClientToServer
            };
            for sid in reopened_sids {
                let (ack_state, close_done_seq) = {
                    let mut guard = sessions_w.lock();
                    if let Some(slot) = guard.get_mut(&sid) {
                        if slot.peer_closed {
                            (None, None)
                        } else {
                            let closed_now = slot.flush_reordered();
                            let win_sz = slot.advertised_window();
                            if win_sz > 0 {
                                slot.last_tx_at = Instant::now();
                            }
                            let ack = (win_sz > 0).then_some((slot.next_expected_rx_seq, win_sz));
                            let cseq = closed_now
                                .then(|| slot.tx_seq.fetch_add(1, Ordering::Relaxed));
                            if closed_now {
                                guard.remove(&sid);
                            }
                            (ack, cseq)
                        }
                    } else {
                        (None, None)
                    }
                };
                if let Some((cum_ack, win_sz)) = ack_state {
                    let ack = SegmentMetadata::new_data(
                        ack_proto,
                        sid,
                        0,
                        cum_ack,
                        win_sz,
                        now_unix_secs(),
                    );
                    let mut pkt_nonce =
                        generate_tagged_nonce(Some(username.as_bytes()), pattern_w.as_deref());
                    if let Ok(dgram) = seal_udp_segment(
                        &cipher_cur,
                        &mut pkt_nonce,
                        ack,
                        &[],
                        pattern_w.as_deref(),
                        false,
                    ) {
                        let _ = socket_w.send_to(&dgram, peer_addr).await;
                    }
                }
                if let Some(resp_seq) = close_done_seq {
                    send_win_w.lock().remove_session(sid);
                    let resp = SegmentMetadata::new_session_ctrl(
                        ProtocolType::CloseSessionResponse,
                        sid,
                        resp_seq,
                        now_unix_secs(),
                    );
                    let mut pkt_nonce =
                        generate_tagged_nonce(Some(username.as_bytes()), pattern_w.as_deref());
                    if let Ok(dgram) = seal_udp_segment(
                        &cipher_cur,
                        &mut pkt_nonce,
                        resp,
                        &[],
                        pattern_w.as_deref(),
                        false,
                    ) {
                        let _ = socket_w.send_to(&dgram, peer_addr).await;
                    }
                }
            }
        }

        // 1. Process RTO retransmissions and max-retry dead sessions
        let (retransmits, dead_sids) = {
            let now_inst = Instant::now();
            send_win_w.lock().collect_expired_for_retransmit(now_inst)
        };

        if !dead_sids.is_empty() {
            let dead_close_notifies: Vec<(u32, u32)> = {
                let mut guard = sessions_w.lock();
                let mut out = Vec::with_capacity(dead_sids.len());
                for &dead_sid in &dead_sids {
                    sub_queues.remove(&dead_sid);
                    reopen_ack_repeats.remove(&dead_sid);
                    if let Some(mut slot) = guard.remove(&dead_sid) {
                        if let Some(waiter) = slot.open_waiter.take() {
                            let _ = waiter.send(Err(anyhow::anyhow!(
                                "mieru udp session retransmission limit exceeded"
                            )));
                        }
                        if slot.peer_closed {
                            slot.handle.mark_remote_closed();
                        } else {
                            slot.handle.mark_aborted();
                        }
                        let close_seq = slot.tx_seq.fetch_add(1, Ordering::Relaxed);
                        out.push((dead_sid, close_seq));
                    }
                }
                out
            };
            if !dead_close_notifies.is_empty() {
                let cipher_cur = cipher_w.load_full();
                for (dead_sid, close_seq) in dead_close_notifies {
                    let close_req = SegmentMetadata::new_session_ctrl(
                        ProtocolType::CloseSessionRequest,
                        dead_sid,
                        close_seq,
                        now_unix_secs(),
                    );
                    let mut pkt_nonce =
                        generate_tagged_nonce(Some(username.as_bytes()), pattern_w.as_deref());
                    if let Ok(dgram) = seal_udp_segment(
                        &cipher_cur,
                        &mut pkt_nonce,
                        close_req,
                        &[],
                        pattern_w.as_deref(),
                        false,
                    ) {
                        let _ = socket_w.send_to(&dgram, peer_addr).await;
                    }
                }
            }
        }

        if !retransmits.is_empty() {
            let cipher_cur = cipher_w.load_full();
            let data_proto = if is_server {
                ProtocolType::DataServerToClient
            } else {
                ProtocolType::DataClientToServer
            };
            for (sid, seq, kind) in retransmits {
                match kind {
                    InflightKind::OpenSessionResponse => {
                        if !sessions_w.lock().contains_key(&sid) {
                            send_win_w.lock().remove_session(sid);
                            continue;
                        }
                        let meta = SegmentMetadata::new_session_ctrl(
                            ProtocolType::OpenSessionResponse,
                            sid,
                            seq,
                            now_unix_secs(),
                        );
                        let mut pkt_nonce = generate_tagged_nonce(
                            Some(username.as_bytes()),
                            pattern_w.as_deref(),
                        );
                        if let Ok(dgram) = seal_udp_segment(
                            &cipher_cur,
                            &mut pkt_nonce,
                            meta,
                            &[],
                            pattern_w.as_deref(),
                            false,
                        ) {
                            let _ = socket_w.send_to(&dgram, peer_addr).await;
                        }
                    }
                    InflightKind::Data {
                        payload,
                        low_entropy,
                    } => {
                        let slot_ack = sessions_w
                            .lock()
                            .get(&sid)
                            .map(|s| (s.next_expected_rx_seq, s.advertised_window()));
                        let Some((unack_seq, win_sz)) = slot_ack else {
                            send_win_w.lock().remove_session(sid);
                            continue;
                        };
                        let meta = SegmentMetadata::new_data(
                            data_proto,
                            sid,
                            seq,
                            unack_seq,
                            win_sz,
                            now_unix_secs(),
                        );
                        let mut pkt_nonce = generate_tagged_nonce(
                            Some(username.as_bytes()),
                            pattern_w.as_deref(),
                        );
                        if let Ok(dgram) = seal_udp_segment(
                            &cipher_cur,
                            &mut pkt_nonce,
                            meta,
                            &payload,
                            pattern_w.as_deref(),
                            low_entropy,
                        ) {
                            let _ = socket_w.send_to(&dgram, peer_addr).await;
                        }
                    }
                    InflightKind::CloseSessionRequest => {
                        let meta = SegmentMetadata::new_session_ctrl(
                            ProtocolType::CloseSessionRequest,
                            sid,
                            seq,
                            now_unix_secs(),
                        );
                        let mut pkt_nonce = generate_tagged_nonce(
                            Some(username.as_bytes()),
                            pattern_w.as_deref(),
                        );
                        if let Ok(dgram) = seal_udp_segment(
                            &cipher_cur,
                            &mut pkt_nonce,
                            meta,
                            &[],
                            pattern_w.as_deref(),
                            false,
                        ) {
                            let _ = socket_w.send_to(&dgram, peer_addr).await;
                        }
                    }
                }
            }
            continue;
        }

        // 2. Round-robin non-blocking drain across active sub-streams so a window-0 paused
        //    stream never blocks healthy sibling sub-streams (#82).
        let mut did_work = false;
        if !sub_queues.is_empty() {
            let mut sids: Vec<u32> = sub_queues.keys().copied().collect();
            let rot = rr_cursor % sids.len();
            sids.rotate_left(rot);

            for sid in sids {
                if !sessions_w.lock().contains_key(&sid) {
                    sub_queues.remove(&sid);
                    continue;
                }

                let mut remove_q = false;
                enum ReadyAction {
                    None,
                    SendData(Bytes),
                    SendClose { full_close: bool },
                }
                let mut ready_action = ReadyAction::None;

                if let Some(q) = sub_queues.get_mut(&sid) {
                    if q.pending_data.is_some() && q.shared.closed.load(Ordering::Acquire) {
                        // Local stream dropped while paused on `peer_window == 0`: drop unsent chunk
                        // so `CloseSessionRequest` can proceed without hanging.
                        q.pending_data = None;
                        q.zero_win_probe_due = None;
                    }

                    if let Some((full_close, since)) = q.deferred_close {
                        let aborted = q.shared.closed.load(Ordering::Acquire);
                        let (inflight_remaining, effective_since) = {
                            let sw = send_win_w.lock();
                            let rem = sw.has_inflight_for_session(sid);
                            let prog = sw.last_progress_for(sid).map_or(since, |p| since.max(p));
                            (rem, prog)
                        };
                        if !inflight_remaining
                            || effective_since.elapsed() >= GRACEFUL_CLOSE_INFLIGHT_CAP
                        {
                            q.deferred_close = None;
                            ready_action = ReadyAction::SendClose {
                                full_close: full_close || aborted,
                            };
                        }
                    } else if q.pending_data.is_some() {
                        if send_win_w.lock().can_send_for_session(sid) {
                            q.zero_win_probe_due = None;
                            ready_action = ReadyAction::SendData(q.pending_data.take().unwrap());
                        }
                    } else {
                        match q.rx.try_recv() {
                            Ok(StreamWriteEvent::Data { payload, .. }) => {
                                if send_win_w.lock().can_send_for_session(sid) {
                                    q.zero_win_probe_due = None;
                                    ready_action = ReadyAction::SendData(payload);
                                } else {
                                    q.pending_data = Some(payload);
                                }
                            }
                            Ok(StreamWriteEvent::HalfClose { .. }) => {
                                if send_win_w.lock().has_inflight_for_session(sid) {
                                    q.deferred_close = Some((false, Instant::now()));
                                } else {
                                    ready_action = ReadyAction::SendClose { full_close: false };
                                }
                            }
                            Ok(StreamWriteEvent::Close { .. }) => {
                                if send_win_w.lock().has_inflight_for_session(sid) {
                                    q.deferred_close = Some((true, Instant::now()));
                                } else {
                                    ready_action = ReadyAction::SendClose { full_close: true };
                                }
                            }
                            Err(mpsc::error::TryRecvError::Empty) => {}
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                if q.shared.closed.load(Ordering::Acquire) {
                                    if send_win_w.lock().has_inflight_for_session(sid) {
                                        q.deferred_close = Some((true, Instant::now()));
                                    } else {
                                        ready_action = ReadyAction::SendClose { full_close: true };
                                        remove_q = true;
                                    }
                                } else {
                                    remove_q = true;
                                }
                            }
                        }
                    }
                }

                match ready_action {
                    ReadyAction::None => {}
                    ReadyAction::SendData(payload) => {
                        if let Some(ref ts) = active_w {
                            ts.store(now_unix_secs(), Ordering::Relaxed);
                        }
                        let low_ent = low_ent_w.load(Ordering::Acquire);
                        transmit_udp_data_segment(
                            is_server,
                            peer_addr,
                            &username,
                            &cipher_w,
                            pattern_w.as_deref(),
                            &socket_w,
                            &sessions_w,
                            &send_win_w,
                            low_ent,
                            rto_base,
                            sid,
                            payload,
                        )
                        .await;
                        did_work = true;
                    }
                    ReadyAction::SendClose { full_close } => {
                        if let Some(ref ts) = active_w {
                            ts.store(now_unix_secs(), Ordering::Relaxed);
                        }
                        let should_remove = transmit_udp_close_event(
                            peer_addr,
                            &username,
                            &cipher_w,
                            pattern_w.as_deref(),
                            &socket_w,
                            &sessions_w,
                            &send_win_w,
                            rto_base,
                            sid,
                            full_close,
                        )
                        .await;
                        if should_remove {
                            remove_q = true;
                        }
                        did_work = true;
                    }
                }

                if remove_q {
                    sub_queues.remove(&sid);
                    reopen_ack_repeats.remove(&sid);
                }
            }
        }

        // 2b. Per-stream zero-window probe (`Q1` + `P3`): runs even while sibling streams are busy (`did_work == true`),
        //     and ONLY arms `zero_win_probe_due` on streams that are window-blocked with ZERO inflight segments!
        let now_check = Instant::now();
        let mut due_zero_win_probes: Vec<u32> = Vec::new();
        for (&sid, q) in &mut sub_queues {
            let is_zero_win_no_inflight = if q.pending_data.is_some() {
                let sw = send_win_w.lock();
                !sw.can_send_for_session(sid) && !sw.has_inflight_for_session(sid)
            } else {
                false
            };
            if is_zero_win_no_inflight {
                match q.zero_win_probe_due {
                    None => {
                        q.zero_win_probe_due = Some(now_check + ZERO_WINDOW_PROBE_INTERVAL);
                    }
                    Some(due) if now_check >= due => {
                        q.zero_win_probe_due = Some(now_check + ZERO_WINDOW_PROBE_INTERVAL);
                        due_zero_win_probes.push(sid);
                    }
                    Some(_) => {}
                }
            } else {
                q.zero_win_probe_due = None;
            }
        }

        if !due_zero_win_probes.is_empty() {
            let cipher_cur = cipher_w.load_full();
            let data_proto = if is_server {
                ProtocolType::DataServerToClient
            } else {
                ProtocolType::DataClientToServer
            };
            for sid in due_zero_win_probes {
                let slot_ack = sessions_w.lock().get_mut(&sid).and_then(|s| {
                    (!s.peer_closed && s.open_waiter.is_none()).then(|| {
                        s.last_tx_at = now_check;
                        (s.next_expected_rx_seq, s.advertised_window())
                    })
                });
                if let Some((unack_seq, win_sz)) = slot_ack {
                    let probe = SegmentMetadata::new_data(
                        data_proto,
                        sid,
                        0,
                        unack_seq,
                        win_sz,
                        now_unix_secs(),
                    );
                    let mut pkt_nonce =
                        generate_tagged_nonce(Some(username.as_bytes()), pattern_w.as_deref());
                    if let Ok(dgram) = seal_udp_segment(
                        &cipher_cur,
                        &mut pkt_nonce,
                        probe,
                        &[],
                        pattern_w.as_deref(),
                        false,
                    ) {
                        let _ = socket_w.send_to(&dgram, peer_addr).await;
                    }
                }
            }
        }

        // 2c. Per-session bidirectional idle `Ack` keepalive (`Q8` + `Section 四`):
        //     - Tracks `slot.last_tx_at` independently per `sid` so busy sibling streams never starve
        //       idle streams and multiple concurrent idle streams ALL receive periodic `Ack`s before 60s;
        //     - Skips half-open sessions (`slot.open_waiter.is_none()`, `Q8`).
        let due_keepalives: Vec<(u32, u32, u16)> = {
            let mut guard = sessions_w.lock();
            let mut due = Vec::new();
            for (&sid, slot) in guard.iter_mut() {
                if !slot.peer_closed
                    && !slot.close_queued
                    && slot.open_waiter.is_none()
                    && now_check.saturating_duration_since(slot.last_tx_at) >= keepalive_interval
                {
                    slot.last_tx_at = now_check;
                    due.push((sid, slot.next_expected_rx_seq, slot.advertised_window()));
                }
            }
            due
        };
        if !due_keepalives.is_empty() {
            let cipher_cur = cipher_w.load_full();
            let ack_proto = if is_server {
                ProtocolType::AckServerToClient
            } else {
                ProtocolType::AckClientToServer
            };
            for (sid, unack_seq, win_sz) in due_keepalives {
                let ack = SegmentMetadata::new_data(
                    ack_proto,
                    sid,
                    0,
                    unack_seq,
                    win_sz,
                    now_unix_secs(),
                );
                let mut pkt_nonce =
                    generate_tagged_nonce(Some(username.as_bytes()), pattern_w.as_deref());
                if let Ok(dgram) = seal_udp_segment(
                    &cipher_cur,
                    &mut pkt_nonce,
                    ack,
                    &[],
                    pattern_w.as_deref(),
                    false,
                ) {
                    let _ = socket_w.send_to(&dgram, peer_addr).await;
                }
            }
        }

        if did_work {
            rr_cursor = rr_cursor.wrapping_add(1);
            continue;
        }

        if new_sub_closed
            && sub_queues.is_empty()
            && send_win_w.lock().total_inflight == 0
            && reopen_sids_w.lock().is_empty()
        {
            break;
        }

        // 3. Suspend until cancelled, ACK/window notification arrives, RTO expires, or a writable sub-stream emits an event.
        let win_notified = win_notify_w.notified();
        tokio::pin!(win_notified);
        win_notified.as_mut().enable();

        if !reopen_sids_w.lock().is_empty() {
            continue;
        }

        // Re-check if an ACK opened window or cleared inflight for a deferred close right before `win_notified.enable()`
        let any_unblocked = sub_queues.iter().any(|(&sid, q)| {
            let aborted = q.shared.closed.load(Ordering::Acquire);
            (q.pending_data.is_some()
                && (aborted || send_win_w.lock().can_send_for_session(sid)))
                || (q.deferred_close.is_some()
                    && !send_win_w.lock().has_inflight_for_session(sid))
        });
        if any_unblocked {
            continue;
        }

        let next_deadline = {
            let mut dl = send_win_w.lock().next_rto_instant();
            for (&sid, q) in &sub_queues {
                if let Some(probe_dl) = q.zero_win_probe_due {
                    dl = Some(dl.map_or(probe_dl, |cur| cur.min(probe_dl)));
                }
                if let Some((_, since)) = q.deferred_close {
                    let eff_since = send_win_w
                        .lock()
                        .last_progress_for(sid)
                        .map_or(since, |p| since.max(p));
                    let close_dl = eff_since + GRACEFUL_CLOSE_INFLIGHT_CAP;
                    dl = Some(dl.map_or(close_dl, |cur| cur.min(close_dl)));
                }
            }
            for &(_, rep_dl) in reopen_ack_repeats.values() {
                dl = Some(dl.map_or(rep_dl, |cur| cur.min(rep_dl)));
            }
            let (min_keepalive_dl, min_pending_close_dl) = {
                let guard = sessions_w.lock();
                let min_ka = guard
                    .values()
                    .filter(|s| !s.peer_closed && !s.close_queued && s.open_waiter.is_none())
                    .map(|s| s.last_tx_at + keepalive_interval)
                    .min();
                let min_pc = guard
                    .values()
                    .filter_map(|s| s.pending_close.map(|(_, d)| d))
                    .min();
                (min_ka, min_pc)
            };
            if let Some(pc_dl) = min_pending_close_dl {
                dl = Some(dl.map_or(pc_dl, |cur| cur.min(pc_dl)));
            }
            if let Some(ka_dl) = min_keepalive_dl {
                dl = Some(dl.map_or(ka_dl, |cur| cur.min(ka_dl)));
            }
            dl
        };

        let cancel_fut = cancel_w.cancelled();
        tokio::pin!(cancel_fut);
        let rto_sleep = async {
            match next_deadline {
                Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(rto_sleep);

        enum WaitWake {
            Cancelled,
            Woken,
            NewSub(NewSubStreamReg),
            NewSubClosed,
            SubEvent(u32, StreamWriteEvent),
            SubDisconnected(u32),
        }

        let wake = poll_fn(|cx| {
            if cancel_fut.as_mut().poll(cx).is_ready() {
                return Poll::Ready(WaitWake::Cancelled);
            }
            if win_notified.as_mut().poll(cx).is_ready() {
                return Poll::Ready(WaitWake::Woken);
            }
            if rto_sleep.as_mut().poll(cx).is_ready() {
                return Poll::Ready(WaitWake::Woken);
            }
            if !new_sub_closed {
                match new_sub_rx.poll_recv(cx) {
                    Poll::Ready(Some(reg)) => return Poll::Ready(WaitWake::NewSub(reg)),
                    Poll::Ready(None) => return Poll::Ready(WaitWake::NewSubClosed),
                    Poll::Pending => {}
                }
            }
            for (&sid, q) in &mut sub_queues {
                if q.pending_data.is_none() && q.deferred_close.is_none() {
                    match q.rx.poll_recv(cx) {
                        Poll::Ready(Some(ev)) => return Poll::Ready(WaitWake::SubEvent(sid, ev)),
                        Poll::Ready(None) => return Poll::Ready(WaitWake::SubDisconnected(sid)),
                        Poll::Pending => {}
                    }
                }
            }
            Poll::Pending
        })
        .await;

        match wake {
            WaitWake::Cancelled => break,
            WaitWake::Woken => {}
            WaitWake::NewSub(reg) => {
                sub_queues.insert(
                    reg.sid,
                    SubStreamQueue {
                        rx: reg.rx,
                        shared: reg.shared,
                        pending_data: None,
                        zero_win_probe_due: None,
                        deferred_close: None,
                    },
                );
            }
            WaitWake::NewSubClosed => {
                new_sub_closed = true;
            }
            WaitWake::SubEvent(sid, ev) => match ev {
                StreamWriteEvent::Data { payload, .. } => {
                    if send_win_w.lock().can_send_for_session(sid) {
                        if let Some(ref ts) = active_w {
                            ts.store(now_unix_secs(), Ordering::Relaxed);
                        }
                        let low_ent = low_ent_w.load(Ordering::Acquire);
                        transmit_udp_data_segment(
                            is_server,
                            peer_addr,
                            &username,
                            &cipher_w,
                            pattern_w.as_deref(),
                            &socket_w,
                            &sessions_w,
                            &send_win_w,
                            low_ent,
                            rto_base,
                            sid,
                            payload,
                        )
                        .await;
                    } else if let Some(q) = sub_queues.get_mut(&sid) {
                        q.pending_data = Some(payload);
                    }
                }
                StreamWriteEvent::HalfClose { .. } => {
                    if let Some(ref ts) = active_w {
                        ts.store(now_unix_secs(), Ordering::Relaxed);
                    }
                    if send_win_w.lock().has_inflight_for_session(sid) {
                        if let Some(q) = sub_queues.get_mut(&sid) {
                            q.deferred_close = Some((false, Instant::now()));
                        }
                    } else if transmit_udp_close_event(
                        peer_addr,
                        &username,
                        &cipher_w,
                        pattern_w.as_deref(),
                        &socket_w,
                        &sessions_w,
                        &send_win_w,
                        rto_base,
                        sid,
                        false,
                    )
                    .await
                    {
                        sub_queues.remove(&sid);
                        reopen_ack_repeats.remove(&sid);
                    }
                }
                StreamWriteEvent::Close { .. } => {
                    if let Some(ref ts) = active_w {
                        ts.store(now_unix_secs(), Ordering::Relaxed);
                    }
                    if send_win_w.lock().has_inflight_for_session(sid) {
                        if let Some(q) = sub_queues.get_mut(&sid) {
                            q.deferred_close = Some((true, Instant::now()));
                        }
                    } else {
                        let _ = transmit_udp_close_event(
                            peer_addr,
                            &username,
                            &cipher_w,
                            pattern_w.as_deref(),
                            &socket_w,
                            &sessions_w,
                            &send_win_w,
                            rto_base,
                            sid,
                            true,
                        )
                        .await;
                        sub_queues.remove(&sid);
                        reopen_ack_repeats.remove(&sid);
                    }
                }
            },
            WaitWake::SubDisconnected(sid) => {
                let closed_by_drop = sub_queues
                    .get(&sid)
                    .is_some_and(|q| q.shared.closed.load(Ordering::Acquire));
                if closed_by_drop && send_win_w.lock().has_inflight_for_session(sid) {
                    if let Some(q) = sub_queues.get_mut(&sid) {
                        q.deferred_close = Some((true, Instant::now()));
                    }
                } else {
                    sub_queues.remove(&sid);
                    reopen_ack_repeats.remove(&sid);
                    if closed_by_drop {
                        let _ = transmit_udp_close_event(
                            peer_addr,
                            &username,
                            &cipher_w,
                            pattern_w.as_deref(),
                            &socket_w,
                            &sessions_w,
                            &send_win_w,
                            rto_base,
                            sid,
                            true,
                        )
                        .await;
                    }
                }
            }
        }
    }

    closed_w.store(true, Ordering::Release);
    let remaining: HashMap<u32, UdpLogicalSlot> = std::mem::take(&mut *sessions_w.lock());
    for (_, mut slot) in remaining {
        if let Some(waiter) = slot.open_waiter.take() {
            let _ = waiter.send(Err(anyhow::anyhow!("mieru udp session shut down")));
        }
        slot.handle.mark_closed();
    }
    send_win_w.lock().clear_all();
    if let Some(exited) = exited_w {
        exited.store(true, Ordering::Release);
    }
}

fn handle_peer_ack_common(
    sessions: &Mutex<HashMap<u32, UdpLogicalSlot>>,
    send_window: &Mutex<UdpSendWindow>,
    window_notify: &Notify,
    sid: u32,
    unack_seq: u32,
    window_size: u16,
) {
    if !sessions.lock().contains_key(&sid) {
        return;
    }
    let (should_wake, inflight_empty) = send_window.lock().on_ack(sid, unack_seq, window_size);
    if inflight_empty {
        let mut guard = sessions.lock();
        if guard.get(&sid).is_some_and(|s| s.close_queued) {
            guard.remove(&sid);
            send_window.lock().remove_session(sid);
        }
    }
    if should_wake {
        window_notify.notify_waiters();
        window_notify.notify_one();
    }
}

/// Server-side v3 native Mieru UDP peer session state.
pub struct MieruServerUdpSession {
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    user_id: u32,
    username: String,
    master_secret: Option<[u8; 32]>,
    user_cancel: Option<CancellationToken>,
    cipher: Arc<ArcSwap<AeadCipher>>,
    pattern: Option<Arc<TrafficPattern>>,
    socket: Arc<UdpSocket>,
    sessions: Arc<Mutex<HashMap<u32, UdpLogicalSlot>>>,
    send_window: Arc<Mutex<UdpSendWindow>>,
    window_notify: Arc<Notify>,
    reopen_sids: Arc<Mutex<Vec<u32>>>,
    new_sub_tx: mpsc::UnboundedSender<NewSubStreamReg>,
    client_low_entropy: Arc<AtomicBool>,
    last_active_secs: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
    cancel: CancellationToken,
    rto_base: Duration,
    session_handshake_timeout: Duration,
    writer_exited: Arc<AtomicBool>,
    writer_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl MieruServerUdpSession {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
        user_id: u32,
        username: String,
        cipher: Arc<AeadCipher>,
        pattern: Option<Arc<TrafficPattern>>,
        socket: Arc<UdpSocket>,
    ) -> Arc<Self> {
        Self::with_initial_rto_and_user_context(
            peer_addr,
            local_addr,
            user_id,
            username,
            None,
            None,
            cipher,
            pattern,
            socket,
            MIERU_UDP_INITIAL_RTO,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_user_context(
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
        user_id: u32,
        username: String,
        master_secret: [u8; 32],
        user_cancel: Option<CancellationToken>,
        cipher: Arc<AeadCipher>,
        pattern: Option<Arc<TrafficPattern>>,
        socket: Arc<UdpSocket>,
    ) -> Arc<Self> {
        Self::with_initial_rto_and_user_context(
            peer_addr,
            local_addr,
            user_id,
            username,
            Some(master_secret),
            user_cancel,
            cipher,
            pattern,
            socket,
            MIERU_UDP_INITIAL_RTO,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_initial_rto(
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
        user_id: u32,
        username: String,
        cipher: Arc<AeadCipher>,
        pattern: Option<Arc<TrafficPattern>>,
        socket: Arc<UdpSocket>,
        initial_rto: Duration,
    ) -> Arc<Self> {
        Self::with_initial_rto_and_user_context(
            peer_addr,
            local_addr,
            user_id,
            username,
            None,
            None,
            cipher,
            pattern,
            socket,
            initial_rto,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_initial_rto_and_user_context(
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
        user_id: u32,
        username: String,
        master_secret: Option<[u8; 32]>,
        user_cancel: Option<CancellationToken>,
        cipher: Arc<AeadCipher>,
        pattern: Option<Arc<TrafficPattern>>,
        socket: Arc<UdpSocket>,
        initial_rto: Duration,
    ) -> Arc<Self> {
        Self::with_initial_rto_user_context_and_keepalive(
            peer_addr,
            local_addr,
            user_id,
            username,
            master_secret,
            user_cancel,
            cipher,
            pattern,
            socket,
            initial_rto,
            MIERU_UDP_KEEPALIVE_INTERVAL,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_initial_rto_user_context_and_keepalive(
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
        user_id: u32,
        username: String,
        master_secret: Option<[u8; 32]>,
        user_cancel: Option<CancellationToken>,
        cipher: Arc<AeadCipher>,
        pattern: Option<Arc<TrafficPattern>>,
        socket: Arc<UdpSocket>,
        initial_rto: Duration,
        keepalive_interval: Duration,
    ) -> Arc<Self> {
        let sessions: Arc<Mutex<HashMap<u32, UdpLogicalSlot>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let send_window = Arc::new(Mutex::new(UdpSendWindow::new()));
        let window_notify = Arc::new(Notify::new());
        let reopen_sids = Arc::new(Mutex::new(Vec::new()));
        let (new_sub_tx, new_sub_rx) = mpsc::unbounded_channel::<NewSubStreamReg>();
        let client_low_entropy = Arc::new(AtomicBool::new(false));
        let last_active_secs = Arc::new(AtomicU64::new(now_unix_secs()));
        let closed = Arc::new(AtomicBool::new(false));
        let cancel = match &user_cancel {
            Some(tok) => tok.child_token(),
            None => CancellationToken::new(),
        };
        let writer_exited = Arc::new(AtomicBool::new(false));
        let cipher_swap = Arc::new(ArcSwap::from(cipher));
        let rto_base = initial_rto.max(Duration::from_millis(10));

        let writer_handle = tokio::spawn(run_udp_session_writer(
            true,
            peer_addr,
            username.clone(),
            Arc::clone(&cipher_swap),
            pattern.clone(),
            Arc::clone(&socket),
            Arc::clone(&sessions),
            Arc::clone(&send_window),
            Arc::clone(&window_notify),
            Arc::clone(&reopen_sids),
            new_sub_rx,
            Arc::clone(&client_low_entropy),
            Some(Arc::clone(&last_active_secs)),
            Arc::clone(&closed),
            cancel.clone(),
            Some(Arc::clone(&writer_exited)),
            rto_base,
            keepalive_interval,
        ));

        Arc::new(Self {
            peer_addr,
            local_addr,
            user_id,
            username,
            master_secret,
            user_cancel,
            cipher: cipher_swap,
            pattern,
            socket,
            sessions,
            send_window,
            window_notify,
            reopen_sids,
            new_sub_tx,
            client_low_entropy,
            last_active_secs,
            closed,
            cancel,
            rto_base,
            session_handshake_timeout: MIERU_SESSION_HANDSHAKE_TIMEOUT,
            writer_exited,
            writer_task: Mutex::new(Some(writer_handle)),
        })
    }

    #[inline]
    pub fn user_id(&self) -> u32 {
        self.user_id
    }

    #[inline]
    pub fn master_secret(&self) -> Option<[u8; 32]> {
        self.master_secret
    }

    #[inline]
    pub fn is_user_cancelled(&self) -> bool {
        self.user_cancel
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
    }

    #[inline]
    pub fn cipher(&self) -> Arc<AeadCipher> {
        self.cipher.load_full()
    }

    #[inline]
    pub fn set_cipher(&self, next: Arc<AeadCipher>) {
        self.cipher.store(next);
    }

    #[inline]
    pub fn cwnd(&self) -> usize {
        self.send_window.lock().cwnd
    }

    #[inline]
    pub fn peer_window(&self) -> usize {
        self.send_window.lock().summary_peer_window()
    }

    #[inline]
    pub fn session_peer_window(&self, sid: u32) -> usize {
        self.send_window.lock().peer_window_for(sid)
    }

    #[inline]
    pub fn inflight_count(&self) -> usize {
        self.send_window.lock().total_inflight
    }

    #[inline]
    pub fn active_session_count(&self) -> usize {
        self.sessions.lock().len()
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn with_rto_and_handshake_timeout(
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
        user_id: u32,
        username: String,
        cipher: Arc<AeadCipher>,
        pattern: Option<Arc<TrafficPattern>>,
        socket: Arc<UdpSocket>,
        initial_rto: Duration,
        handshake_timeout: Duration,
    ) -> Arc<Self> {
        let mut sess = Self::with_initial_rto_and_user_context(
            peer_addr,
            local_addr,
            user_id,
            username,
            None,
            None,
            cipher,
            pattern,
            socket,
            initial_rto,
        );
        Arc::get_mut(&mut sess)
            .expect("unique Arc before sharing")
            .session_handshake_timeout = handshake_timeout;
        sess
    }

    #[inline]
    pub fn is_writer_exited(&self) -> bool {
        self.writer_exited.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_shutdown(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Explicitly cancels background tasks, drains all logical sub-sessions, and marks streams closed.
    pub fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
        let remaining: HashMap<u32, UdpLogicalSlot> = std::mem::take(&mut *self.sessions.lock());
        for (_, mut slot) in remaining {
            if let Some(waiter) = slot.open_waiter.take() {
                let _ = waiter.send(Err(anyhow::anyhow!("mieru udp session shut down")));
            }
            slot.handle.mark_closed();
        }
        self.send_window.lock().clear_all();
        self.window_notify.notify_waiters();
        self.window_notify.notify_one();
    }

    /// Cancels and awaits the session's background writer task so its `Arc<UdpSocket>` handle is dropped before returning.
    pub async fn shutdown_and_wait(&self) {
        self.shutdown();
        let task = self.writer_task.lock().take();
        if let Some(handle) = task {
            let _ = handle.await;
        }
    }

    #[inline]
    pub fn is_expired(&self, now_secs: u64) -> bool {
        self.closed.load(Ordering::Acquire)
            || self.cancel.is_cancelled()
            || self.is_user_cancelled()
            || now_secs.saturating_sub(self.last_active_secs.load(Ordering::Relaxed))
                >= MIERU_UDP_IDLE_TIMEOUT_SECS
    }

    pub fn contains_session_id(&self, sid: u32) -> bool {
        self.sessions.lock().contains_key(&sid)
    }

    fn on_peer_ack(&self, sid: u32, unack_seq: u32, window_size: u16) {
        handle_peer_ack_common(
            &self.sessions,
            &self.send_window,
            &self.window_notify,
            sid,
            unack_seq,
            window_size,
        );
    }

    async fn send_ctrl_datagram(&self, meta: SegmentMetadata) {
        let mut pkt_nonce =
            generate_tagged_nonce(Some(self.username.as_bytes()), self.pattern.as_deref());
        let cipher_cur = self.cipher.load_full();
        if let Ok(dgram) = seal_udp_segment(
            &cipher_cur,
            &mut pkt_nonce,
            meta,
            &[],
            self.pattern.as_deref(),
            false,
        ) {
            let _ = self.socket.send_to(&dgram, self.peer_addr).await;
        }
    }

    /// Processes an authenticated incoming Mieru UDP segment from `self.peer_addr`.
    pub async fn handle_segment(
        &self,
        seg: DecodedSegment,
        outcomes_tx: &mpsc::Sender<InboundOutcome>,
    ) {
        if self.closed.load(Ordering::Acquire)
            || self.cancel.is_cancelled()
            || self.is_user_cancelled()
        {
            self.shutdown();
            return;
        }
        self.last_active_secs
            .store(now_unix_secs(), Ordering::Relaxed);
        let sid = seg.meta.session_id;
        let max_frag = udp_max_fragment_for_pattern(self.pattern.as_deref());

        match seg.meta.protocol {
            ProtocolType::OpenSessionRequest => {
                if sid == 0 {
                    return;
                }
                enum OpenDecision {
                    DuplicateExisting,
                    RejectedCapExceeded,
                    Proceed,
                }

                let decision = {
                    let mut guard = self.sessions.lock();
                    // Reap any already-closed slots that have zero remaining inflight segments
                    // (strict lock ordering: `sessions` -> `send_window`).
                    {
                        let sw = self.send_window.lock();
                        guard.retain(|&id, slot| {
                            let is_dead = slot.close_queued
                                || slot.handle.shared.closed.load(Ordering::Acquire);
                            !(is_dead && (slot.peer_closed || !sw.has_inflight_for_session(id)))
                        });
                    }
                    if guard.contains_key(&sid) {
                        OpenDecision::DuplicateExisting
                    } else {
                        let active_open = guard
                            .values()
                            .filter(|s| {
                                !s.close_queued
                                    && !s.peer_closed
                                    && !s.handle.shared.closed.load(Ordering::Acquire)
                            })
                            .count();
                        if active_open >= MAX_UDP_SESSIONS_PER_CLIENT
                            || guard.len() >= MAX_UDP_SESSIONS_PER_CLIENT * 2
                        {
                            OpenDecision::RejectedCapExceeded
                        } else {
                            OpenDecision::Proceed
                        }
                    }
                };

                match decision {
                    OpenDecision::DuplicateExisting => {
                        let resp_meta = SegmentMetadata::new_session_ctrl(
                            ProtocolType::OpenSessionResponse,
                            sid,
                            0,
                            now_unix_secs(),
                        );
                        self.send_ctrl_datagram(resp_meta).await;
                        return;
                    }
                    OpenDecision::RejectedCapExceeded => {
                        let reject_meta = SegmentMetadata::new_session_ctrl(
                            ProtocolType::CloseSessionRequest,
                            sid,
                            0,
                            now_unix_secs(),
                        );
                        self.send_ctrl_datagram(reject_meta).await;
                        return;
                    }
                    OpenDecision::Proceed => {}
                }

                let tx_seq = Arc::new(AtomicU32::new(0));
                let (sub_tx, sub_rx) = mpsc::channel::<StreamWriteEvent>(PER_SUB_WRITE_QUEUE_CAP);
                let (logical_stream, handle) = MieruLogicalStream::pair(sid, max_frag, sub_tx);
                {
                    let reopen_q = Arc::clone(&self.reopen_sids);
                    let notify_q = Arc::clone(&self.window_notify);
                    handle.shared.set_window_reopen_hook(Arc::new(move |reopened_sid| {
                        {
                            let mut q = reopen_q.lock();
                            if !q.contains(&reopened_sid) {
                                q.push(reopened_sid);
                            }
                        }
                        notify_q.notify_one();
                    }));
                }
                let shared = Arc::clone(&handle.shared);

                let slot_decision = {
                    let mut guard = self.sessions.lock();
                    let active_open = guard
                        .values()
                        .filter(|s| {
                            !s.close_queued
                                && !s.peer_closed
                                && !s.handle.shared.closed.load(Ordering::Acquire)
                        })
                        .count();
                    if guard.contains_key(&sid) {
                        Some((false, 0))
                    } else if active_open >= MAX_UDP_SESSIONS_PER_CLIENT
                        || guard.len() >= MAX_UDP_SESSIONS_PER_CLIENT * 2
                    {
                        None
                    } else {
                        let seq0 = tx_seq.fetch_add(1, Ordering::Relaxed);
                        guard.insert(
                            sid,
                            UdpLogicalSlot {
                                handle: handle.clone(),
                                tx_seq,
                                next_expected_rx_seq: seg.meta.seq.wrapping_add(1),
                                reorder_buf: BTreeMap::new(),
                                pending_close: None,
                                open_waiter: None,
                                last_tx_at: Instant::now(),
                                local_write_closed: false,
                                close_queued: false,
                                peer_closed: false,
                            },
                        );
                        Some((true, seq0))
                    }
                };

                let Some((is_new, resp_seq)) = slot_decision else {
                    let reject_meta = SegmentMetadata::new_session_ctrl(
                        ProtocolType::CloseSessionRequest,
                        sid,
                        0,
                        now_unix_secs(),
                    );
                    self.send_ctrl_datagram(reject_meta).await;
                    return;
                };

                if is_new && self.new_sub_tx.send(NewSubStreamReg { sid, rx: sub_rx, shared }).is_err()
                {
                    self.sessions.lock().remove(&sid);
                    return;
                }

                if is_new {
                    self.send_window.lock().record_sent(InflightSegment {
                        session_id: sid,
                        seq: resp_seq,
                        kind: InflightKind::OpenSessionResponse,
                        sent_at: Instant::now(),
                        rto: self.rto_base,
                        retries: 0,
                    });
                }

                let resp_meta = SegmentMetadata::new_session_ctrl(
                    ProtocolType::OpenSessionResponse,
                    sid,
                    resp_seq,
                    now_unix_secs(),
                );
                self.send_ctrl_datagram(resp_meta).await;
                if is_new {
                    self.window_notify.notify_one();
                }

                if is_new {
                    if !seg.payload.is_empty() {
                        let _ = handle.deliver(seg.payload).await;
                    }
                    let mut meta = ConnectionMeta::new(self.peer_addr, "udp");
                    meta.local_addr = Some(self.local_addr);
                    meta.user_id = Some(self.user_id);
                    let outcomes_clone = outcomes_tx.clone();
                    let cancel_sub = self.cancel.clone();
                    let handshake_timeout = self.session_handshake_timeout;
                    let sessions_cleanup = Arc::clone(&self.sessions);
                    let send_win_cleanup = Arc::clone(&self.send_window);
                    let win_notify_cleanup = Arc::clone(&self.window_notify);
                    tokio::spawn(async move {
                        let accept_res = tokio::select! {
                            _ = cancel_sub.cancelled() => return,
                            res = accept_mieru_session_stream_with_timeout(
                                logical_stream,
                                meta,
                                handshake_timeout,
                            ) => res,
                        };
                        match accept_res {
                            Ok(outcome) => {
                                tokio::select! {
                                    _ = cancel_sub.cancelled() => {}
                                    _ = outcomes_clone.send(outcome) => {}
                                }
                            }
                            Err(_) => {
                                // Reclaim `sessions`, `send_window`, and wake writer to purge `sub_queues`
                                // immediately so empty `OpenSessionRequest` floods never accumulate!
                                if let Some(slot) = sessions_cleanup.lock().remove(&sid) {
                                    slot.handle.mark_closed();
                                }
                                send_win_cleanup.lock().remove_session(sid);
                                win_notify_cleanup.notify_waiters();
                                win_notify_cleanup.notify_one();
                            }
                        }
                    });
                }
            }
            ProtocolType::DataClientToServer | ProtocolType::DataClientToServerLowEntropy => {
                if seg.meta.protocol == ProtocolType::DataClientToServerLowEntropy {
                    self.client_low_entropy.store(true, Ordering::Release);
                }
                self.on_peer_ack(sid, seg.meta.unack_seq, seg.meta.window_size);

                let (ack_state, close_done_seq, unknown_sid) = {
                    let mut guard = self.sessions.lock();
                    if let Some(slot) = guard.get_mut(&sid) {
                        let mut closed_now = false;
                        if !slot.peer_closed && !seg.payload.is_empty() {
                            closed_now = slot.feed_ordered(seg.meta.seq, seg.payload);
                        }
                        slot.last_tx_at = Instant::now();
                        let ack = (slot.next_expected_rx_seq, slot.advertised_window());
                        let cseq = closed_now
                            .then(|| slot.tx_seq.fetch_add(1, Ordering::Relaxed));
                        if closed_now {
                            guard.remove(&sid);
                        }
                        (Some(ack), cseq, false)
                    } else {
                        // Only reply `CloseSessionRequest(seq = unack_seq)` when `unack_seq != 0` (`T1`,
                        // proving the client considers this session already established from before a
                        // server restart or eviction), so official Mieru v3.41+ clients immediately tear
                        // down stale sessions while an ECMP-reordered `Data(seq=1, unack_seq=0)` ahead of
                        // `OpenSessionRequest(seq=0)` never aborts a brand-new session.
                        (None, None, sid != 0 && seg.meta.unack_seq != 0)
                    }
                };
                if unknown_sid {
                    let close_req = SegmentMetadata::new_session_ctrl(
                        ProtocolType::CloseSessionRequest,
                        sid,
                        seg.meta.unack_seq,
                        now_unix_secs(),
                    );
                    self.send_ctrl_datagram(close_req).await;
                }
                if let Some((cum_ack, win_sz)) = ack_state {
                    let ack = SegmentMetadata::new_data(
                        ProtocolType::AckServerToClient,
                        sid,
                        0,
                        cum_ack,
                        win_sz,
                        now_unix_secs(),
                    );
                    self.send_ctrl_datagram(ack).await;
                }
                if let Some(resp_seq) = close_done_seq {
                    if self.send_window.lock().remove_session(sid) {
                        self.window_notify.notify_waiters();
                        self.window_notify.notify_one();
                    }
                    let resp = SegmentMetadata::new_session_ctrl(
                        ProtocolType::CloseSessionResponse,
                        sid,
                        resp_seq,
                        now_unix_secs(),
                    );
                    self.send_ctrl_datagram(resp).await;
                }
            }
            ProtocolType::AckClientToServer => {
                if sid != 0 && seg.meta.unack_seq != 0 && !self.sessions.lock().contains_key(&sid) {
                    let close_req = SegmentMetadata::new_session_ctrl(
                        ProtocolType::CloseSessionRequest,
                        sid,
                        seg.meta.unack_seq,
                        now_unix_secs(),
                    );
                    self.send_ctrl_datagram(close_req).await;
                } else {
                    self.on_peer_ack(sid, seg.meta.unack_seq, seg.meta.window_size);
                }
            }
            ProtocolType::CloseSessionRequest => {
                enum CloseReqOutcome {
                    DeferredAck(u32, u16),
                    CloseNow(u32),
                }
                let outcome = {
                    let mut guard = self.sessions.lock();
                    if let Some(slot) = guard.get_mut(&sid) {
                        let _ = slot.flush_reordered();
                        if seg.meta.seq != 0 && wrapping_seq_lt(slot.next_expected_rx_seq, seg.meta.seq) {
                            let dl = Instant::now() + PENDING_CLOSE_WAIT_CAP;
                            slot.pending_close = Some(match slot.pending_close {
                                Some((prev, prev_dl)) if wrapping_seq_lt(prev, seg.meta.seq) => {
                                    (prev, prev_dl)
                                }
                                Some((_, prev_dl)) => (seg.meta.seq, prev_dl),
                                None => (seg.meta.seq, dl),
                            });
                            self.window_notify.notify_one();
                            CloseReqOutcome::DeferredAck(
                                slot.next_expected_rx_seq,
                                slot.advertised_window(),
                            )
                        } else {
                            let slot = guard.remove(&sid).unwrap();
                            slot.handle.mark_remote_closed();
                            CloseReqOutcome::CloseNow(slot.tx_seq.fetch_add(1, Ordering::Relaxed))
                        }
                    } else {
                        CloseReqOutcome::CloseNow(0)
                    }
                };
                match outcome {
                    CloseReqOutcome::DeferredAck(cum_ack, win_sz) => {
                        let ack = SegmentMetadata::new_data(
                            ProtocolType::AckServerToClient,
                            sid,
                            0,
                            cum_ack,
                            win_sz,
                            now_unix_secs(),
                        );
                        self.send_ctrl_datagram(ack).await;
                    }
                    CloseReqOutcome::CloseNow(resp_seq) => {
                        if self.send_window.lock().remove_session(sid) {
                            self.window_notify.notify_waiters();
                            self.window_notify.notify_one();
                        }
                        let resp = SegmentMetadata::new_session_ctrl(
                            ProtocolType::CloseSessionResponse,
                            sid,
                            resp_seq,
                            now_unix_secs(),
                        );
                        self.send_ctrl_datagram(resp).await;
                    }
                }
            }
            ProtocolType::CloseSessionResponse => {
                let removed = self.sessions.lock().remove(&sid);
                if self.send_window.lock().remove_session(sid) {
                    self.window_notify.notify_waiters();
                    self.window_notify.notify_one();
                }
                if let Some(mut slot) = removed {
                    if let Some(waiter) = slot.open_waiter.take() {
                        let _ = waiter.send(Err(anyhow::anyhow!(
                            "mieru udp peer closed session {sid}"
                        )));
                    }
                    if slot.local_write_closed || slot.close_queued {
                        slot.handle.mark_remote_closed();
                    } else {
                        slot.handle.mark_aborted();
                    }
                }
            }
            ProtocolType::CloseConnRequest => {
                let resp = SegmentMetadata::new_session_ctrl(
                    ProtocolType::CloseConnResponse,
                    0,
                    0,
                    now_unix_secs(),
                );
                self.send_ctrl_datagram(resp).await;
                self.shutdown();
            }
            ProtocolType::CloseConnResponse => {
                self.shutdown();
            }
            _ => {}
        }
    }
}

impl Drop for MieruServerUdpSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Client-side v3 native Mieru UDP multiplexed underlay with reliable `UdpSendWindow` and RTO timer.
pub struct MieruClientUdpUnderlay {
    self_weak: Weak<Self>,
    socket: Arc<UdpSocket>,
    server_addr: SocketAddr,
    username: String,
    cipher: Arc<ArcSwap<AeadCipher>>,
    pattern: Option<Arc<TrafficPattern>>,
    next_session_id: AtomicU32,
    sessions: Arc<Mutex<HashMap<u32, UdpLogicalSlot>>>,
    send_window: Arc<Mutex<UdpSendWindow>>,
    window_notify: Arc<Notify>,
    reopen_sids: Arc<Mutex<Vec<u32>>>,
    new_sub_tx: mpsc::UnboundedSender<NewSubStreamReg>,
    closed: Arc<AtomicBool>,
    cancel: CancellationToken,
    max_fragment: usize,
    _writer_task: tokio::task::JoinHandle<()>,
    _recv_task: tokio::task::JoinHandle<()>,
}

impl MieruClientUdpUnderlay {
    pub fn connect(
        socket: Arc<UdpSocket>,
        server_addr: SocketAddr,
        username: String,
        cipher: Arc<AeadCipher>,
        pattern: Option<Arc<TrafficPattern>>,
    ) -> Arc<Self> {
        Self::connect_with_rto(
            socket,
            server_addr,
            username,
            cipher,
            pattern,
            MIERU_UDP_INITIAL_RTO,
        )
    }

    pub fn connect_with_rto(
        socket: Arc<UdpSocket>,
        server_addr: SocketAddr,
        username: String,
        cipher: Arc<AeadCipher>,
        pattern: Option<Arc<TrafficPattern>>,
        initial_rto: Duration,
    ) -> Arc<Self> {
        let sessions: Arc<Mutex<HashMap<u32, UdpLogicalSlot>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let send_window = Arc::new(Mutex::new(UdpSendWindow::new()));
        let window_notify = Arc::new(Notify::new());
        let reopen_sids = Arc::new(Mutex::new(Vec::new()));
        let (new_sub_tx, new_sub_rx) = mpsc::unbounded_channel::<NewSubStreamReg>();
        let closed = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();
        let max_fragment = udp_max_fragment_for_pattern(pattern.as_deref());
        let use_low_ent = Arc::new(AtomicBool::new(
            pattern
                .as_deref()
                .map(|p| p.low_entropy_mode != LowEntropyMode::Off)
                .unwrap_or(false),
        ));
        let cipher_swap = Arc::new(ArcSwap::from(cipher));
        let rto_base = initial_rto.max(Duration::from_millis(10));

        // Reliable RTO + per-session window-controlled writer loop
        let writer_task = tokio::spawn(run_udp_session_writer(
            false,
            server_addr,
            username.clone(),
            Arc::clone(&cipher_swap),
            pattern.clone(),
            Arc::clone(&socket),
            Arc::clone(&sessions),
            Arc::clone(&send_window),
            Arc::clone(&window_notify),
            Arc::clone(&reopen_sids),
            new_sub_rx,
            use_low_ent,
            None,
            Arc::clone(&closed),
            cancel.clone(),
            None,
            rto_base,
            MIERU_UDP_KEEPALIVE_INTERVAL,
        ));

        // Receiver loop handling `AckServerToClient`, piggybacked data ACKs, and reliable close
        let socket_r = Arc::clone(&socket);
        let cipher_r = Arc::clone(&cipher_swap);
        let sessions_r = Arc::clone(&sessions);
        let send_win_r = Arc::clone(&send_window);
        let win_notify_r = Arc::clone(&window_notify);
        let closed_r = Arc::clone(&closed);
        let cancel_r = cancel.clone();
        let username_r = username.clone();
        let pattern_r = pattern.clone();
        let recv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let recv_res = tokio::select! {
                    _ = cancel_r.cancelled() => break,
                    res = socket_r.recv_from(&mut buf) => res,
                };
                let Ok((n, _src)) = recv_res else {
                    break;
                };
                let cipher_cur = cipher_r.load_full();
                let Ok(seg) =
                    crate::protocol::mieru::udp::decode_udp_datagram(&cipher_cur, &buf[..n])
                else {
                    continue;
                };
                let sid = seg.meta.session_id;
                match seg.meta.protocol {
                    ProtocolType::OpenSessionResponse => {
                        let waiter = {
                            let mut guard = sessions_r.lock();
                            guard.get_mut(&sid).and_then(|slot| {
                                if slot.next_expected_rx_seq == 0 {
                                    slot.next_expected_rx_seq = seg.meta.seq.wrapping_add(1);
                                }
                                if !seg.payload.is_empty() {
                                    let _ = slot.handle.try_deliver(seg.payload.clone());
                                }
                                slot.last_tx_at = Instant::now();
                                slot.open_waiter.take()
                            })
                        };
                        if let Some(w) = waiter {
                            win_notify_r.notify_one();
                            if seg.meta.status == 0 {
                                let _ = w.send(Ok(()));
                            } else {
                                let _ = w.send(Err(anyhow::anyhow!(
                                    "mieru udp server rejected session {sid}"
                                )));
                            }
                        }
                    }
                    ProtocolType::DataServerToClient
                    | ProtocolType::DataServerToClientLowEntropy => {
                        handle_peer_ack_common(
                            &sessions_r,
                            &send_win_r,
                            &win_notify_r,
                            sid,
                            seg.meta.unack_seq,
                            seg.meta.window_size,
                        );
                        let (ack_state, close_done_seq) = {
                            let mut guard = sessions_r.lock();
                            if let Some(slot) = guard.get_mut(&sid) {
                                let mut closed_now = false;
                                if !slot.peer_closed && !seg.payload.is_empty() {
                                    closed_now = slot.feed_ordered(seg.meta.seq, seg.payload);
                                }
                                slot.last_tx_at = Instant::now();
                                let ack = (slot.next_expected_rx_seq, slot.advertised_window());
                                let cseq = closed_now
                                    .then(|| slot.tx_seq.fetch_add(1, Ordering::Relaxed));
                                if closed_now {
                                    guard.remove(&sid);
                                }
                                (Some(ack), cseq)
                            } else {
                                (None, None)
                            }
                        };
                        if let Some((cum_ack, win_sz)) = ack_state {
                            let ack = SegmentMetadata::new_data(
                                ProtocolType::AckClientToServer,
                                sid,
                                0,
                                cum_ack,
                                win_sz,
                                now_unix_secs(),
                            );
                            let mut pkt_nonce = generate_tagged_nonce(
                                Some(username_r.as_bytes()),
                                pattern_r.as_deref(),
                            );
                            if let Ok(dgram) = seal_udp_segment(
                                &cipher_cur,
                                &mut pkt_nonce,
                                ack,
                                &[],
                                pattern_r.as_deref(),
                                false,
                            ) {
                                let _ = socket_r.send_to(&dgram, server_addr).await;
                            }
                        }
                        if let Some(resp_seq) = close_done_seq {
                            if send_win_r.lock().remove_session(sid) {
                                win_notify_r.notify_waiters();
                                win_notify_r.notify_one();
                            }
                            let resp = SegmentMetadata::new_session_ctrl(
                                ProtocolType::CloseSessionResponse,
                                sid,
                                resp_seq,
                                now_unix_secs(),
                            );
                            let mut pkt_nonce = generate_tagged_nonce(
                                Some(username_r.as_bytes()),
                                pattern_r.as_deref(),
                            );
                            if let Ok(dgram) = seal_udp_segment(
                                &cipher_cur,
                                &mut pkt_nonce,
                                resp,
                                &[],
                                pattern_r.as_deref(),
                                false,
                            ) {
                                let _ = socket_r.send_to(&dgram, server_addr).await;
                            }
                        }
                    }
                    ProtocolType::AckServerToClient => {
                        handle_peer_ack_common(
                            &sessions_r,
                            &send_win_r,
                            &win_notify_r,
                            sid,
                            seg.meta.unack_seq,
                            seg.meta.window_size,
                        );
                    }
                    ProtocolType::CloseSessionRequest => {
                        enum ClientCloseOutcome {
                            DeferredAck(u32, u16),
                            CloseNow(u32),
                        }
                        let outcome = {
                            let mut guard = sessions_r.lock();
                            if let Some(slot) = guard.get_mut(&sid) {
                                let _ = slot.flush_reordered();
                                if seg.meta.seq != 0
                                    && wrapping_seq_lt(slot.next_expected_rx_seq, seg.meta.seq)
                                {
                                    let dl = Instant::now() + PENDING_CLOSE_WAIT_CAP;
                                    slot.pending_close = Some(match slot.pending_close {
                                        Some((prev, prev_dl))
                                            if wrapping_seq_lt(prev, seg.meta.seq) =>
                                        {
                                            (prev, prev_dl)
                                        }
                                        Some((_, prev_dl)) => (seg.meta.seq, prev_dl),
                                        None => (seg.meta.seq, dl),
                                    });
                                    win_notify_r.notify_one();
                                    ClientCloseOutcome::DeferredAck(
                                        slot.next_expected_rx_seq,
                                        slot.advertised_window(),
                                    )
                                } else {
                                    let mut slot = guard.remove(&sid).unwrap();
                                    if let Some(waiter) = slot.open_waiter.take() {
                                        let _ = waiter.send(Err(anyhow::anyhow!(
                                            "mieru udp server closed session {sid}"
                                        )));
                                    }
                                    slot.handle.mark_remote_closed();
                                    ClientCloseOutcome::CloseNow(
                                        slot.tx_seq.fetch_add(1, Ordering::Relaxed),
                                    )
                                }
                            } else {
                                ClientCloseOutcome::CloseNow(0)
                            }
                        };
                        match outcome {
                            ClientCloseOutcome::DeferredAck(cum_ack, win_sz) => {
                                let ack = SegmentMetadata::new_data(
                                    ProtocolType::AckClientToServer,
                                    sid,
                                    0,
                                    cum_ack,
                                    win_sz,
                                    now_unix_secs(),
                                );
                                let mut pkt_nonce = generate_tagged_nonce(
                                    Some(username_r.as_bytes()),
                                    pattern_r.as_deref(),
                                );
                                if let Ok(dgram) = seal_udp_segment(
                                    &cipher_cur,
                                    &mut pkt_nonce,
                                    ack,
                                    &[],
                                    pattern_r.as_deref(),
                                    false,
                                ) {
                                    let _ = socket_r.send_to(&dgram, server_addr).await;
                                }
                            }
                            ClientCloseOutcome::CloseNow(resp_seq) => {
                                if send_win_r.lock().remove_session(sid) {
                                    win_notify_r.notify_waiters();
                                    win_notify_r.notify_one();
                                }
                                let resp = SegmentMetadata::new_session_ctrl(
                                    ProtocolType::CloseSessionResponse,
                                    sid,
                                    resp_seq,
                                    now_unix_secs(),
                                );
                                let mut pkt_nonce = generate_tagged_nonce(
                                    Some(username_r.as_bytes()),
                                    pattern_r.as_deref(),
                                );
                                if let Ok(dgram) = seal_udp_segment(
                                    &cipher_cur,
                                    &mut pkt_nonce,
                                    resp,
                                    &[],
                                    pattern_r.as_deref(),
                                    false,
                                ) {
                                    let _ = socket_r.send_to(&dgram, server_addr).await;
                                }
                            }
                        }
                    }
                    ProtocolType::CloseSessionResponse => {
                        let removed = sessions_r.lock().remove(&sid);
                        if send_win_r.lock().remove_session(sid) {
                            win_notify_r.notify_waiters();
                            win_notify_r.notify_one();
                        }
                        if let Some(mut slot) = removed {
                            if let Some(waiter) = slot.open_waiter.take() {
                                let _ = waiter.send(Err(anyhow::anyhow!(
                                    "mieru udp server closed session {sid}"
                                )));
                            }
                            if slot.local_write_closed || slot.close_queued {
                                slot.handle.mark_remote_closed();
                            } else {
                                slot.handle.mark_aborted();
                            }
                        }
                    }
                    ProtocolType::CloseConnRequest | ProtocolType::CloseConnResponse => {
                        break;
                    }
                    _ => {}
                }
            }
            closed_r.store(true, Ordering::Release);
            cancel_r.cancel();
            let remaining: HashMap<u32, UdpLogicalSlot> = std::mem::take(&mut *sessions_r.lock());
            for (_, mut slot) in remaining {
                if let Some(waiter) = slot.open_waiter.take() {
                    let _ = waiter.send(Err(anyhow::anyhow!("mieru udp underlay closed")));
                }
                slot.handle.mark_closed();
            }
            send_win_r.lock().clear_all();
            win_notify_r.notify_waiters();
        });

        Arc::new_cyclic(|weak| Self {
            self_weak: weak.clone(),
            socket,
            server_addr,
            username,
            cipher: cipher_swap,
            pattern,
            next_session_id: AtomicU32::new(1),
            sessions,
            send_window,
            window_notify,
            reopen_sids,
            new_sub_tx,
            closed,
            cancel,
            max_fragment,
            _writer_task: writer_task,
            _recv_task: recv_task,
        })
    }

    pub fn is_healthy(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
            && self
                .sessions
                .lock()
                .values()
                .filter(|s| !s.close_queued)
                .count()
                < 256
    }

    #[inline]
    pub fn cwnd(&self) -> usize {
        self.send_window.lock().cwnd
    }

    #[inline]
    pub fn session_peer_window(&self, sid: u32) -> usize {
        self.send_window.lock().peer_window_for(sid)
    }

    #[inline]
    pub fn inflight_count(&self) -> usize {
        self.send_window.lock().total_inflight
    }

    pub async fn open_session(&self) -> Result<MieruLogicalStream> {
        if self.closed.load(Ordering::Acquire) {
            bail!("mieru udp underlay is closed");
        }
        let sid = loop {
            let candidate = self.next_session_id.fetch_add(1, Ordering::Relaxed);
            if candidate != 0 {
                break candidate;
            }
        };

        let tx_seq = Arc::new(AtomicU32::new(0));
        let (sub_tx, sub_rx) = mpsc::channel::<StreamWriteEvent>(PER_SUB_WRITE_QUEUE_CAP);
        let (mut stream, handle) = MieruLogicalStream::pair(sid, self.max_fragment, sub_tx);
        {
            let reopen_q = Arc::clone(&self.reopen_sids);
            let notify_q = Arc::clone(&self.window_notify);
            handle.shared.set_window_reopen_hook(Arc::new(move |reopened_sid| {
                {
                    let mut q = reopen_q.lock();
                    if !q.contains(&reopened_sid) {
                        q.push(reopened_sid);
                    }
                }
                notify_q.notify_one();
            }));
        }
        if let Some(guard) = self.self_weak.upgrade() {
            stream.set_underlay_guard(guard);
        }
        let shared = Arc::clone(&handle.shared);
        let (open_tx, mut open_rx) = oneshot::channel();

        let open_seq = tx_seq.fetch_add(1, Ordering::Relaxed);
        self.sessions.lock().insert(
            sid,
            UdpLogicalSlot {
                handle,
                tx_seq,
                next_expected_rx_seq: 0,
                reorder_buf: BTreeMap::new(),
                pending_close: None,
                open_waiter: Some(open_tx),
                last_tx_at: Instant::now(),
                local_write_closed: false,
                close_queued: false,
                peer_closed: false,
            },
        );
        if self
            .new_sub_tx
            .send(NewSubStreamReg {
                sid,
                rx: sub_rx,
                shared,
            })
            .is_err()
        {
            self.sessions.lock().remove(&sid);
            bail!("mieru udp underlay writer closed");
        }

        let open_meta = SegmentMetadata::new_session_ctrl(
            ProtocolType::OpenSessionRequest,
            sid,
            open_seq,
            now_unix_secs(),
        );

        let cipher_cur = self.cipher.load_full();
        // Retransmit OpenSessionRequest up to 3 times over UDP in case of packet loss
        for attempt in 0..3 {
            let mut pkt_nonce =
                generate_tagged_nonce(Some(self.username.as_bytes()), self.pattern.as_deref());
            let dgram = seal_udp_segment(
                &cipher_cur,
                &mut pkt_nonce,
                open_meta,
                &[],
                self.pattern.as_deref(),
                false,
            )?;
            self.socket.send_to(&dgram, self.server_addr).await?;

            match tokio::time::timeout(Duration::from_millis(400 * (attempt + 1)), &mut open_rx)
                .await
            {
                Ok(Ok(Ok(()))) => return Ok(stream),
                Ok(Ok(Err(e))) => {
                    self.sessions.lock().remove(&sid);
                    return Err(e);
                }
                Ok(Err(_)) => {
                    self.sessions.lock().remove(&sid);
                    bail!("mieru udp underlay closed while opening session");
                }
                Err(_) => continue,
            }
        }

        self.sessions.lock().remove(&sid);
        bail!("mieru udp open_session timed out after retries")
    }
}

impl Drop for MieruClientUdpUnderlay {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
        self._writer_task.abort();
        self._recv_task.abort();
        let remaining: HashMap<u32, UdpLogicalSlot> = std::mem::take(&mut *self.sessions.lock());
        for (_, slot) in remaining {
            slot.handle.mark_closed();
        }
        self.send_window.lock().clear_all();
        self.window_notify.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::protocol::mieru::secret::{
        derive_master_secret, derive_time_bucket_cipher, round_two_minute_slot,
    };
    use crate::protocol::mieru::tunnel::client_handshake_mieru_session;
    use crate::protocol::mieru::udp::decode_udp_datagram;
    use crate::protocol::socks::addr::CMD_CONNECT;
    use crate::TargetAddr;

    #[tokio::test]
    async fn test_mieru_server_udp_session_256_cap_and_handshake_timeout_reclamation() {
        let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let cli_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_sock.local_addr().unwrap();
        let cli_addr = cli_sock.local_addr().unwrap();

        let slot = round_two_minute_slot(now_unix_secs() as i64);
        let master = derive_master_secret("cap_u", "cap_pw");
        let cipher = Arc::new(derive_time_bucket_cipher(&master, slot).unwrap());

        let sess = MieruServerUdpSession::with_rto_and_handshake_timeout(
            cli_addr,
            srv_addr,
            404,
            "cap_u".to_string(),
            Arc::clone(&cipher),
            None,
            Arc::clone(&srv_sock),
            Duration::from_millis(400),
            Duration::from_millis(90),
        );
        let (outcomes_tx, _outcomes_rx) = mpsc::channel::<InboundOutcome>(32);

        // 1. Open MAX_UDP_SESSIONS_PER_CLIENT (256) empty sessions without sending inner SOCKS5 headers
        let mut buf = vec![0u8; 2048];
        for sid in 1..=(MAX_UDP_SESSIONS_PER_CLIENT as u32) {
            sess.handle_segment(
                DecodedSegment {
                    meta: SegmentMetadata::new_session_ctrl(
                        ProtocolType::OpenSessionRequest,
                        sid,
                        0,
                        now_unix_secs(),
                    ),
                    payload: Bytes::new(),
                },
                &outcomes_tx,
            )
            .await;
            let (n, _) = cli_sock.recv_from(&mut buf).await.unwrap();
            let resp = decode_udp_datagram(&cipher, &buf[..n]).unwrap();
            assert_eq!(resp.meta.protocol, ProtocolType::OpenSessionResponse);
            assert_eq!(resp.meta.session_id, sid);
        }
        assert_eq!(sess.active_session_count(), MAX_UDP_SESSIONS_PER_CLIENT);

        // 2. 257th concurrent OpenSessionRequest MUST be rejected with CloseSessionRequest (`T1`)!
        let overflow_sid = (MAX_UDP_SESSIONS_PER_CLIENT as u32) + 1;
        sess.handle_segment(
            DecodedSegment {
                meta: SegmentMetadata::new_session_ctrl(
                    ProtocolType::OpenSessionRequest,
                    overflow_sid,
                    0,
                    now_unix_secs(),
                ),
                payload: Bytes::new(),
            },
            &outcomes_tx,
        )
        .await;
        assert_eq!(sess.active_session_count(), MAX_UDP_SESSIONS_PER_CLIENT);
        let (n_rej, _) = cli_sock.recv_from(&mut buf).await.unwrap();
        let rej = decode_udp_datagram(&cipher, &buf[..n_rej]).unwrap();
        assert_eq!(rej.meta.protocol, ProtocolType::CloseSessionRequest);
        assert_eq!(rej.meta.session_id, overflow_sid);

        // 3. After inner handshake timeout expires (90ms), all 256 idle sessions are automatically reclaimed!
        tokio::time::timeout(Duration::from_secs(2), async {
            while sess.active_session_count() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("empty OpenSessionRequest slots must be reclaimed after inner handshake timeout");
        assert_eq!(sess.active_session_count(), 0);

        sess.shutdown_and_wait().await;
    }

    #[tokio::test]
    async fn test_mieru_udp_small_packet_window_zero_proactive_reopen_without_starving_siblings() {
        let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let cli_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_sock.local_addr().unwrap();
        let cli_addr = cli_sock.local_addr().unwrap();

        let slot = round_two_minute_slot(now_unix_secs() as i64);
        let master = derive_master_secret("reopen_u", "reopen_pw");
        let cipher = Arc::new(derive_time_bucket_cipher(&master, slot).unwrap());

        let (outcomes_tx, mut outcomes_rx) = mpsc::channel::<InboundOutcome>(16);
        let srv_sess = MieruServerUdpSession::with_initial_rto(
            cli_addr,
            srv_addr,
            808,
            "reopen_u".to_string(),
            Arc::clone(&cipher),
            None,
            Arc::clone(&srv_sock),
            Duration::from_millis(80),
        );

        let srv_sess_rx = Arc::clone(&srv_sess);
        let cipher_rx = Arc::clone(&cipher);
        let srv_sock_rx = Arc::clone(&srv_sock);
        let srv_rx_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok((n, _)) = srv_sock_rx.recv_from(&mut buf).await {
                if let Ok(seg) = decode_udp_datagram(&cipher_rx, &buf[..n]) {
                    srv_sess_rx.handle_segment(seg, &outcomes_tx).await;
                }
            }
        });

        let cli_underlay = MieruClientUdpUnderlay::connect_with_rto(
            cli_sock,
            srv_addr,
            "reopen_u".to_string(),
            Arc::clone(&cipher),
            None,
            Duration::from_millis(80),
        );

        // Open stream 1 (`sid1`) and stream 2 (`sid2`) on the SAME UDP connection
        let raw1 = cli_underlay.open_session().await.unwrap();
        let sid1 = raw1.session_id();
        let mut cli_s1 = client_handshake_mieru_session(
            raw1,
            CMD_CONNECT,
            &TargetAddr::new("s1.reopen.test", 443),
        )
        .await
        .unwrap();
        let InboundOutcome::Stream {
            stream: mut srv_s1, ..
        } = outcomes_rx.recv().await.unwrap()
        else {
            panic!("expected server stream 1");
        };

        let raw2 = cli_underlay.open_session().await.unwrap();
        let mut cli_s2 = client_handshake_mieru_session(
            raw2,
            CMD_CONNECT,
            &TargetAddr::new("s2.reopen.test", 443),
        )
        .await
        .unwrap();
        let InboundOutcome::Stream {
            stream: mut srv_s2, ..
        } = outcomes_rx.recv().await.unwrap()
        else {
            panic!("expected server stream 2");
        };

        // Send 1,350 small 100-byte chunks (> 1024 mpsc packet slots, only 135 KiB << 4 MiB) on `cli_s1`
        // WITHOUT calling `srv_s1.read(...)` yet!
        const TOTAL_SMALL_CHUNKS: usize = 1350;
        const CHUNK_LEN: usize = 100;
        let writer_s1 = tokio::spawn(async move {
            for i in 0..TOTAL_SMALL_CHUNKS {
                let chunk = vec![(i % 251) as u8; CHUNK_LEN];
                cli_s1.write_all(&chunk).await.unwrap();
                cli_s1.flush().await.unwrap();
            }
            cli_s1
        });

        // Wait until `cli_underlay` sees server advertise `window_size == 0` for `sid1`!
        tokio::time::timeout(Duration::from_secs(3), async {
            while cli_underlay.session_peer_window(sid1) != 0 || cli_underlay.inflight_count() != 0
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("server sid1 must advertise window=0 at 1024 packets with 0 unacked inflight buildup");

        // While `sid1` is paused at `window = 0` (`total_inflight == 0`), sibling `sid2` MUST transfer unimpeded!
        let s2_payload = vec![0xABu8; 32 * 1024];
        cli_s2.write_all(&s2_payload).await.unwrap();
        let mut s2_got = vec![0u8; s2_payload.len()];
        tokio::time::timeout(Duration::from_secs(2), srv_s2.read_exact(&mut s2_got))
            .await
            .expect("paused sid1 must never block sibling sid2 on the same UDP underlay")
            .unwrap();
        assert_eq!(s2_got, s2_payload);

        // Now start reading on `srv_s1`: proactive window-reopen ACK must automatically resume `cli_s1`
        // and deliver all 1,350 * 100 = 135,000 bytes lossless!
        let mut s1_received = vec![0u8; TOTAL_SMALL_CHUNKS * CHUNK_LEN];
        tokio::time::timeout(Duration::from_secs(3), srv_s1.read_exact(&mut s1_received))
            .await
            .expect("proactive window-reopen ACK must resume paused sid1 to completion")
            .unwrap();

        for i in 0..TOTAL_SMALL_CHUNKS {
            let slice = &s1_received[i * CHUNK_LEN..(i + 1) * CHUNK_LEN];
            assert!(slice.iter().all(|&b| b == (i % 251) as u8));
        }

        let _cli_s1 = writer_s1.await.unwrap();
        drop(cli_s2);
        drop(srv_s1);
        drop(srv_s2);
        drop(cli_underlay);
        srv_sess.shutdown_and_wait().await;
        srv_rx_task.abort();
    }

    #[tokio::test]
    async fn test_mieru_udp_n17_forged_ack_ignored_and_out_of_order_close_waits_for_data() {
        use crate::protocol::mieru::secret::{
            derive_master_secret, derive_time_bucket_cipher, round_two_minute_slot,
        };
        use crate::protocol::mieru::tunnel::client_handshake_mieru_session;
        use crate::protocol::socks::addr::CMD_CONNECT;
        use crate::TargetAddr;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let cli_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_sock.local_addr().unwrap();
        let cli_addr = cli_sock.local_addr().unwrap();

        let slot = round_two_minute_slot(now_unix_secs() as i64);
        let master = derive_master_secret("u1", "pw1");
        let cipher = Arc::new(derive_time_bucket_cipher(&master, slot).unwrap());

        let srv_sess = MieruServerUdpSession::with_initial_rto(
            cli_addr,
            srv_addr,
            1,
            "u1".to_string(),
            Arc::clone(&cipher),
            None,
            Arc::clone(&srv_sock),
            Duration::from_millis(40),
        );
        let (outcomes_tx, mut outcomes_rx) = mpsc::channel(16);

        // 1. `N17`: 512 forged `AckClientToServer` packets for unknown `sid`s must NOT populate `peer_windows`!
        for fake_sid in 10_000..10_512u32 {
            let fake_ack = DecodedSegment {
                meta: SegmentMetadata::new_data(
                    ProtocolType::AckClientToServer,
                    fake_sid,
                    0,
                    1,
                    0,
                    now_unix_secs(),
                ),
                payload: Bytes::new(),
            };
            srv_sess.handle_segment(fake_ack, &outcomes_tx).await;
        }
        assert!(
            srv_sess.send_window.lock().peer_windows.is_empty(),
            "forged ACKs for nonexistent session_ids must not insert peer_windows entries"
        );

        // 2. Out-of-order `CloseSessionRequest(seq=3)` arriving BEFORE `Data(seq=2)` must NOT truncate tail!
        let srv_sess_rx = Arc::clone(&srv_sess);
        let cipher_rx = Arc::clone(&cipher);
        let srv_sock_rx = Arc::clone(&srv_sock);
        let outcomes_tx_rx = outcomes_tx.clone();
        let srv_rx_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok((n, _)) = srv_sock_rx.recv_from(&mut buf).await {
                if let Ok(seg) = crate::protocol::mieru::udp::decode_udp_datagram(&cipher_rx, &buf[..n])
                {
                    srv_sess_rx.handle_segment(seg, &outcomes_tx_rx).await;
                }
            }
        });

        let cli_underlay = MieruClientUdpUnderlay::connect_with_rto(
            Arc::clone(&cli_sock),
            srv_addr,
            "u1".to_string(),
            Arc::clone(&cipher),
            None,
            Duration::from_millis(40),
        );
        let raw = cli_underlay.open_session().await.unwrap();
        let sid = raw.session_id();
        let mut cli_s = client_handshake_mieru_session(
            raw,
            CMD_CONNECT,
            &TargetAddr::new("tail.mieru.test", 443),
        )
        .await
        .unwrap();
        let InboundOutcome::Stream {
            stream: mut srv_s, ..
        } = outcomes_rx.recv().await.unwrap()
        else {
            panic!("expected server stream");
        };

        // Handshake consumed `seq=1`; next client data segment is `seq=2`, followed by close at `seq=3`.
        // Inject `CloseSessionRequest(seq=3)` FIRST before sending `Data(seq=2)`!
        let early_close = DecodedSegment {
            meta: SegmentMetadata::new_session_ctrl(
                ProtocolType::CloseSessionRequest,
                sid,
                3,
                now_unix_secs(),
            ),
            payload: Bytes::new(),
        };
        srv_sess.handle_segment(early_close, &outcomes_tx).await;
        assert!(
            srv_sess.contains_session_id(sid),
            "early CloseSessionRequest(seq=3) must stay pending until missing Data(seq=2) arrives"
        );

        cli_s.write_all(b"tail-bytes-seq2").await.unwrap();
        cli_s.flush().await.unwrap();

        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), srv_s.read_to_end(&mut got))
            .await
            .expect("missing Data(seq=2) arrival must deliver tail bytes and then complete deferred EOF")
            .unwrap();
        assert_eq!(got, b"tail-bytes-seq2");

        drop(cli_s);
        drop(cli_underlay);
        srv_sess.shutdown_and_wait().await;
        srv_rx_task.abort();
    }

    #[tokio::test]
    async fn test_mieru_udp_q1_high_rtt_no_cpu_spin_and_q2_missing_tail_1s_timeout() {
        use crate::protocol::mieru::secret::{
            derive_master_secret, derive_time_bucket_cipher, round_two_minute_slot,
        };
        use tokio::io::AsyncWriteExt;

        let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let cli_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_sock.local_addr().unwrap();
        let cli_addr = cli_sock.local_addr().unwrap();

        let slot = round_two_minute_slot(now_unix_secs() as i64);
        let master = derive_master_secret("q1_user", "q1_pw");
        let cipher = Arc::new(derive_time_bucket_cipher(&master, slot).unwrap());

        // Set `initial_rto = 1500ms` (>> 200ms zero-window probe interval) to simulate a >200ms RTT link!
        let srv_sess = MieruServerUdpSession::with_initial_rto(
            cli_addr,
            srv_addr,
            77,
            "q1_user".to_string(),
            Arc::clone(&cipher),
            None,
            Arc::clone(&srv_sock),
            Duration::from_millis(1500),
        );
        let (outcomes_tx, mut outcomes_rx) = mpsc::channel(16);

        // 1. Open session `sid = 1` via direct segment injection so we control client ACKs manually!
        let open_seg = DecodedSegment {
            meta: SegmentMetadata::new_session_ctrl(
                ProtocolType::OpenSessionRequest,
                1,
                0,
                now_unix_secs(),
            ),
            payload: Bytes::from_static(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x00, 0x50]),
        };
        srv_sess.handle_segment(open_seg, &outcomes_tx).await;
        let InboundOutcome::Stream {
            stream: mut srv_stream,
            ..
        } = outcomes_rx.recv().await.unwrap()
        else {
            panic!("expected server stream");
        };

        // Drain initial `OpenSessionResponse` + `SOCKS5 reply`
        let mut pkt_buf = vec![0u8; 4096];
        for _ in 0..2 {
            let _ = tokio::time::timeout(Duration::from_secs(1), cli_sock.recv_from(&mut pkt_buf))
                .await
                .unwrap()
                .unwrap();
        }

        // Write `80 * 1200B` (`> cwnd = 64`), filling `cwnd` with 63 more inflight segments AND leaving
        // `pending_data.is_some()` in `sub_queues` while peer has NOT ACKed for > 350ms (`> 200ms`!).
        let big_payload = vec![0x55u8; 80 * 1200];
        let writer_task = tokio::spawn(async move {
            let _ = srv_stream.write_all(&big_payload).await;
            srv_stream
        });

        // Drain the initial cwnd burst (within 60ms)
        let mut initial_pkts = 0usize;
        while let Ok(Ok(_)) =
            tokio::time::timeout(Duration::from_millis(60), cli_sock.recv_from(&mut pkt_buf)).await
        {
            initial_pkts += 1;
        }
        assert!(initial_pkts >= 60, "expected initial cwnd burst, got {initial_pkts}");

        // Wait 320ms (`> 200ms` zero-window probe interval, `< 1500ms` RTO):
        // Because `has_inflight_for_session(1) == true`, ZERO probes/retransmits may be emitted and writer MUST sleep cleanly (`Q1`)!
        let mut extra_pkts_during_high_rtt = 0usize;
        let wait_start = Instant::now();
        while wait_start.elapsed() < Duration::from_millis(320) {
            if let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_millis(40), cli_sock.recv_from(&mut pkt_buf))
                    .await
            {
                extra_pkts_during_high_rtt += 1;
            }
        }
        assert_eq!(
            extra_pkts_during_high_rtt, 0,
            "cwnd-full stream with inflight segments must never fire 200ms zero-window probes or spin (Q1)"
        );

        // 2. `Q2`: Inject out-of-order `CloseSessionRequest(seq=5)` WITHOUT ever sending `seq=1..4`!
        //    Verify session automatically expires after `PENDING_CLOSE_WAIT_CAP` (~1s) instead of hanging!
        let abandoned_close = DecodedSegment {
            meta: SegmentMetadata::new_session_ctrl(
                ProtocolType::CloseSessionRequest,
                1,
                5,
                now_unix_secs(),
            ),
            payload: Bytes::new(),
        };
        srv_sess.handle_segment(abandoned_close, &outcomes_tx).await;
        assert!(srv_sess.contains_session_id(1));

        tokio::time::timeout(Duration::from_millis(1600), async {
            while srv_sess.contains_session_id(1) {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("out-of-order CloseSessionRequest with permanently lost prior packet must expire within ~1s (Q2)");

        writer_task.abort();

        // 3. `Section 四.3`: Write + `shutdown()` + `drop(stream)` while inflight data is unACKed MUST
        //    hold `CloseSessionRequest` until the peer ACKs the inflight `Data` segment!
        let open_seg2 = DecodedSegment {
            meta: SegmentMetadata::new_session_ctrl(
                ProtocolType::OpenSessionRequest,
                2,
                0,
                now_unix_secs(),
            ),
            payload: Bytes::from_static(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x00, 0x50]),
        };
        srv_sess.handle_segment(open_seg2, &outcomes_tx).await;
        let InboundOutcome::Stream {
            stream: mut srv_s2, ..
        } = outcomes_rx.recv().await.unwrap()
        else {
            panic!("expected server stream 2");
        };
        // Drain initial `OpenSessionResponse` + `SOCKS5 reply(seq=1)`
        while let Ok(Ok(_)) =
            tokio::time::timeout(Duration::from_millis(40), cli_sock.recv_from(&mut pkt_buf)).await
        {
        }
        srv_s2.write_all(b"final-tail-payload").await.unwrap();
        srv_s2.shutdown().await.unwrap();
        drop(srv_s2);

        // Server MUST emit `DataServerToClient(seq=2)` WITHOUT emitting `CloseSessionRequest` yet!
        let mut saw_data_seq2 = false;
        let mut saw_premature_close = false;
        while let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(120), cli_sock.recv_from(&mut pkt_buf)).await
        {
            if let Ok(seg) = crate::protocol::mieru::udp::decode_udp_datagram(&cipher, &pkt_buf[..n])
                && seg.meta.session_id == 2
            {
                if seg.meta.protocol == ProtocolType::DataServerToClient && seg.meta.seq == 2 {
                    saw_data_seq2 = true;
                } else if seg.meta.protocol == ProtocolType::CloseSessionRequest {
                    saw_premature_close = true;
                }
            }
        }
        assert!(saw_data_seq2, "expected DataServerToClient(seq=2)");
        assert!(
            !saw_premature_close,
            "CloseSessionRequest must wait until inflight Data(seq=1..2) is ACKed"
        );

        // Now peer ACKs `unack_seq = 3`: server MUST immediately emit `CloseSessionRequest`!
        srv_sess
            .handle_segment(
                DecodedSegment {
                    meta: SegmentMetadata::new_data(
                        ProtocolType::AckClientToServer,
                        2,
                        0,
                        3,
                        4096,
                        now_unix_secs(),
                    ),
                    payload: Bytes::new(),
                },
                &outcomes_tx,
            )
            .await;

        let mut saw_close_after_ack = false;
        while let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(120), cli_sock.recv_from(&mut pkt_buf)).await
        {
            if let Ok(seg) = crate::protocol::mieru::udp::decode_udp_datagram(&cipher, &pkt_buf[..n])
                && seg.meta.session_id == 2
                && seg.meta.protocol == ProtocolType::CloseSessionRequest
            {
                saw_close_after_ack = true;
                break;
            }
        }
        assert!(
            saw_close_after_ack,
            "CloseSessionRequest must be sent promptly once inflight data is ACKed"
        );

        srv_sess.shutdown_and_wait().await;
    }

    #[tokio::test]
    async fn test_r1_progress_resets_close_wait_and_truncation_errors_and_open_resp_retransmits_with_payload() {
        use tokio::io::AsyncReadExt;

        let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let cli_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_sock.local_addr().unwrap();
        let cli_addr = cli_sock.local_addr().unwrap();

        let slot = round_two_minute_slot(now_unix_secs() as i64);
        let master = derive_master_secret("r1_user", "r1_pw");
        let cipher = Arc::new(derive_time_bucket_cipher(&master, slot).unwrap());

        let srv_sess = MieruServerUdpSession::with_initial_rto(
            cli_addr,
            srv_addr,
            91,
            "r1_user".to_string(),
            Arc::clone(&cipher),
            None,
            Arc::clone(&srv_sock),
            Duration::from_millis(90),
        );
        let (outcomes_tx, mut outcomes_rx) = mpsc::channel(16);

        // 1. `Section 四-2`: `OpenSessionRequest` carrying non-empty payload MUST still enqueue
        //    `OpenSessionResponse(seq=0)` into `send_window` and retransmit it when unACKed!
        let open_with_payload = DecodedSegment {
            meta: SegmentMetadata::new_session_ctrl(
                ProtocolType::OpenSessionRequest,
                1,
                0,
                now_unix_secs(),
            ),
            payload: Bytes::from_static(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x00, 0x50]),
        };
        srv_sess
            .handle_segment(open_with_payload, &outcomes_tx)
            .await;
        let InboundOutcome::Stream {
            stream: mut srv_stream,
            ..
        } = outcomes_rx.recv().await.unwrap()
        else {
            panic!("expected server stream");
        };

        // Wait for initial `OpenSessionResponse` + at least 1 RTO retransmission of `OpenSessionResponse`!
        let mut pkt_buf = vec![0u8; 4096];
        let mut open_resp_count = 0usize;
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(450) && open_resp_count < 2 {
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_millis(150), cli_sock.recv_from(&mut pkt_buf))
                    .await
                && let Ok(seg) =
                    crate::protocol::mieru::udp::decode_udp_datagram(&cipher, &pkt_buf[..n])
                && seg.meta.session_id == 1
                && seg.meta.protocol == ProtocolType::OpenSessionResponse
            {
                open_resp_count += 1;
            }
        }
        assert!(
            open_resp_count >= 2,
            "OpenSessionResponse must be retransmitted via send_window even when OpenSessionRequest carried payload"
        );

        // Acknowledge `OpenSessionResponse(seq=0)` and `SOCKS5 reply(seq=1)` (`unack_seq = 2`)
        srv_sess
            .handle_segment(
                DecodedSegment {
                    meta: SegmentMetadata::new_data(
                        ProtocolType::AckClientToServer,
                        1,
                        0,
                        2,
                        4096,
                        now_unix_secs(),
                    ),
                    payload: Bytes::new(),
                },
                &outcomes_tx,
            )
            .await;

        // 2. `R1`: Out-of-order `CloseSessionRequest(seq=4)` (`next_expected_rx_seq == 1`, missing `1, 2, 3`):
        //    - Drip `seq=1` at +650ms and `seq=2` at +1300ms (`> 1000ms` total elapsed!): timer MUST reset on progress!
        //    - Leave `seq=3` permanently lost -> after 1s of no progress, reader MUST receive `Err(UnexpectedEof)`!
        srv_sess
            .handle_segment(
                DecodedSegment {
                    meta: SegmentMetadata::new_session_ctrl(
                        ProtocolType::CloseSessionRequest,
                        1,
                        4,
                        now_unix_secs(),
                    ),
                    payload: Bytes::new(),
                },
                &outcomes_tx,
            )
            .await;

        tokio::time::sleep(Duration::from_millis(650)).await;
        assert!(srv_sess.contains_session_id(1));
        srv_sess
            .handle_segment(
                DecodedSegment {
                    meta: SegmentMetadata::new_data(
                        ProtocolType::DataClientToServer,
                        1,
                        1,
                        2,
                        4096,
                        now_unix_secs(),
                    ),
                    payload: Bytes::from_static(b"part1|"),
                },
                &outcomes_tx,
            )
            .await;

        tokio::time::sleep(Duration::from_millis(650)).await;
        assert!(
            srv_sess.contains_session_id(1),
            "pending_close timer must reset on forward packet progress past 1.3s total elapsed (R1)"
        );
        srv_sess
            .handle_segment(
                DecodedSegment {
                    meta: SegmentMetadata::new_data(
                        ProtocolType::DataClientToServer,
                        1,
                        2,
                        2,
                        4096,
                        now_unix_secs(),
                    ),
                    payload: Bytes::from_static(b"part2"),
                },
                &outcomes_tx,
            )
            .await;

        // Now stall completely (never send `seq=3`): reader drains `"part1|part2"` and then MUST error with UnexpectedEof!
        let mut received = Vec::new();
        let read_res =
            tokio::time::timeout(Duration::from_secs(3), srv_stream.read_to_end(&mut received))
                .await
                .expect("stalled truncated close must time out within ~1s after last progress");
        let err = read_res.expect_err("truncated Mieru UDP stream must return Err(UnexpectedEof), not clean Ok (R1)");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_eq!(received, b"part1|part2");

        // 3. `R6`: After `shutdown_and_wait()`, no detached retry task holds `Arc<UdpSocket>`!
        drop(srv_stream);
        srv_sess.shutdown_and_wait().await;
        drop(srv_sess);
        assert_eq!(
            Arc::strong_count(&srv_sock),
            1,
            "shutdown_and_wait must release all server UdpSocket references with zero detached retry tasks (R6)"
        );
    }

    #[tokio::test]
    async fn test_s2_8_retries_close_notify_per_session_keepalive_and_unknown_sid_close_resp() {
        let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let cli_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_sock.local_addr().unwrap();
        let cli_addr = cli_sock.local_addr().unwrap();

        let slot = round_two_minute_slot(now_unix_secs() as i64);
        let master = derive_master_secret("s2_user", "s2_pw");
        let cipher = Arc::new(derive_time_bucket_cipher(&master, slot).unwrap());

        let srv_sess = MieruServerUdpSession::with_initial_rto_user_context_and_keepalive(
            cli_addr,
            srv_addr,
            99,
            "s2_user".to_string(),
            None,
            None,
            Arc::clone(&cipher),
            None,
            Arc::clone(&srv_sock),
            Duration::from_millis(15),
            Duration::from_millis(90),
        );
        let (outcomes_tx, mut outcomes_rx) = mpsc::channel(16);
        let mut pkt_buf = vec![0u8; 4096];

        // 1. `T1`: Unknown `sid` `DataClientToServer(77, unack_seq=5)` and `AckClientToServer(78, unack_seq=9)`
        //    (e.g. after soga restart) MUST immediately elicit `CloseSessionRequest` carrying `seq = unack_seq`
        //    so official Mieru v3.41+ clients tear down stale sessions immediately instead of stalling!
        srv_sess
            .handle_segment(
                DecodedSegment {
                    meta: SegmentMetadata::new_data(
                        ProtocolType::DataClientToServer,
                        77,
                        1,
                        5,
                        4096,
                        now_unix_secs(),
                    ),
                    payload: Bytes::from_static(b"stale-conn-data"),
                },
                &outcomes_tx,
            )
            .await;
        let (n77, _) = tokio::time::timeout(Duration::from_millis(200), cli_sock.recv_from(&mut pkt_buf))
            .await
            .unwrap()
            .unwrap();
        let seg77 = crate::protocol::mieru::udp::decode_udp_datagram(&cipher, &pkt_buf[..n77]).unwrap();
        assert_eq!(seg77.meta.protocol, ProtocolType::CloseSessionRequest);
        assert_eq!(seg77.meta.session_id, 77);
        assert_eq!(seg77.meta.seq, 5);

        srv_sess
            .handle_segment(
                DecodedSegment {
                    meta: SegmentMetadata::new_data(
                        ProtocolType::AckClientToServer,
                        78,
                        0,
                        9,
                        4096,
                        now_unix_secs(),
                    ),
                    payload: Bytes::new(),
                },
                &outcomes_tx,
            )
            .await;
        let (n78, _) = tokio::time::timeout(Duration::from_millis(200), cli_sock.recv_from(&mut pkt_buf))
            .await
            .unwrap()
            .unwrap();
        let seg78 = crate::protocol::mieru::udp::decode_udp_datagram(&cipher, &pkt_buf[..n78]).unwrap();
        assert_eq!(seg78.meta.protocol, ProtocolType::CloseSessionRequest);
        assert_eq!(seg78.meta.session_id, 78);
        assert_eq!(seg78.meta.seq, 9);
        assert!(srv_sess.send_window.lock().peer_windows.is_empty());

        // Verify an ECMP-reordered `DataClientToServer(unack_seq = 0)` arriving ahead of `OpenSessionRequest`
        // is ignored without sending a premature `CloseSessionResponse`:
        srv_sess
            .handle_segment(
                DecodedSegment {
                    meta: SegmentMetadata::new_data(
                        ProtocolType::DataClientToServer,
                        79,
                        1,
                        0,
                        4096,
                        now_unix_secs(),
                    ),
                    payload: Bytes::from_static(b"reordered-opening-chunk"),
                },
                &outcomes_tx,
            )
            .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(30), cli_sock.recv_from(&mut pkt_buf))
                .await
                .is_err(),
            "reordered Data(unack_seq=0) ahead of OpenSessionRequest must not trigger CloseSessionResponse"
        );

        // 2. Per-session independent keepalive: open `sid=1` and `sid=2`, ACK their initial segments,
        //    and verify BOTH `sid=1` and `sid=2` receive `AckServerToClient` keepalives!
        let mut live_streams = Vec::new();
        for sid in [1u32, 2u32] {
            srv_sess
                .handle_segment(
                    DecodedSegment {
                        meta: SegmentMetadata::new_session_ctrl(
                            ProtocolType::OpenSessionRequest,
                            sid,
                            0,
                            now_unix_secs(),
                        ),
                        payload: Bytes::from_static(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x00, 0x50]),
                    },
                    &outcomes_tx,
                )
                .await;
            let InboundOutcome::Stream { stream, .. } = outcomes_rx.recv().await.unwrap() else {
                panic!("expected stream for sid {sid}");
            };
            live_streams.push(stream);
        }
        // Wait slightly for `SOCKS5 reply(seq=1)` on both `sid=1` and `sid=2`, then ACK `unack_seq=2`
        tokio::time::sleep(Duration::from_millis(20)).await;
        for sid in [1u32, 2u32] {
            srv_sess
                .handle_segment(
                    DecodedSegment {
                        meta: SegmentMetadata::new_data(
                            ProtocolType::AckClientToServer,
                            sid,
                            0,
                            2,
                            4096,
                            now_unix_secs(),
                        ),
                        payload: Bytes::new(),
                    },
                    &outcomes_tx,
                )
                .await;
        }
        // Drain initial handshake/reply packets
        while let Ok(Ok(_)) =
            tokio::time::timeout(Duration::from_millis(25), cli_sock.recv_from(&mut pkt_buf)).await
        {
        }

        // Over the next 260ms (`keepalive_interval = 90ms`), BOTH idle `sid=1` and `sid=2` MUST emit `AckServerToClient`!
        let mut ka_sid1 = false;
        let mut ka_sid2 = false;
        let ka_start = Instant::now();
        while ka_start.elapsed() < Duration::from_millis(280) && !(ka_sid1 && ka_sid2) {
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_millis(80), cli_sock.recv_from(&mut pkt_buf))
                    .await
                && let Ok(seg) =
                    crate::protocol::mieru::udp::decode_udp_datagram(&cipher, &pkt_buf[..n])
                && seg.meta.protocol == ProtocolType::AckServerToClient
            {
                if seg.meta.session_id == 1 {
                    ka_sid1 = true;
                } else if seg.meta.session_id == 2 {
                    ka_sid2 = true;
                }
            }
        }
        assert!(
            ka_sid1 && ka_sid2,
            "every idle session on the connection must receive its own periodic Ack keepalive (got sid1={ka_sid1}, sid2={ka_sid2})"
        );

        // 3. `S2`: Open `sid=3` and never ACK `OpenSessionResponse`: verify 8 retries (`9` total sends)
        //    followed by an explicit `CloseSessionResponse(sid=3)` notification when `sid=3` is evicted!
        let srv_sess_s2 = MieruServerUdpSession::with_initial_rto_user_context_and_keepalive(
            cli_addr,
            srv_addr,
            100,
            "s2_user".to_string(),
            None,
            None,
            Arc::clone(&cipher),
            None,
            Arc::clone(&srv_sock),
            Duration::from_millis(10),
            Duration::from_secs(20),
        );
        // Shrink handshake timeout above max backoff or supply payload so inner handshake doesn't race RTO
        srv_sess_s2
            .handle_segment(
                DecodedSegment {
                    meta: SegmentMetadata::new_session_ctrl(
                        ProtocolType::OpenSessionRequest,
                        3,
                        0,
                        now_unix_secs(),
                    ),
                    payload: Bytes::from_static(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x00, 0x50]),
                },
                &outcomes_tx,
            )
            .await;
        let _s3_outcome = outcomes_rx.recv().await.unwrap();

        let mut open_sends_sid3 = 0usize;
        let mut saw_close_notify_sid3 = false;
        let s2_start = Instant::now();
        while s2_start.elapsed() < Duration::from_secs(5) && !saw_close_notify_sid3 {
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_millis(250), cli_sock.recv_from(&mut pkt_buf))
                    .await
                && let Ok(seg) =
                    crate::protocol::mieru::udp::decode_udp_datagram(&cipher, &pkt_buf[..n])
                && seg.meta.session_id == 3
            {
                if seg.meta.protocol == ProtocolType::OpenSessionResponse {
                    open_sends_sid3 += 1;
                } else if seg.meta.protocol == ProtocolType::CloseSessionRequest {
                    assert_eq!(seg.meta.seq, 2, "dead session CloseSessionRequest must use next tx_seq (T1)");
                    saw_close_notify_sid3 = true;
                }
            }
        }
        assert_eq!(
            open_sends_sid3,
            1 + usize::from(MIERU_UDP_MAX_RETRIES),
            "OpenSessionResponse must retry 8 times matching Data segments (S2)"
        );
        assert!(
            saw_close_notify_sid3,
            "evicting a dead session after max retries must send CloseSessionRequest notification (T1 + S2)"
        );

        // 4. `T2`: Unsolicited `CloseSessionResponse` on an active session that never requested local close
        //    MUST abort reading with `Err(UnexpectedEof)` instead of spoofing clean EOF!
        use tokio::io::AsyncReadExt;
        let mut s1 = live_streams.remove(0);
        srv_sess
            .handle_segment(
                DecodedSegment {
                    meta: SegmentMetadata::new_session_ctrl(
                        ProtocolType::CloseSessionResponse,
                        1,
                        0,
                        now_unix_secs(),
                    ),
                    payload: Bytes::new(),
                },
                &outcomes_tx,
            )
            .await;
        let mut s1_buf = Vec::new();
        let t2_err = s1
            .read_to_end(&mut s1_buf)
            .await
            .expect_err("unsolicited CloseSessionResponse must surface UnexpectedEof (T2)");
        assert_eq!(t2_err.kind(), std::io::ErrorKind::UnexpectedEof);

        drop(s1);
        drop(live_streams);
        srv_sess.shutdown_and_wait().await;
        srv_sess_s2.shutdown_and_wait().await;
    }
}
