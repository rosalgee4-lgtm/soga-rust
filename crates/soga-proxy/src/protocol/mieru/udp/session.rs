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

struct UdpLogicalSlot {
    handle: LogicalStreamHandle,
    tx_seq: Arc<AtomicU32>,
    next_expected_rx_seq: u32,
    reorder_buf: BTreeMap<u32, Bytes>,
    pending_close_seq: Option<u32>,
    open_waiter: Option<oneshot::Sender<Result<()>>>,
    local_write_closed: bool,
    close_queued: bool,
    peer_closed: bool,
}

impl UdpLogicalSlot {
    fn check_pending_close(&mut self) -> bool {
        if let Some(close_seq) = self.pending_close_seq
            && !wrapping_seq_lt(self.next_expected_rx_seq, close_seq)
        {
            self.pending_close_seq = None;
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
            self.flush_reordered()
        } else if seq.wrapping_sub(self.next_expected_rx_seq) < (1u32 << 30)
            && self.reorder_buf.len() < MAX_REORDER_BUFFER
        {
            self.reorder_buf.entry(seq).or_insert(payload);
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
    Data {
        payload: Bytes,
        low_entropy: bool,
    },
    CloseSessionRequest,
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
    total_inflight: usize,
    by_session: HashMap<u32, BTreeMap<u32, InflightSegment>>,
}

impl UdpSendWindow {
    fn new() -> Self {
        Self {
            cwnd: MIERU_UDP_INIT_CWND,
            peer_windows: HashMap::new(),
            total_inflight: 0,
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
        self.total_inflight < self.global_window_limit()
    }

    #[inline]
    fn peer_window_for(&self, sid: u32) -> usize {
        self.peer_windows
            .get(&sid)
            .copied()
            .unwrap_or(MIERU_UDP_MAX_CWND)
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
    fn has_inflight_for_session(&self, sid: u32) -> bool {
        self.session_inflight(sid) > 0
    }

    #[inline]
    fn can_send_for_session(&self, sid: u32) -> bool {
        self.can_send_global() && self.session_inflight(sid) < self.peer_window_for(sid)
    }

    fn record_sent(&mut self, seg: InflightSegment) {
        let prev = self
            .by_session
            .entry(seg.session_id)
            .or_default()
            .insert(seg.seq, seg);
        if prev.is_none() {
            self.total_inflight += 1;
        }
    }

    fn remove_session(&mut self, sid: u32) -> bool {
        self.peer_windows.remove(&sid);
        if let Some(map) = self.by_session.remove(&sid) {
            let n = map.len();
            self.total_inflight = self.total_inflight.saturating_sub(n);
            return n > 0;
        }
        false
    }

    fn clear_all(&mut self) {
        self.by_session.clear();
        self.peer_windows.clear();
        self.total_inflight = 0;
    }

    /// Updates per-session `peer_window` and acknowledges segments with `seq < unack_seq`.
    /// Returns `(should_wake_writer, session_inflight_now_empty)`.
    fn on_ack(&mut self, sid: u32, unack_seq: u32, advertised_win: u16) -> (bool, bool) {
        let prev_can_send_sid = self.can_send_for_session(sid);
        let prev_can_send_global = self.can_send_global();
        self.peer_windows.insert(sid, usize::from(advertised_win));

        let mut acked = 0usize;
        let mut now_empty = true;
        if let Some(map) = self.by_session.get_mut(&sid) {
            let acked_seqs: Vec<u32> = map
                .keys()
                .copied()
                .filter(|&seq| wrapping_seq_lt(seq, unack_seq))
                .collect();
            for seq in acked_seqs {
                if map.remove(&seq).is_some() {
                    acked += 1;
                }
            }
            now_empty = map.is_empty();
            if now_empty {
                self.by_session.remove(&sid);
            }
        }
        self.total_inflight = self.total_inflight.saturating_sub(acked);
        if acked > 0 {
            self.cwnd = (self.cwnd + acked).clamp(MIERU_UDP_MIN_CWND, MIERU_UDP_MAX_CWND);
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
        let mut saw_timeout = false;

        for (&sid, map) in &mut self.by_session {
            for seg in map.values_mut() {
                if now >= seg.sent_at + seg.rto {
                    saw_timeout = true;
                    if seg.retries >= MIERU_UDP_MAX_RETRIES {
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

        if saw_timeout {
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
    let slot_info = sessions.lock().get(&session_id).and_then(|s| {
        (!s.local_write_closed).then(|| {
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
) {
    let mut sub_queues: HashMap<u32, SubStreamQueue> = HashMap::new();
    let mut new_sub_closed = false;
    let mut rr_cursor: usize = 0;
    let mut last_probe_or_io = Instant::now();
    let mut last_keepalive = Instant::now();
    const ZERO_WINDOW_PROBE_INTERVAL: Duration = Duration::from_millis(200);
    const IDLE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);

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
                },
            );
        }

        // 0. Proactive window-reopen ACK emission when local `poll_read` drains a previously zeroed receive window!
        let reopened_sids: Vec<u32> = std::mem::take(&mut *reopen_sids_w.lock());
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
            let mut guard = sessions_w.lock();
            for &dead_sid in &dead_sids {
                sub_queues.remove(&dead_sid);
                if let Some(mut slot) = guard.remove(&dead_sid) {
                    if let Some(waiter) = slot.open_waiter.take() {
                        let _ = waiter.send(Err(anyhow::anyhow!(
                            "mieru udp session retransmission limit exceeded"
                        )));
                    }
                    slot.handle.mark_remote_closed();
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
                    }

                    if q.pending_data.is_some() {
                        if send_win_w.lock().can_send_for_session(sid) {
                            ready_action = ReadyAction::SendData(q.pending_data.take().unwrap());
                        }
                    } else {
                        match q.rx.try_recv() {
                            Ok(StreamWriteEvent::Data { payload, .. }) => {
                                if send_win_w.lock().can_send_for_session(sid) {
                                    ready_action = ReadyAction::SendData(payload);
                                } else {
                                    q.pending_data = Some(payload);
                                }
                            }
                            Ok(StreamWriteEvent::HalfClose { .. }) => {
                                ready_action = ReadyAction::SendClose { full_close: false };
                            }
                            Ok(StreamWriteEvent::Close { .. }) => {
                                ready_action = ReadyAction::SendClose { full_close: true };
                            }
                            Err(mpsc::error::TryRecvError::Empty) => {}
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                if q.shared.closed.load(Ordering::Acquire) {
                                    ready_action = ReadyAction::SendClose { full_close: true };
                                }
                                remove_q = true;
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
                }
            }
        }

        if did_work {
            last_probe_or_io = Instant::now();
            last_keepalive = last_probe_or_io;
            rr_cursor = rr_cursor.wrapping_add(1);
            continue;
        }

        // 2b. Zero-window probe (`P3`: recovers lost proactive window-reopen ACKs) and
        //     idle keepalive (`Section 四.4`: keeps open streams alive past the 60s UDP idle timeout).
        let now_check = Instant::now();
        let blocked_zero_win_sids: Vec<u32> = if now_check.saturating_duration_since(last_probe_or_io)
            >= ZERO_WINDOW_PROBE_INTERVAL
        {
            sub_queues
                .iter()
                .filter_map(|(&sid, q)| {
                    if q.pending_data.is_some() {
                        let sw = send_win_w.lock();
                        (!sw.can_send_for_session(sid) && !sw.has_inflight_for_session(sid))
                            .then_some(sid)
                    } else {
                        None
                    }
                })
                .collect()
        } else {
            Vec::new()
        };

        let keepalive_sid: Option<u32> = if blocked_zero_win_sids.is_empty()
            && !is_server
            && now_check.saturating_duration_since(last_keepalive) >= IDLE_KEEPALIVE_INTERVAL
        {
            sessions_w
                .lock()
                .iter()
                .find_map(|(&sid, slot)| (!slot.peer_closed && !slot.close_queued).then_some(sid))
        } else {
            None
        };

        if !blocked_zero_win_sids.is_empty() || keepalive_sid.is_some() {
            last_probe_or_io = now_check;
            if keepalive_sid.is_some() {
                last_keepalive = now_check;
            }
            let cipher_cur = cipher_w.load_full();
            let data_proto = if is_server {
                ProtocolType::DataServerToClient
            } else {
                ProtocolType::DataClientToServer
            };
            for sid in blocked_zero_win_sids.into_iter().chain(keepalive_sid) {
                let slot_ack = sessions_w
                    .lock()
                    .get(&sid)
                    .map(|s| (s.next_expected_rx_seq, s.advertised_window()));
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

        // Re-check if an ACK opened window concurrently right before `win_notified.enable()`
        let any_unblocked = sub_queues.iter().any(|(&sid, q)| {
            q.pending_data.is_some()
                && (q.shared.closed.load(Ordering::Acquire)
                    || send_win_w.lock().can_send_for_session(sid))
        });
        if any_unblocked {
            continue;
        }

        let has_blocked_pending = sub_queues.values().any(|q| q.pending_data.is_some());
        let has_open_client_sessions = !is_server && !sessions_w.lock().is_empty();
        let next_deadline = {
            let mut dl = send_win_w.lock().next_rto_instant();
            if has_blocked_pending {
                let probe_dl = last_probe_or_io + ZERO_WINDOW_PROBE_INTERVAL;
                dl = Some(dl.map_or(probe_dl, |cur| cur.min(probe_dl)));
            }
            if has_open_client_sessions {
                let ka_dl = last_keepalive + IDLE_KEEPALIVE_INTERVAL;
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
                if q.pending_data.is_none() {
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
                    if transmit_udp_close_event(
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
                    }
                }
                StreamWriteEvent::Close { .. } => {
                    if let Some(ref ts) = active_w {
                        ts.store(now_unix_secs(), Ordering::Relaxed);
                    }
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
                }
            },
            WaitWake::SubDisconnected(sid) => {
                let closed_by_drop = sub_queues
                    .get(&sid)
                    .is_some_and(|q| q.shared.closed.load(Ordering::Acquire));
                sub_queues.remove(&sid);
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
                            ProtocolType::CloseSessionResponse,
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
                                pending_close_seq: None,
                                open_waiter: None,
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
                        ProtocolType::CloseSessionResponse,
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

                let resp_meta = SegmentMetadata::new_session_ctrl(
                    ProtocolType::OpenSessionResponse,
                    sid,
                    resp_seq,
                    now_unix_secs(),
                );
                self.send_ctrl_datagram(resp_meta).await;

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

                let (ack_state, close_done_seq) = {
                    let mut guard = self.sessions.lock();
                    if let Some(slot) = guard.get_mut(&sid) {
                        let mut closed_now = false;
                        if !slot.peer_closed && !seg.payload.is_empty() {
                            closed_now = slot.feed_ordered(seg.meta.seq, seg.payload);
                        }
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
                self.on_peer_ack(sid, seg.meta.unack_seq, seg.meta.window_size);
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
                            slot.pending_close_seq = Some(match slot.pending_close_seq {
                                Some(prev) if wrapping_seq_lt(prev, seg.meta.seq) => prev,
                                _ => seg.meta.seq,
                            });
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
                if let Some(slot) = removed {
                    slot.handle.mark_remote_closed();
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
                                slot.open_waiter.take()
                            })
                        };
                        if let Some(w) = waiter {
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
                                    slot.pending_close_seq = Some(match slot.pending_close_seq {
                                        Some(prev) if wrapping_seq_lt(prev, seg.meta.seq) => prev,
                                        _ => seg.meta.seq,
                                    });
                                    ClientCloseOutcome::DeferredAck(
                                        slot.next_expected_rx_seq,
                                        slot.advertised_window(),
                                    )
                                } else {
                                    let slot = guard.remove(&sid).unwrap();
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
                        if let Some(slot) = removed {
                            slot.handle.mark_remote_closed();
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
                pending_close_seq: None,
                open_waiter: Some(open_tx),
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
            Duration::from_millis(60),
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

        // 2. 257th concurrent OpenSessionRequest MUST be rejected with CloseSessionResponse!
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
        assert_eq!(rej.meta.protocol, ProtocolType::CloseSessionResponse);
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
}
