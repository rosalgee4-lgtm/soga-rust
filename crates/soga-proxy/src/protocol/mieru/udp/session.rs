use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use bytes::Bytes;
use parking_lot::Mutex;
use soga_crypto::AeadCipher;
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::protocol::mieru::entropy::{LowEntropyMode, MAX_MIERU_PDU, TrafficPattern};
use crate::protocol::mieru::secret::generate_tagged_nonce;
use crate::protocol::mieru::segment::{
    DecodedSegment, ProtocolType, SegmentMetadata, seal_stream_segment,
};
use crate::protocol::mieru::stream::{
    LogicalStreamHandle, MIERU_WRITE_CHANNEL_CAP, MieruLogicalStream, STREAM_RECV_BUDGET,
    StreamWriteEvent,
};
use crate::protocol::mieru::tcp::now_unix_secs;
use crate::protocol::mieru::tunnel::accept_mieru_session_stream;
use crate::{ConnectionMeta, InboundOutcome};

/// Idle eviction window for Mieru v3 native UDP sessions (`60` seconds, matching).
pub const MIERU_UDP_IDLE_TIMEOUT_SECS: u64 = 60;

/// Initial congestion window in segments (`64`, matching).
pub const MIERU_UDP_INIT_CWND: usize = 64;
/// Minimum congestion window in segments (`16`, matching).
pub const MIERU_UDP_MIN_CWND: usize = 16;
/// Maximum congestion window in segments (`4096`, matching).
pub const MIERU_UDP_MAX_CWND: usize = 4096;
/// Hard cap on unacknowledged in-flight UDP segments per peer session (`256`, matching).
pub const MIERU_UDP_MAX_INFLIGHT: usize = 256;
/// Default initial retransmission timeout for unacknowledged server UDP segments.
pub const MIERU_UDP_INITIAL_RTO: Duration = Duration::from_millis(400);
const MIERU_UDP_MAX_RTO: Duration = Duration::from_millis(2000);
const MIERU_UDP_MAX_RETRIES: u8 = 8;

/// Maximum buffered out-of-order segments per UDP logical session.
const MAX_REORDER_BUFFER: usize = 128;

#[inline]
fn wrapping_seq_lt(a: u32, b: u32) -> bool {
    a != b && b.wrapping_sub(a) < (1u32 << 31)
}

struct UdpLogicalSlot {
    handle: LogicalStreamHandle,
    tx_seq: Arc<AtomicU32>,
    next_expected_rx_seq: u32,
    reorder_buf: BTreeMap<u32, Bytes>,
    open_waiter: Option<oneshot::Sender<Result<()>>>,
    local_write_closed: bool,
    peer_closed: bool,
}

impl UdpLogicalSlot {
    fn feed_ordered(&mut self, seq: u32, payload: Bytes) {
        if seq == self.next_expected_rx_seq {
            if !self.handle.try_deliver(payload) {
                return;
            }
            self.next_expected_rx_seq = self.next_expected_rx_seq.wrapping_add(1);
            while let Some(next_chunk) = self.reorder_buf.remove(&self.next_expected_rx_seq) {
                if !self.handle.try_deliver(next_chunk.clone()) {
                    self.reorder_buf.insert(self.next_expected_rx_seq, next_chunk);
                    break;
                }
                self.next_expected_rx_seq = self.next_expected_rx_seq.wrapping_add(1);
            }
        } else if seq.wrapping_sub(self.next_expected_rx_seq) < (1u32 << 30)
            && self.reorder_buf.len() < MAX_REORDER_BUFFER
        {
            self.reorder_buf.entry(seq).or_insert(payload);
        }
    }

    #[inline]
    fn advertised_window(&self) -> u16 {
        let queued = self.handle.shared.queued_bytes.load(Ordering::Acquire);
        if queued == 0 {
            return MIERU_UDP_MAX_CWND as u16;
        }
        let rem = STREAM_RECV_BUDGET.saturating_sub(queued);
        (rem / 1200).min(MIERU_UDP_MAX_CWND) as u16
    }
}

struct InflightSegment {
    session_id: u32,
    seq: u32,
    payload: Bytes,
    low_entropy: bool,
    sent_at: Instant,
    rto: Duration,
    retries: u8,
}

struct UdpSendWindow {
    cwnd: usize,
    peer_window: usize,
    total_inflight: usize,
    by_session: HashMap<u32, BTreeMap<u32, InflightSegment>>,
}

impl UdpSendWindow {
    fn new() -> Self {
        Self {
            cwnd: MIERU_UDP_INIT_CWND,
            peer_window: MIERU_UDP_MAX_CWND,
            total_inflight: 0,
            by_session: HashMap::new(),
        }
    }

    #[inline]
    fn effective_window(&self) -> usize {
        self.cwnd
            .clamp(MIERU_UDP_MIN_CWND, MIERU_UDP_MAX_CWND)
            .min(self.peer_window)
            .min(MIERU_UDP_MAX_INFLIGHT)
    }

    #[inline]
    fn can_send(&self) -> bool {
        self.total_inflight < self.effective_window()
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
        if let Some(map) = self.by_session.remove(&sid) {
            let n = map.len();
            self.total_inflight = self.total_inflight.saturating_sub(n);
            return n > 0;
        }
        false
    }

    fn clear_all(&mut self) {
        self.by_session.clear();
        self.total_inflight = 0;
    }

    fn on_ack(&mut self, sid: u32, unack_seq: u32, advertised_win: u16) -> bool {
        let prev_can_send = self.can_send();
        self.peer_window = usize::from(advertised_win);

        let mut acked = 0usize;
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
            if map.is_empty() {
                self.by_session.remove(&sid);
            }
        }
        self.total_inflight = self.total_inflight.saturating_sub(acked);
        if acked > 0 {
            self.cwnd = (self.cwnd + acked).clamp(MIERU_UDP_MIN_CWND, MIERU_UDP_MAX_CWND);
        }
        acked > 0 || (!prev_can_send && self.can_send())
    }

    fn next_rto_instant(&self) -> Option<Instant> {
        self.by_session
            .values()
            .flat_map(|m| m.values())
            .map(|seg| seg.sent_at + seg.rto)
            .min()
    }

    #[allow(clippy::type_complexity)]
    fn collect_expired_for_retransmit(
        &mut self,
        now: Instant,
    ) -> (Vec<(u32, u32, Bytes, bool)>, Vec<u32>) {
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
                        retransmits.push((
                            seg.session_id,
                            seg.seq,
                            seg.payload.clone(),
                            seg.low_entropy,
                        ));
                    }
                }
            }
        }

        if saw_timeout {
            // Multiplicative congestion backoff (`cwnd * 0.7`, clamped to `[16, 4096]`, matching)
            self.cwnd =
                ((self.cwnd as f64 * 0.7) as usize).clamp(MIERU_UDP_MIN_CWND, MIERU_UDP_MAX_CWND);
        }

        if !dead_sids.is_empty() {
            for &dead_sid in &dead_sids {
                self.remove_session(dead_sid);
            }
            retransmits.retain(|(sid, _, _, _)| !dead_sids.contains(sid));
        }

        (retransmits, dead_sids)
    }
}

/// Server-side v3 native Mieru UDP peer session state (, dispatch table).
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
    stream_ev_tx: mpsc::Sender<StreamWriteEvent>,
    client_low_entropy: Arc<AtomicBool>,
    last_active_secs: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
    cancel: CancellationToken,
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
        let (stream_ev_tx, mut stream_ev_rx) =
            mpsc::channel::<StreamWriteEvent>(MIERU_WRITE_CHANNEL_CAP);
        let client_low_entropy = Arc::new(AtomicBool::new(false));
        let last_active_secs = Arc::new(AtomicU64::new(now_unix_secs()));
        let closed = Arc::new(AtomicBool::new(false));
        let cancel = match &user_cancel {
            Some(tok) => tok.child_token(),
            None => CancellationToken::new(),
        };
        let writer_exited = Arc::new(AtomicBool::new(false));
        let cipher_swap = Arc::new(ArcSwap::from(cipher));

        let sessions_w = Arc::clone(&sessions);
        let send_win_w = Arc::clone(&send_window);
        let win_notify_w = Arc::clone(&window_notify);
        let cipher_w = Arc::clone(&cipher_swap);
        let pattern_w = pattern.clone();
        let socket_w = Arc::clone(&socket);
        let low_ent_w = Arc::clone(&client_low_entropy);
        let active_w = Arc::clone(&last_active_secs);
        let username_w = username.clone();
        let cancel_w = cancel.clone();
        let closed_w = Arc::clone(&closed);
        let exited_w = Arc::clone(&writer_exited);
        let rto_base = initial_rto.max(Duration::from_millis(10));

        let writer_handle = tokio::spawn(async move {
            loop {
                if cancel_w.is_cancelled() {
                    break;
                }

                let (retransmits, dead_sids, next_deadline, can_send_now) = {
                    let now_inst = Instant::now();
                    let mut win = send_win_w.lock();
                    let (rtx, dead) = win.collect_expired_for_retransmit(now_inst);
                    let deadline = win.next_rto_instant();
                    let can_send = win.can_send();
                    (rtx, dead, deadline, can_send)
                };

                if !dead_sids.is_empty() {
                    let mut guard = sessions_w.lock();
                    for dead_sid in dead_sids {
                        if let Some(slot) = guard.remove(&dead_sid) {
                            slot.handle.mark_remote_closed();
                        }
                    }
                }

                if !retransmits.is_empty() {
                    let cipher_cur = cipher_w.load_full();
                    for (sid, seq, payload, low_ent) in retransmits {
                        let slot_ack = sessions_w
                            .lock()
                            .get(&sid)
                            .map(|s| (s.next_expected_rx_seq, s.advertised_window()));
                        let Some((unack_seq, win_sz)) = slot_ack else {
                            send_win_w.lock().remove_session(sid);
                            continue;
                        };
                        let meta = SegmentMetadata::new_data(
                            ProtocolType::DataServerToClient,
                            sid,
                            seq,
                            unack_seq,
                            win_sz,
                            now_unix_secs(),
                        );
                        let mut pkt_nonce = generate_tagged_nonce(
                            Some(username_w.as_bytes()),
                            pattern_w.as_deref(),
                        );
                        if let Ok(dgram) = seal_stream_segment(
                            &cipher_cur,
                            &mut pkt_nonce,
                            true,
                            meta,
                            &payload,
                            pattern_w.as_deref(),
                            low_ent,
                        ) {
                            let _ = socket_w.send_to(&dgram, peer_addr).await;
                        }
                    }
                    continue;
                }

                let rto_sleep = async {
                    match next_deadline {
                        Some(dl) => {
                            tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await
                        }
                        None => std::future::pending::<()>().await,
                    }
                };

                if can_send_now {
                    tokio::select! {
                        _ = cancel_w.cancelled() => break,
                        _ = rto_sleep => continue,
                        maybe_ev = stream_ev_rx.recv() => {
                            let Some(ev) = maybe_ev else {
                                break;
                            };
                            active_w.store(now_unix_secs(), Ordering::Relaxed);
                            match ev {
                                StreamWriteEvent::Data {
                                    session_id,
                                    payload,
                                } => {
                                    let slot_info = sessions_w.lock().get(&session_id).and_then(|s| {
                                        (!s.local_write_closed).then(|| {
                                            (
                                                s.tx_seq.fetch_add(1, Ordering::Relaxed),
                                                s.next_expected_rx_seq,
                                                s.advertised_window(),
                                            )
                                        })
                                    });
                                    if let Some((seq, unack_seq, win_sz)) = slot_info {
                                        let low_ent = low_ent_w.load(Ordering::Acquire);
                                        send_win_w.lock().record_sent(InflightSegment {
                                            session_id,
                                            seq,
                                            payload: payload.clone(),
                                            low_entropy: low_ent,
                                            sent_at: Instant::now(),
                                            rto: rto_base,
                                            retries: 0,
                                        });
                                        let meta = SegmentMetadata::new_data(
                                            ProtocolType::DataServerToClient,
                                            session_id,
                                            seq,
                                            unack_seq,
                                            win_sz,
                                            now_unix_secs(),
                                        );
                                        let mut pkt_nonce = generate_tagged_nonce(
                                            Some(username_w.as_bytes()),
                                            pattern_w.as_deref(),
                                        );
                                        let cipher_cur = cipher_w.load_full();
                                        if let Ok(dgram) = seal_stream_segment(
                                            &cipher_cur,
                                            &mut pkt_nonce,
                                            true,
                                            meta,
                                            &payload,
                                            pattern_w.as_deref(),
                                            low_ent,
                                        ) {
                                            let _ = socket_w.send_to(&dgram, peer_addr).await;
                                        }
                                    }
                                }
                                StreamWriteEvent::HalfClose { session_id } => {
                                    let ctrl_opt = {
                                        let mut guard = sessions_w.lock();
                                        if let Some(slot) = guard.get_mut(&session_id)
                                            && !slot.local_write_closed
                                        {
                                            slot.local_write_closed = true;
                                            let seq = slot.tx_seq.fetch_add(1, Ordering::Relaxed);
                                            let peer_closed = slot.peer_closed;
                                            let proto = if peer_closed {
                                                ProtocolType::CloseSessionResponse
                                            } else {
                                                ProtocolType::CloseSessionRequest
                                            };
                                            if peer_closed {
                                                guard.remove(&session_id);
                                            }
                                            Some((proto, seq, peer_closed))
                                        } else {
                                            None
                                        }
                                    };
                                    if let Some((proto, seq, remove_win)) = ctrl_opt {
                                        if remove_win {
                                            send_win_w.lock().remove_session(session_id);
                                        }
                                        let meta = SegmentMetadata::new_session_ctrl(
                                            proto,
                                            session_id,
                                            seq,
                                            now_unix_secs(),
                                        );
                                        let mut pkt_nonce = generate_tagged_nonce(
                                            Some(username_w.as_bytes()),
                                            pattern_w.as_deref(),
                                        );
                                        let cipher_cur = cipher_w.load_full();
                                        if let Ok(dgram) = seal_stream_segment(
                                            &cipher_cur,
                                            &mut pkt_nonce,
                                            true,
                                            meta,
                                            &[],
                                            pattern_w.as_deref(),
                                            false,
                                        ) {
                                            let _ = socket_w.send_to(&dgram, peer_addr).await;
                                        }
                                    }
                                }
                                StreamWriteEvent::Close { session_id } => {
                                    let removed = sessions_w.lock().remove(&session_id);
                                    send_win_w.lock().remove_session(session_id);
                                    if let Some(slot) = removed
                                        && !slot.local_write_closed
                                    {
                                        let seq = slot.tx_seq.fetch_add(1, Ordering::Relaxed);
                                        let proto = if slot.peer_closed {
                                            ProtocolType::CloseSessionResponse
                                        } else {
                                            ProtocolType::CloseSessionRequest
                                        };
                                        let meta = SegmentMetadata::new_session_ctrl(
                                            proto,
                                            session_id,
                                            seq,
                                            now_unix_secs(),
                                        );
                                        let mut pkt_nonce = generate_tagged_nonce(
                                            Some(username_w.as_bytes()),
                                            pattern_w.as_deref(),
                                        );
                                        let cipher_cur = cipher_w.load_full();
                                        if let Ok(dgram) = seal_stream_segment(
                                            &cipher_cur,
                                            &mut pkt_nonce,
                                            true,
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
                        }
                    }
                } else {
                    let notified = win_notify_w.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if send_win_w.lock().can_send() {
                        continue;
                    }
                    tokio::select! {
                        _ = cancel_w.cancelled() => break,
                        _ = rto_sleep => continue,
                        _ = notified => continue,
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
            exited_w.store(true, Ordering::Release);
        });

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
            stream_ev_tx,
            client_low_entropy,
            last_active_secs,
            closed,
            cancel,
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
        self.send_window.lock().peer_window
    }

    #[inline]
    pub fn inflight_count(&self) -> usize {
        self.send_window.lock().total_inflight
    }

    #[inline]
    pub fn is_writer_exited(&self) -> bool {
        self.writer_exited.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_shutdown(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Explicitly cancels background tasks, drains all logical sub-sessions, and marks streams closed (`M5`).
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
        let should_wake = self
            .send_window
            .lock()
            .on_ack(sid, unack_seq, window_size);
        if should_wake {
            self.window_notify.notify_waiters();
            self.window_notify.notify_one();
        }
    }

    async fn send_ctrl_datagram(&self, meta: SegmentMetadata) {
        let mut pkt_nonce =
            generate_tagged_nonce(Some(self.username.as_bytes()), self.pattern.as_deref());
        let cipher_cur = self.cipher.load_full();
        if let Ok(dgram) = seal_stream_segment(
            &cipher_cur,
            &mut pkt_nonce,
            true,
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
        let max_frag = self
            .pattern
            .as_deref()
            .map(TrafficPattern::max_data_fragment)
            .unwrap_or(1200)
            .min(1200);

        match seg.meta.protocol {
            ProtocolType::OpenSessionRequest => {
                if sid == 0 {
                    return;
                }
                let tx_seq = Arc::new(AtomicU32::new(0));
                let (logical_stream, handle) =
                    MieruLogicalStream::pair(sid, max_frag, self.stream_ev_tx.clone());

                let (is_new, resp_seq) = {
                    let mut guard = self.sessions.lock();
                    if guard.contains_key(&sid) {
                        // Retransmitted OpenSessionRequest: re-send OpenSessionResponse idempotently!
                        (false, 0)
                    } else {
                        let seq0 = tx_seq.fetch_add(1, Ordering::Relaxed);
                        guard.insert(
                            sid,
                            UdpLogicalSlot {
                                handle: handle.clone(),
                                tx_seq,
                                next_expected_rx_seq: seg.meta.seq.wrapping_add(1),
                                reorder_buf: BTreeMap::new(),
                                open_waiter: None,
                                local_write_closed: false,
                                peer_closed: false,
                            },
                        );
                        (true, seq0)
                    }
                };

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
                    tokio::spawn(async move {
                        let accept_res = tokio::select! {
                            _ = cancel_sub.cancelled() => return,
                            res = accept_mieru_session_stream(logical_stream, meta) => res,
                        };
                        if let Ok(outcome) = accept_res {
                            tokio::select! {
                                _ = cancel_sub.cancelled() => {}
                                _ = outcomes_clone.send(outcome) => {}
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

                let ack_state = {
                    let mut guard = self.sessions.lock();
                    if let Some(slot) = guard.get_mut(&sid) {
                        if !slot.peer_closed && !seg.payload.is_empty() {
                            slot.feed_ordered(seg.meta.seq, seg.payload);
                        }
                        Some((slot.next_expected_rx_seq, slot.advertised_window()))
                    } else {
                        None
                    }
                };
                if let Some((cum_ack, win_sz)) = ack_state {
                    // Send cumulative AckServerToClient so reliable Mieru UDP peers advance send window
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
            }
            ProtocolType::AckClientToServer => {
                self.on_peer_ack(sid, seg.meta.unack_seq, seg.meta.window_size);
            }
            ProtocolType::CloseSessionRequest => {
                let (resp_seq_opt, removed_both) = {
                    let mut guard = self.sessions.lock();
                    if let Some(slot) = guard.get_mut(&sid) {
                        slot.handle.mark_remote_closed();
                        slot.peer_closed = true;
                        if slot.local_write_closed {
                            let seq = slot.tx_seq.fetch_add(1, Ordering::Relaxed);
                            guard.remove(&sid);
                            (Some(seq), true)
                        } else {
                            (None, false)
                        }
                    } else {
                        (Some(0), false)
                    }
                };
                if removed_both && self.send_window.lock().remove_session(sid) {
                    self.window_notify.notify_waiters();
                    self.window_notify.notify_one();
                }
                if let Some(seq) = resp_seq_opt {
                    let resp = SegmentMetadata::new_session_ctrl(
                        ProtocolType::CloseSessionResponse,
                        sid,
                        seq,
                        now_unix_secs(),
                    );
                    self.send_ctrl_datagram(resp).await;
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

/// Client-side v3 native Mieru UDP multiplexed underlay.
pub struct MieruClientUdpUnderlay {
    socket: Arc<UdpSocket>,
    server_addr: SocketAddr,
    username: String,
    cipher: Arc<AeadCipher>,
    pattern: Option<Arc<TrafficPattern>>,
    next_session_id: AtomicU32,
    sessions: Arc<Mutex<HashMap<u32, UdpLogicalSlot>>>,
    stream_ev_tx: mpsc::Sender<StreamWriteEvent>,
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
        let sessions: Arc<Mutex<HashMap<u32, UdpLogicalSlot>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (stream_ev_tx, mut stream_ev_rx) =
            mpsc::channel::<StreamWriteEvent>(MIERU_WRITE_CHANNEL_CAP);
        let closed = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();
        let max_fragment = pattern
            .as_deref()
            .map(TrafficPattern::max_data_fragment)
            .unwrap_or(MAX_MIERU_PDU)
            .min(1200);

        // Writer loop
        let writer_task = {
            let sessions_w = Arc::clone(&sessions);
            let socket_w = Arc::clone(&socket);
            let cipher_w = Arc::clone(&cipher);
            let pattern_w = pattern.clone();
            let username_w = username.clone();
            let cancel_w = cancel.clone();
            let use_low_ent = pattern_w
                .as_deref()
                .map(|p| p.low_entropy_mode != LowEntropyMode::Off)
                .unwrap_or(false);

            tokio::spawn(async move {
                loop {
                    let ev = tokio::select! {
                        _ = cancel_w.cancelled() => break,
                        maybe_ev = stream_ev_rx.recv() => match maybe_ev {
                            Some(ev) => ev,
                            None => break,
                        },
                    };
                    match ev {
                        StreamWriteEvent::Data {
                            session_id,
                            payload,
                        } => {
                            let slot_info = sessions_w.lock().get(&session_id).and_then(|s| {
                                (!s.local_write_closed).then(|| {
                                    (
                                        s.tx_seq.fetch_add(1, Ordering::Relaxed),
                                        s.next_expected_rx_seq,
                                        s.advertised_window(),
                                    )
                                })
                            });
                            if let Some((seq, unack_seq, win_sz)) = slot_info {
                                let meta = SegmentMetadata::new_data(
                                    ProtocolType::DataClientToServer,
                                    session_id,
                                    seq,
                                    unack_seq,
                                    win_sz,
                                    now_unix_secs(),
                                );
                                let mut pkt_nonce = generate_tagged_nonce(
                                    Some(username_w.as_bytes()),
                                    pattern_w.as_deref(),
                                );
                                if let Ok(dgram) = seal_stream_segment(
                                    &cipher_w,
                                    &mut pkt_nonce,
                                    true,
                                    meta,
                                    &payload,
                                    pattern_w.as_deref(),
                                    use_low_ent,
                                ) {
                                    let _ = socket_w.send_to(&dgram, server_addr).await;
                                }
                            }
                        }
                        StreamWriteEvent::HalfClose { session_id } => {
                            let ctrl_opt = {
                                let mut guard = sessions_w.lock();
                                if let Some(slot) = guard.get_mut(&session_id)
                                    && !slot.local_write_closed
                                {
                                    slot.local_write_closed = true;
                                    let seq = slot.tx_seq.fetch_add(1, Ordering::Relaxed);
                                    let proto = if slot.peer_closed {
                                        ProtocolType::CloseSessionResponse
                                    } else {
                                        ProtocolType::CloseSessionRequest
                                    };
                                    if slot.peer_closed {
                                        guard.remove(&session_id);
                                    }
                                    Some((proto, seq))
                                } else {
                                    None
                                }
                            };
                            if let Some((proto, seq)) = ctrl_opt {
                                let meta = SegmentMetadata::new_session_ctrl(
                                    proto,
                                    session_id,
                                    seq,
                                    now_unix_secs(),
                                );
                                let mut pkt_nonce = generate_tagged_nonce(
                                    Some(username_w.as_bytes()),
                                    pattern_w.as_deref(),
                                );
                                if let Ok(dgram) = seal_stream_segment(
                                    &cipher_w,
                                    &mut pkt_nonce,
                                    true,
                                    meta,
                                    &[],
                                    pattern_w.as_deref(),
                                    false,
                                ) {
                                    let _ = socket_w.send_to(&dgram, server_addr).await;
                                }
                            }
                        }
                        StreamWriteEvent::Close { session_id } => {
                            let removed = sessions_w.lock().remove(&session_id);
                            if let Some(slot) = removed
                                && !slot.local_write_closed
                            {
                                let seq = slot.tx_seq.fetch_add(1, Ordering::Relaxed);
                                let proto = if slot.peer_closed {
                                    ProtocolType::CloseSessionResponse
                                } else {
                                    ProtocolType::CloseSessionRequest
                                };
                                let meta = SegmentMetadata::new_session_ctrl(
                                    proto,
                                    session_id,
                                    seq,
                                    now_unix_secs(),
                                );
                                let mut pkt_nonce = generate_tagged_nonce(
                                    Some(username_w.as_bytes()),
                                    pattern_w.as_deref(),
                                );
                                if let Ok(dgram) = seal_stream_segment(
                                    &cipher_w,
                                    &mut pkt_nonce,
                                    true,
                                    meta,
                                    &[],
                                    pattern_w.as_deref(),
                                    false,
                                ) {
                                    let _ = socket_w.send_to(&dgram, server_addr).await;
                                }
                            }
                        }
                    }
                }
            })
        };

        // Receiver loop
        let socket_r = Arc::clone(&socket);
        let cipher_r = Arc::clone(&cipher);
        let sessions_r = Arc::clone(&sessions);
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
                let Ok(seg) =
                    crate::protocol::mieru::udp::decode_udp_datagram(&cipher_r, &buf[..n])
                else {
                    continue;
                };
                let sid = seg.meta.session_id;
                match seg.meta.protocol {
                    ProtocolType::OpenSessionResponse => {
                        let waiter = {
                            let mut guard = sessions_r.lock();
                            guard.get_mut(&sid).and_then(|slot| {
                                slot.next_expected_rx_seq = seg.meta.seq.wrapping_add(1);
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
                        let ack_state = {
                            let mut guard = sessions_r.lock();
                            if let Some(slot) = guard.get_mut(&sid) {
                                if !slot.peer_closed && !seg.payload.is_empty() {
                                    slot.feed_ordered(seg.meta.seq, seg.payload);
                                }
                                Some((slot.next_expected_rx_seq, slot.advertised_window()))
                            } else {
                                None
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
                            if let Ok(dgram) = seal_stream_segment(
                                &cipher_r,
                                &mut pkt_nonce,
                                true,
                                ack,
                                &[],
                                pattern_r.as_deref(),
                                false,
                            ) {
                                let _ = socket_r.send_to(&dgram, server_addr).await;
                            }
                        }
                    }
                    ProtocolType::CloseSessionRequest => {
                        let resp_seq_opt = {
                            let mut guard = sessions_r.lock();
                            if let Some(slot) = guard.get_mut(&sid) {
                                slot.handle.mark_remote_closed();
                                slot.peer_closed = true;
                                if slot.local_write_closed {
                                    let seq = slot.tx_seq.fetch_add(1, Ordering::Relaxed);
                                    guard.remove(&sid);
                                    Some(seq)
                                } else {
                                    None
                                }
                            } else {
                                Some(0)
                            }
                        };
                        if let Some(seq) = resp_seq_opt {
                            let resp = SegmentMetadata::new_session_ctrl(
                                ProtocolType::CloseSessionResponse,
                                sid,
                                seq,
                                now_unix_secs(),
                            );
                            let mut pkt_nonce = generate_tagged_nonce(
                                Some(username_r.as_bytes()),
                                pattern_r.as_deref(),
                            );
                            if let Ok(dgram) = seal_stream_segment(
                                &cipher_r,
                                &mut pkt_nonce,
                                true,
                                resp,
                                &[],
                                pattern_r.as_deref(),
                                false,
                            ) {
                                let _ = socket_r.send_to(&dgram, server_addr).await;
                            }
                        }
                    }
                    ProtocolType::CloseSessionResponse => {
                        if let Some(slot) = sessions_r.lock().remove(&sid) {
                            slot.handle.mark_remote_closed();
                        }
                    }
                    _ => {}
                }
            }
            closed_r.store(true, Ordering::Release);
            let remaining: HashMap<u32, UdpLogicalSlot> = std::mem::take(&mut *sessions_r.lock());
            for (_, slot) in remaining {
                slot.handle.mark_closed();
            }
        });

        Arc::new(Self {
            socket,
            server_addr,
            username,
            cipher,
            pattern,
            next_session_id: AtomicU32::new(1),
            sessions,
            stream_ev_tx,
            closed,
            cancel,
            max_fragment,
            _writer_task: writer_task,
            _recv_task: recv_task,
        })
    }

    pub fn is_healthy(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && self.sessions.lock().len() < 256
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
        let (stream, handle) =
            MieruLogicalStream::pair(sid, self.max_fragment, self.stream_ev_tx.clone());
        let (open_tx, mut open_rx) = oneshot::channel();

        let open_seq = tx_seq.fetch_add(1, Ordering::Relaxed);
        self.sessions.lock().insert(
            sid,
            UdpLogicalSlot {
                handle,
                tx_seq,
                next_expected_rx_seq: 0,
                reorder_buf: BTreeMap::new(),
                open_waiter: Some(open_tx),
                local_write_closed: false,
                peer_closed: false,
            },
        );

        let open_meta = SegmentMetadata::new_session_ctrl(
            ProtocolType::OpenSessionRequest,
            sid,
            open_seq,
            now_unix_secs(),
        );

        // Retransmit OpenSessionRequest up to 3 times (RTO 400ms) over UDP in case of packet loss
        for attempt in 0..3 {
            let mut pkt_nonce = generate_tagged_nonce(
                Some(self.username.as_bytes()),
                self.pattern.as_deref(),
            );
            let dgram = seal_stream_segment(
                &self.cipher,
                &mut pkt_nonce,
                true,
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
    }
}
