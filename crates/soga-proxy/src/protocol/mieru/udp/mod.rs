pub mod session;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use bytes::Bytes;
use dashmap::DashMap;
use smallvec::SmallVec;
use soga_crypto::aead::{AEAD_TAG_LEN, increment_nonce_be};
use soga_crypto::{AeadCipher, TimedExactReplayFilter};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::buffer::PooledBuf;
use crate::candidates::{
    BanTracker, InflightIpMap, InflightLeaderState, InflightRole, TRIAL_CANCEL_POLL_STRIDE,
    acquire_udp_trial_permit_within_deadline, is_uid_excluded, recv_inflight_leader_state,
};
use crate::ip_cache::IpUserCache;
use crate::protocol::mieru::entropy::TrafficPattern;
use crate::protocol::mieru::inbound::MieruUserSnapshot;
use crate::protocol::mieru::secret::{MIERU_NONCE_LEN, MieruUserEntry};
use crate::protocol::mieru::segment::{
    DecodedSegment, MIERU_HEADER_WIRE_LEN, MIERU_MIN_PACKET_LEN, ProtocolType, SegmentMetadata,
    open_segment_payload,
};
use crate::protocol::mieru::tcp::now_unix_secs;
use crate::{InboundOutcome, UserManager, canonical_ip};

pub use session::{
    MAX_UDP_SESSIONS_PER_CLIENT, MIERU_UDP_IDLE_TIMEOUT_SECS, MIERU_UDP_INIT_CWND,
    MIERU_UDP_MAX_CWND, MIERU_UDP_MAX_INFLIGHT, MIERU_UDP_MIN_CWND, MieruClientUdpUnderlay,
    MieruServerUdpSession,
};

/// Authenticates and decodes a single standalone Mieru v3 UDP datagram (`>= 72` bytes).
pub fn decode_udp_datagram(cipher: &AeadCipher, packet: &[u8]) -> Result<DecodedSegment> {
    decode_udp_datagram_at(cipher, packet, now_unix_secs())
}

fn decode_udp_datagram_at(
    cipher: &AeadCipher,
    packet: &[u8],
    now_secs: u64,
) -> Result<DecodedSegment> {
    if packet.len() < MIERU_MIN_PACKET_LEN {
        bail!("invalid mieru packet length");
    }

    let mut nonce = [0u8; MIERU_NONCE_LEN];
    nonce.copy_from_slice(&packet[..MIERU_NONCE_LEN]);

    let mut enc_hdr = [0u8; MIERU_HEADER_WIRE_LEN];
    enc_hdr.copy_from_slice(&packet[MIERU_NONCE_LEN..MIERU_MIN_PACKET_LEN]);

    let hdr_nonce = nonce;
    increment_nonce_be(&mut nonce);

    let plain_hdr = cipher.open_in_place(&hdr_nonce, &[], &mut enc_hdr)?;
    let meta = SegmentMetadata::unmarshal_at(plain_hdr, now_secs)?;

    let prefix_len = if meta.protocol.is_data_or_ack() {
        usize::from(meta.prefix_padding_len)
    } else {
        0
    };
    let suffix_len = usize::from(meta.suffix_padding_len);
    let enc_payload_len = if meta.payload_len == 0 {
        0
    } else {
        usize::from(meta.payload_len) + AEAD_TAG_LEN
    };

    let rem_len = packet.len() - MIERU_MIN_PACKET_LEN;
    if rem_len != prefix_len + enc_payload_len + suffix_len {
        bail!("invalid mieru packet length");
    }

    let payload = if enc_payload_len > 0 {
        let start = MIERU_MIN_PACKET_LEN + prefix_len;
        let end = start + enc_payload_len;
        open_segment_payload(cipher, &nonce, &meta, &packet[start..end])?
    } else {
        Bytes::new()
    };

    Ok(DecodedSegment { meta, payload })
}

#[inline]
fn try_udp_user_entry(
    entry: &Arc<MieruUserEntry>,
    force_user_hint: bool,
    packet: &[u8],
    now_secs: u64,
) -> Option<(Arc<AeadCipher>, DecodedSegment)> {
    let nonce = &packet[..MIERU_NONCE_LEN];
    if force_user_hint && !entry.matches_nonce_tag(nonce) {
        return None;
    }
    let ciphers = entry.ciphers_for_time(now_secs as i64).ok()?;
    for cipher in ciphers {
        if let Ok(seg) = decode_udp_datagram_at(&cipher, packet, now_secs) {
            return Some((cipher, seg));
        }
    }
    None
}

/// 8-stage Mieru v3 UDP datagram authenticator:
/// 1. `BanTracker` pre-handshake IP ban check,
/// 2. Read-only `TimedExactReplayFilter` anti-pollution precheck,
/// 3. `IpUserCache::get_hints` 64-UID MRU `O(1)` lookup in `snap.by_uid`,
/// 4. `InflightIpMap` same-IP Singleflight Leader/Follower election,
/// 5. No-Timer `acquire_udp_trial_permit_within_deadline()` check,
/// 6. `tokio::task::spawn_blocking` worker scan prioritizing 4-byte SHA-256 user hint tag matches.
#[allow(clippy::too_many_arguments)]
pub async fn authenticate_udp_datagram(
    snap: &Arc<MieruUserSnapshot>,
    client_ip: IpAddr,
    force_user_hint: bool,
    replay_filter: &TimedExactReplayFilter,
    ip_cache: &IpUserCache,
    ban_tracker: &Arc<BanTracker>,
    inflight: &InflightIpMap,
    packet: &[u8],
) -> Result<(Arc<MieruUserEntry>, Arc<AeadCipher>, DecodedSegment)> {
    if packet.len() < MIERU_MIN_PACKET_LEN {
        bail!("invalid mieru packet length");
    }
    let client_ip = canonical_ip(client_ip);
    if ban_tracker.is_banned(client_ip) {
        bail!("mieru udp client ip banned");
    }

    let now_secs = now_unix_secs();

    // Stage 3: Pre-auth read-only replay probe over nonce[0..16]
    if replay_filter.check_readonly(&packet[..16], now_secs) {
        bail!("mieru udp packet nonce replayed");
    }

    // Stage 4: O(1) IpUserCache 64-UID MRU fast path (`snap.by_uid`)
    let mut excluded_uids: SmallVec<[u32; 8]> = SmallVec::new();
    for hint_uid in ip_cache.get_hints(client_ip) {
        if is_uid_excluded(hint_uid, &excluded_uids) {
            continue;
        }
        if let Some(entry) = snap.by_uid.get(&hint_uid) {
            if let Some((cipher, seg)) =
                try_udp_user_entry(entry, force_user_hint, packet, now_secs)
            {
                if !replay_filter.check_and_insert(&packet[..16], now_secs) {
                    bail!("mieru udp packet nonce replayed");
                }
                ip_cache.record(client_ip, hint_uid);
                ban_tracker.clear(client_ip);
                return Ok((Arc::clone(entry), cipher, seg));
            }
            excluded_uids.push(hint_uid);
        }
    }

    // Stage 5: Same-IP Singleflight
    let mut leader_guard = match inflight.acquire_or_subscribe(client_ip) {
        InflightRole::Leader(guard) => Some(guard),
        InflightRole::Follower(mut rx) => match recv_inflight_leader_state(&mut rx).await {
            InflightLeaderState::Exhausted => bail!("mieru udp decrypt failed: no matching user"),
            InflightLeaderState::Matched(leader_uid) => {
                if !is_uid_excluded(leader_uid, &excluded_uids)
                    && let Some(entry) = snap.by_uid.get(&leader_uid)
                {
                    if let Some((cipher, seg)) =
                        try_udp_user_entry(entry, force_user_hint, packet, now_secs)
                    {
                        if !replay_filter.check_and_insert(&packet[..16], now_secs) {
                            bail!("mieru udp packet nonce replayed");
                        }
                        ip_cache.record(client_ip, leader_uid);
                        ban_tracker.clear(client_ip);
                        return Ok((Arc::clone(entry), cipher, seg));
                    }
                    excluded_uids.push(leader_uid);
                }
                None
            }
            InflightLeaderState::Aborted | InflightLeaderState::Pending => None,
        },
    };

    if snap.entries.is_empty() {
        if let Some(guard) = leader_guard.take() {
            guard.finish_exhausted();
        }
        bail!("mieru udp decrypt failed: no matching user");
    }

    // Stage 6 & 7: Dedicated UDP trial semaphore acquisition within `5s` deadline
    let Some(permit) = acquire_udp_trial_permit_within_deadline().await else {
        if let Some(guard) = leader_guard.take() {
            guard.finish_aborted();
        }
        bail!("mieru udp trial decryption queue timeout");
    };

    if ban_tracker.is_banned(client_ip) {
        drop(permit);
        if let Some(guard) = leader_guard.take() {
            guard.finish_aborted();
        }
        bail!("mieru udp client ip banned");
    }

    // Stage 8: Offload full-table scan onto `tokio::task::spawn_blocking`
    let (cancel_probe_tx, _cancel_anchor_rx) = oneshot::channel::<()>();
    let snap_worker = Arc::clone(snap);
    let ban_worker = Arc::clone(ban_tracker);
    let pkt_bytes = Bytes::copy_from_slice(packet);

    enum UdpScanOutcome {
        Matched(Arc<MieruUserEntry>, Arc<AeadCipher>, DecodedSegment),
        UserHintRequired,
        NoMatch,
        Cancelled,
    }

    let join_res = tokio::task::spawn_blocking(move || {
        let mut failed_trials = 0usize;
        let mut saw_any_tag_match = false;
        let nonce = &pkt_bytes[..MIERU_NONCE_LEN];

        // Pass 1: 4-byte SHA-256 user hint tag matches
        for entry in &snap_worker.entries {
            let uid = entry.user.id;
            if is_uid_excluded(uid, &excluded_uids) || !entry.matches_nonce_tag(nonce) {
                continue;
            }
            saw_any_tag_match = true;
            if failed_trials != 0
                && failed_trials % TRIAL_CANCEL_POLL_STRIDE == 0
                && (cancel_probe_tx.is_closed() || ban_worker.is_banned(client_ip))
            {
                return UdpScanOutcome::Cancelled;
            }
            if let Some((cipher, seg)) = try_udp_user_entry(entry, false, &pkt_bytes, now_secs) {
                return UdpScanOutcome::Matched(Arc::clone(entry), cipher, seg);
            }
            failed_trials += 1;
        }

        if force_user_hint {
            return if saw_any_tag_match {
                UdpScanOutcome::NoMatch
            } else {
                UdpScanOutcome::UserHintRequired
            };
        }

        // Pass 2: Untagged fallback scan
        for entry in &snap_worker.entries {
            let uid = entry.user.id;
            if is_uid_excluded(uid, &excluded_uids) || entry.matches_nonce_tag(nonce) {
                continue;
            }
            if failed_trials != 0
                && failed_trials % TRIAL_CANCEL_POLL_STRIDE == 0
                && (cancel_probe_tx.is_closed() || ban_worker.is_banned(client_ip))
            {
                return UdpScanOutcome::Cancelled;
            }
            if let Some((cipher, seg)) = try_udp_user_entry(entry, false, &pkt_bytes, now_secs) {
                return UdpScanOutcome::Matched(Arc::clone(entry), cipher, seg);
            }
            failed_trials += 1;
        }

        UdpScanOutcome::NoMatch
    })
    .await;

    drop(permit);

    match join_res {
        Ok(UdpScanOutcome::Matched(entry, cipher, seg)) => {
            let uid = entry.user.id;
            if let Some(guard) = leader_guard.take() {
                guard.finish_matched(uid);
            }
            if !replay_filter.check_and_insert(&packet[..16], now_secs) {
                bail!("mieru udp packet nonce replayed");
            }
            ip_cache.record(client_ip, uid);
            ban_tracker.clear(client_ip);
            Ok((entry, cipher, seg))
        }
        Ok(UdpScanOutcome::UserHintRequired) => {
            if let Some(guard) = leader_guard.take() {
                guard.finish_exhausted();
            }
            bail!("user hint required but not present")
        }
        Ok(UdpScanOutcome::NoMatch) => {
            if let Some(guard) = leader_guard.take() {
                guard.finish_exhausted();
            }
            bail!("mieru udp decrypt failed: no matching user")
        }
        Ok(UdpScanOutcome::Cancelled) | Err(_) => {
            if let Some(guard) = leader_guard.take() {
                guard.finish_aborted();
            }
            bail!("mieru udp trial decryption cancelled")
        }
    }
}

struct PendingPeerSlotGuard {
    peer_addr: SocketAddr,
    pending_peers: Arc<DashMap<SocketAddr, mpsc::Sender<Bytes>>>,
}

impl Drop for PendingPeerSlotGuard {
    fn drop(&mut self) {
        self.pending_peers.remove(&self.peer_addr);
    }
}

struct UdpListenerCleanupGuard {
    gc_task: tokio::task::JoinHandle<()>,
    peer_sessions: Arc<DashMap<SocketAddr, Arc<MieruServerUdpSession>>>,
}

impl Drop for UdpListenerCleanupGuard {
    fn drop(&mut self) {
        self.gc_task.abort();
        for entry in self.peer_sessions.iter() {
            entry.value().shutdown();
        }
        self.peer_sessions.clear();
    }
}

/// Spawns a server-side v3 native Mieru UDP socket loop.
#[allow(clippy::too_many_arguments)]
pub fn spawn_mieru_udp_listener(
    socket: Arc<UdpSocket>,
    users: Arc<ArcSwap<MieruUserSnapshot>>,
    force_user_hint: bool,
    pattern: Option<Arc<TrafficPattern>>,
    replay_filter: Arc<TimedExactReplayFilter>,
    ip_cache: Arc<IpUserCache>,
    ban_tracker: Arc<BanTracker>,
    inflight: InflightIpMap,
    outcomes_tx: mpsc::Sender<InboundOutcome>,
) -> tokio::task::JoinHandle<()> {
    let peer_sessions = Arc::new(DashMap::new());
    spawn_mieru_udp_listener_managed(
        socket,
        users,
        None,
        peer_sessions,
        CancellationToken::new(),
        force_user_hint,
        pattern,
        replay_filter,
        ip_cache,
        ban_tracker,
        inflight,
        outcomes_tx,
    )
}

/// Spawns a server-side v3 native Mieru UDP socket loop wired to `UserManager` per-user cancellation,
/// shared `peer_sessions` eviction on `update_users`, and clean socket-closing `cancel` shutdown.
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_mieru_udp_listener_managed(
    socket: Arc<UdpSocket>,
    users: Arc<ArcSwap<MieruUserSnapshot>>,
    user_manager: Option<Arc<UserManager>>,
    peer_sessions: Arc<DashMap<SocketAddr, Arc<MieruServerUdpSession>>>,
    cancel: CancellationToken,
    force_user_hint: bool,
    pattern: Option<Arc<TrafficPattern>>,
    replay_filter: Arc<TimedExactReplayFilter>,
    ip_cache: Arc<IpUserCache>,
    ban_tracker: Arc<BanTracker>,
    inflight: InflightIpMap,
    outcomes_tx: mpsc::Sender<InboundOutcome>,
) -> tokio::task::JoinHandle<()> {
    let pending_peers: Arc<DashMap<SocketAddr, mpsc::Sender<Bytes>>> = Arc::new(DashMap::new());

    // Periodic idle session sweeper explicitly calling `sess.shutdown()` so zero background tasks leak
    let peers_gc = Arc::clone(&peer_sessions);
    let cancel_gc = cancel.clone();
    let gc_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(15));
        loop {
            tokio::select! {
                _ = cancel_gc.cancelled() => break,
                _ = ticker.tick() => {}
            }
            let now = now_unix_secs();
            peers_gc.retain(|_, sess| {
                if sess.is_expired(now) {
                    sess.shutdown();
                    false
                } else {
                    true
                }
            });
        }
    });

    tokio::spawn(async move {
        let mut cleanup = Some(UdpListenerCleanupGuard {
            gc_task,
            peer_sessions: Arc::clone(&peer_sessions),
        });
        let mut auth_tasks = JoinSet::new();
        let local_addr = socket
            .local_addr()
            .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap());
        let mut buf = PooledBuf::acquire_zeroed(65_536);

        loop {
            // Reap finished background authentication tasks without blocking
            while auth_tasks.try_join_next().is_some() {}

            let recv_res = tokio::select! {
                _ = cancel.cancelled() => break,
                res = socket.recv_from(&mut buf) => res,
            };
            let Ok((n, peer_addr)) = recv_res else {
                break;
            };
            if n < MIERU_MIN_PACKET_LEN {
                continue;
            }
            let raw_pkt = &buf[..n];

            // Fast path: existing peer session (`O(1)` lookup + direct XChaCha20 open!)
            if let Some(existing) = peer_sessions.get(&peer_addr) {
                let sess = Arc::clone(existing.value());
                drop(existing);
                let now_secs = now_unix_secs();
                let user_still_active = user_manager
                    .as_ref()
                    .map(|um| {
                        um.user_cancel_token(sess.user_id())
                            .is_some_and(|tok| !tok.is_cancelled())
                    })
                    .unwrap_or(true)
                    && !sess.is_user_cancelled();

                if !user_still_active || sess.is_expired(now_secs) {
                    if let Some((_, old)) = peer_sessions.remove(&peer_addr) {
                        old.shutdown();
                    }
                    if !user_still_active {
                        continue;
                    }
                } else if let Ok(seg) = decode_udp_datagram(&sess.cipher(), raw_pkt) {
                    if replay_filter.check_and_insert(&raw_pkt[..16], now_secs) {
                        let is_conn_close = matches!(
                            seg.meta.protocol,
                            ProtocolType::CloseConnRequest | ProtocolType::CloseConnResponse
                        );
                        sess.handle_segment(seg, &outcomes_tx).await;
                        if is_conn_close
                            && let Some((_, old)) = peer_sessions.remove(&peer_addr)
                        {
                            old.shutdown();
                        }
                    }
                    continue;
                } else {
                    // Anti-spoofing protection (`M5`):
                    // Only test `sess.user_id()` in O(1) via `snap.by_uid` for 2-minute key rotation
                    // or explicit re-handshake from the SAME `user_id` — never evict or ban an active
                    // session on spoofed 72B garbage!
                    let snap = users.load_full();
                    if !replay_filter.check_readonly(&raw_pkt[..16], now_secs)
                        && let Some(entry) = snap.by_uid.get(&sess.user_id())
                        && sess
                            .master_secret()
                            .map(|ms| ms == entry.master_secret)
                            .unwrap_or(true)
                        && let Some((new_cipher, seg)) =
                            try_udp_user_entry(entry, force_user_hint, raw_pkt, now_secs)
                        && replay_filter.check_and_insert(&raw_pkt[..16], now_secs)
                    {
                        let is_conn_close = matches!(
                            seg.meta.protocol,
                            ProtocolType::CloseConnRequest | ProtocolType::CloseConnResponse
                        );
                        if is_conn_close {
                            sess.handle_segment(seg, &outcomes_tx).await;
                            if let Some((_, old)) = peer_sessions.remove(&peer_addr) {
                                old.shutdown();
                            }
                        } else if seg.meta.protocol == ProtocolType::OpenSessionRequest
                            && sess.contains_session_id(seg.meta.session_id)
                        {
                            let user_tok = user_manager
                                .as_ref()
                                .and_then(|um| um.user_cancel_token(entry.user.id));
                            if user_manager.is_some()
                                && !user_tok.as_ref().is_some_and(|t| !t.is_cancelled())
                            {
                                if let Some((_, old)) = peer_sessions.remove(&peer_addr) {
                                    old.shutdown();
                                }
                                continue;
                            }
                            sess.shutdown();
                            let next_sess = MieruServerUdpSession::new_with_user_context(
                                peer_addr,
                                local_addr,
                                entry.user.id,
                                entry.username.clone(),
                                entry.master_secret,
                                user_tok,
                                new_cipher,
                                pattern.clone(),
                                Arc::clone(&socket),
                            );
                            peer_sessions.insert(peer_addr, Arc::clone(&next_sess));
                            next_sess.handle_segment(seg, &outcomes_tx).await;
                        } else {
                            sess.set_cipher(new_cipher);
                            sess.handle_segment(seg, &outcomes_tx).await;
                        }
                    }
                    continue;
                }
            }

            let client_ip = canonical_ip(peer_addr.ip());
            if ban_tracker.is_banned(client_ip) {
                continue;
            }

            // Enqueue trailing packets if this `peer_addr` is already authenticating asynchronously
            if let Some(pending_tx) = pending_peers.get(&peer_addr) {
                let _ = pending_tx.try_send(Bytes::copy_from_slice(raw_pkt));
                continue;
            }

            let (tx, mut rx) = mpsc::channel::<Bytes>(16);
            match pending_peers.entry(peer_addr) {
                dashmap::mapref::entry::Entry::Occupied(occ) => {
                    let _ = occ.get().try_send(Bytes::copy_from_slice(raw_pkt));
                    continue;
                }
                dashmap::mapref::entry::Entry::Vacant(vac) => {
                    vac.insert(tx);
                }
            }

            let first_pkt = Bytes::copy_from_slice(raw_pkt);
            let snap = users.load_full();
            let user_mgr_c = user_manager.clone();
            let replay_c = Arc::clone(&replay_filter);
            let ip_cache_c = Arc::clone(&ip_cache);
            let ban_c = Arc::clone(&ban_tracker);
            let inflight_c = inflight.clone();
            let pattern_c = pattern.clone();
            let socket_c = Arc::clone(&socket);
            let peers_c = Arc::clone(&peer_sessions);
            let pending_c = Arc::clone(&pending_peers);
            let outcomes_c = outcomes_tx.clone();
            let cancel_auth = cancel.clone();

            auth_tasks.spawn(async move {
                let _slot_guard = PendingPeerSlotGuard {
                    peer_addr,
                    pending_peers: Arc::clone(&pending_c),
                };
                if cancel_auth.is_cancelled() {
                    return;
                }
                let Ok((entry, cipher, seg)) = authenticate_udp_datagram(
                    &snap,
                    client_ip,
                    force_user_hint,
                    &replay_c,
                    &ip_cache_c,
                    &ban_c,
                    &inflight_c,
                    &first_pkt,
                )
                .await
                else {
                    return;
                };

                if cancel_auth.is_cancelled() {
                    return;
                }
                let user_tok = if let Some(ref um) = user_mgr_c {
                    match um.user_cancel_token(entry.user.id) {
                        Some(tok) if !tok.is_cancelled() => Some(tok),
                        _ => return,
                    }
                } else {
                    None
                };

                let sess = MieruServerUdpSession::new_with_user_context(
                    peer_addr,
                    local_addr,
                    entry.user.id,
                    entry.username.clone(),
                    entry.master_secret,
                    user_tok,
                    cipher,
                    pattern_c,
                    socket_c,
                );
                peers_c.insert(peer_addr, Arc::clone(&sess));
                sess.handle_segment(seg, &outcomes_c).await;

                pending_c.remove(&peer_addr);
                while let Ok(queued_pkt) = rx.try_recv() {
                    if sess.is_user_cancelled() || cancel_auth.is_cancelled() {
                        if let Some((_, old)) = peers_c.remove(&peer_addr) {
                            old.shutdown();
                        }
                        break;
                    }
                    let now_secs = now_unix_secs();
                    if let Ok(next_seg) = decode_udp_datagram(&sess.cipher(), &queued_pkt)
                        && replay_c.check_and_insert(&queued_pkt[..16], now_secs)
                    {
                        sess.handle_segment(next_seg, &outcomes_c).await;
                    }
                }
            });
        }

        // Explicitly abort and await all child tasks holding `Arc<UdpSocket>` before dropping `socket`!
        auth_tasks.shutdown().await;
        if let Some(guard) = cleanup.take() {
            guard.gc_task.abort();
            let sessions_to_close: Vec<Arc<MieruServerUdpSession>> = guard
                .peer_sessions
                .iter()
                .map(|e| Arc::clone(e.value()))
                .collect();
            guard.peer_sessions.clear();
            for sess in sessions_to_close {
                sess.shutdown_and_wait().await;
            }
        }
        drop(socket);
    })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::candidates::BanConfig;
    use crate::protocol::mieru::inbound::{MieruInbound, MieruInboundConfig, MieruTransport};
    use crate::protocol::mieru::secret::{
        derive_master_secret, derive_time_bucket_cipher, generate_tagged_nonce,
        round_two_minute_slot,
    };
    use crate::protocol::mieru::segment::seal_stream_segment;
    use crate::protocol::mieru::tunnel::client_handshake_mieru_session;
    use crate::protocol::socks::addr::CMD_CONNECT;
    use crate::user::{PanelCredential, ProxyUser};
    use crate::TargetAddr;

    fn mieru_user(id: u32, username: &str, password: &str) -> ProxyUser {
        ProxyUser {
            id,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::UserPass {
                username: username.to_string(),
                password: password.to_string(),
            },
        }
    }

    #[tokio::test]
    async fn test_mieru_udp_spoofed_72b_garbage_does_not_evict_session_and_large_window_transfer() {
        let users = vec![
            mieru_user(101, "legit_u101", "legit_pw_101"),
            mieru_user(202, "other_u202", "other_pw_202"),
        ];

        let inbound = Arc::new(MieruInbound::new(
            MieruInboundConfig {
                port_spec: "2012".to_string(),
                transport: MieruTransport::Udp,
                force_user_hint: false,
                traffic_pattern: None,
                handshake_timeout: Duration::from_secs(5),
                ..Default::default()
            },
            &users,
        ));

        let (bound_addrs, mut outcomes_rx, _guard) = inbound
            .start_udp_only_listeners(IpAddr::V4(Ipv4Addr::LOCALHOST), &[0])
            .await
            .unwrap();
        let server_addr = bound_addrs[0];

        // Transfer 160 KiB (> 130 segments > initial cwnd=64) to exercise full ACK window advancement!
        let large_downlink: Vec<u8> = (0usize..(160 * 1024))
            .map(|i| ((i.wrapping_mul(73) ^ 0x5C) & 0xFF) as u8)
            .collect();
        let expected_downlink = large_downlink.clone();

        let server_task = tokio::spawn(async move {
            match outcomes_rx.recv().await.expect("expected UDP session outcome") {
                InboundOutcome::Stream { mut stream, meta } => {
                    assert_eq!(meta.user_id, Some(101));
                    let mut ping1 = [0u8; 10];
                    stream.read_exact(&mut ping1).await.unwrap();
                    assert_eq!(&ping1, b"pre-spoof!");
                    stream.write_all(b"ack-before").await.unwrap();

                    // After spoofed 72B garbage & spoofed other-user packets arrive from the same peer_addr,
                    // this active session MUST still be intact!
                    let mut ping2 = [0u8; 11];
                    stream.read_exact(&mut ping2).await.unwrap();
                    assert_eq!(&ping2, b"post-spoof!");

                    // Blast 160 KiB (> 130 UDP segments > cwnd=64) back to client!
                    stream.write_all(&large_downlink).await.unwrap();
                    stream.shutdown().await.unwrap();
                }
                _ => panic!("expected InboundOutcome::Stream"),
            }
        });

        let client_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let slot = round_two_minute_slot(now_unix_secs() as i64);
        let master = derive_master_secret("legit_u101", "legit_pw_101");
        let cipher = Arc::new(derive_time_bucket_cipher(&master, slot).unwrap());

        let underlay = MieruClientUdpUnderlay::connect(
            Arc::clone(&client_sock),
            server_addr,
            "legit_u101".to_string(),
            cipher,
            None,
        );

        let raw_logical = underlay.open_session().await.unwrap();
        let mut client_stream = client_handshake_mieru_session(
            raw_logical,
            CMD_CONNECT,
            &TargetAddr::new("spoof-test.mieru.internal", 443),
        )
        .await
        .unwrap();

        client_stream.write_all(b"pre-spoof!").await.unwrap();
        let mut pre_rsp = [0u8; 10];
        client_stream.read_exact(&mut pre_rsp).await.unwrap();
        assert_eq!(&pre_rsp, b"ack-before");

        // Inject multiple forged 72B garbage packets from the EXACT same source socket (`peer_addr`)!
        for byte in [0x00u8, 0x77, 0xAB, 0xFF] {
            let garbage72 = [byte; MIERU_MIN_PACKET_LEN];
            client_sock.send_to(&garbage72, server_addr).await.unwrap();
        }
        // Also inject an authenticated packet from a DIFFERENT user (`other_u202`) with forged `peer_addr`!
        {
            let other_master = derive_master_secret("other_u202", "other_pw_202");
            let other_cipher = derive_time_bucket_cipher(&other_master, slot).unwrap();
            let mut other_nonce = generate_tagged_nonce(Some(b"other_u202"), None);
            let spoof_open = SegmentMetadata::new_session_ctrl(
                ProtocolType::OpenSessionRequest,
                1,
                0,
                now_unix_secs(),
            );
            let spoof_dgram = seal_stream_segment(
                &other_cipher,
                &mut other_nonce,
                true,
                spoof_open,
                &[],
                None,
                false,
            )
            .unwrap();
            client_sock.send_to(&spoof_dgram, server_addr).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Verify session was NOT evicted and completes 160 KiB window-controlled download!
        client_stream.write_all(b"post-spoof!").await.unwrap();
        let mut received = Vec::with_capacity(expected_downlink.len());
        client_stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received.len(), expected_downlink.len());
        assert_eq!(received, expected_downlink);

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_mieru_udp_ack_congestion_window_backoff_and_shutdown_zero_leak() {
        let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let cli_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv_sock.local_addr().unwrap();
        let cli_addr = cli_sock.local_addr().unwrap();

        let slot = round_two_minute_slot(now_unix_secs() as i64);
        let master = derive_master_secret("win_user", "win_pass");
        let cipher = Arc::new(derive_time_bucket_cipher(&master, slot).unwrap());

        // Short 120ms initial RTO so timeout congestion backoff can be verified fast & deterministically
        let sess = MieruServerUdpSession::with_initial_rto(
            cli_addr,
            srv_addr,
            303,
            "win_user".to_string(),
            Arc::clone(&cipher),
            None,
            Arc::clone(&srv_sock),
            Duration::from_millis(320),
        );
        assert_eq!(sess.cwnd(), MIERU_UDP_INIT_CWND);
        assert_eq!(sess.inflight_count(), 0);

        let (outcomes_tx, mut outcomes_rx) = mpsc::channel::<InboundOutcome>(16);

        // 1. Open session `sid = 1` + send inner SOCKS5 `CONNECT 1.1.1.1:80`
        let open_seg = DecodedSegment {
            meta: SegmentMetadata::new_session_ctrl(
                ProtocolType::OpenSessionRequest,
                1,
                0,
                now_unix_secs(),
            ),
            payload: Bytes::from_static(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x00, 0x50]),
        };
        sess.handle_segment(open_seg, &outcomes_tx).await;

        let mut server_stream = match outcomes_rx.recv().await.unwrap() {
            InboundOutcome::Stream { stream, .. } => stream,
            _ => panic!("expected InboundOutcome::Stream"),
        };

        // Drain OpenSessionResponse (`seq=0`) + SOCKS5 10B reply (`DataServerToClient`, `seq=1`)
        let mut pkt_buf = vec![0u8; 4096];
        for _ in 0..2 {
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(1), cli_sock.recv_from(&mut pkt_buf))
                    .await
                    .unwrap()
                    .unwrap();
            let _ = decode_udp_datagram(&cipher, &pkt_buf[..n]).unwrap();
        }
        // ACK `seq = 1` (`unack_seq = 2`, `window_size = 4096`) -> cwnd advances from 64 to 65, inflight = 0
        sess.handle_segment(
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
        assert_eq!(sess.inflight_count(), 0);
        let cwnd_after_handshake_ack = sess.cwnd();
        assert_eq!(cwnd_after_handshake_ack, MIERU_UDP_INIT_CWND + 1);

        // 2. Write 100 * 1200B = 120_000B (= 100 segments) WITHOUT sending any client ACKs!
        let payload_100 = vec![0x42u8; 100 * 1200];
        let write_handle = tokio::spawn(async move {
            server_stream.write_all(&payload_100).await.unwrap();
            server_stream
        });

        // Drain incoming packets for 50ms (well before 320ms RTO): server MUST stop at `cwnd = 65` unique segments!
        let mut first_burst_seqs = std::collections::BTreeSet::new();
        while let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(50), cli_sock.recv_from(&mut pkt_buf)).await
        {
            let seg = decode_udp_datagram(&cipher, &pkt_buf[..n]).unwrap();
            if seg.meta.protocol == ProtocolType::DataServerToClient {
                first_burst_seqs.insert(seg.meta.seq);
            }
        }
        assert_eq!(
            first_burst_seqs.len(),
            cwnd_after_handshake_ack,
            "server UDP sender must halt at send window ({cwnd_after_handshake_ack}) without blind flooding"
        );
        assert_eq!(
            *first_burst_seqs.iter().next_back().unwrap(),
            1 + cwnd_after_handshake_ack as u32,
            "server must never emit sequence numbers beyond cwnd window"
        );
        assert_eq!(sess.inflight_count(), cwnd_after_handshake_ack);

        // 3. Wait past 320ms RTO without ACKing -> verify `* 0.7` multiplicative congestion backoff!
        tokio::time::sleep(Duration::from_millis(340)).await;
        while let Ok(Ok(_)) =
            tokio::time::timeout(Duration::from_millis(20), cli_sock.recv_from(&mut pkt_buf)).await
        {
        }
        let expected_backoff_cwnd = ((cwnd_after_handshake_ack as f64 * 0.7) as usize)
            .clamp(MIERU_UDP_MIN_CWND, MIERU_UDP_MAX_CWND);
        assert!(
            sess.cwnd() <= expected_backoff_cwnd,
            "RTO timeout must multiplicatively reduce cwnd ({} <= {})",
            sess.cwnd(),
            expected_backoff_cwnd
        );
        assert!(sess.cwnd() >= MIERU_UDP_MIN_CWND);

        // 4. Now send cumulative `AckClientToServer` acknowledging the entire first burst (`unack_seq = 2 + 65 = 67`)!
        let ack_burst_end = 2 + cwnd_after_handshake_ack as u32;
        sess.handle_segment(
            DecodedSegment {
                meta: SegmentMetadata::new_data(
                    ProtocolType::AckClientToServer,
                    1,
                    0,
                    ack_burst_end,
                    4096,
                    now_unix_secs(),
                ),
                payload: Bytes::new(),
            },
            &outcomes_tx,
        )
        .await;

        let mut remaining_seqs = std::collections::BTreeSet::new();
        while remaining_seqs.len() < (100 - cwnd_after_handshake_ack) {
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(1), cli_sock.recv_from(&mut pkt_buf))
                    .await
                    .expect("remaining segments must flush after ACK opens window")
                    .unwrap();
            let seg = decode_udp_datagram(&cipher, &pkt_buf[..n]).unwrap();
            if seg.meta.protocol == ProtocolType::DataServerToClient && seg.meta.seq >= ack_burst_end
            {
                remaining_seqs.insert(seg.meta.seq);
            }
        }
        assert_eq!(remaining_seqs.len(), 100 - cwnd_after_handshake_ack);

        let mut server_stream = write_handle.await.unwrap();

        // 5. Call `sess.shutdown()` explicitly -> cancels writer task & closes child streams with 0 leaks!
        sess.shutdown();
        assert!(sess.is_shutdown());
        assert_eq!(sess.inflight_count(), 0);
        for _ in 0..50 {
            if sess.is_writer_exited() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            sess.is_writer_exited(),
            "background UDP writer task must exit immediately upon shutdown()"
        );

        let mut eof_buf = [0u8; 16];
        let n_eof = server_stream.read(&mut eof_buf).await.unwrap();
        assert_eq!(
            n_eof, 0,
            "shutdown() must mark child streams remote-closed (EOF)"
        );
        assert!(
            server_stream.write(b"x").await.is_err(),
            "writes after shutdown() must return BrokenPipe"
        );
    }

    #[tokio::test]
    async fn test_mieru_udp_ip_user_cache_cgnat_o1_singleflight_and_ban() {
        let users: Vec<ProxyUser> = (1..=64u32)
            .map(|uid| mieru_user(uid, &format!("u_{uid}"), &format!("pw_{uid}")))
            .collect();
        let snap = Arc::new(MieruUserSnapshot::from_users(&users, None));
        let ip_cache = Arc::new(IpUserCache::new(Duration::from_secs(3600)));
        let ban_tracker = Arc::new(BanTracker::new(BanConfig {
            enable: true,
            max_fails: 2,
            window: Duration::from_secs(60),
            ban_duration: Duration::from_secs(600),
        }));
        let inflight = InflightIpMap::new();
        let replay = TimedExactReplayFilter::new(120);

        let cgnat_ip: IpAddr = "198.51.100.88".parse().unwrap();
        let slot = round_two_minute_slot(now_unix_secs() as i64);

        // Two distinct users behind the same CGNAT IP (`u_25` and `u_60`) authenticate and populate MRU cache
        for uid in [25u32, 60u32] {
            let uname = format!("u_{uid}");
            let pw = format!("pw_{uid}");
            let master = derive_master_secret(&uname, &pw);
            let cipher = derive_time_bucket_cipher(&master, slot).unwrap();
            let mut nonce = generate_tagged_nonce(Some(uname.as_bytes()), None);
            let meta = SegmentMetadata::new_session_ctrl(
                ProtocolType::OpenSessionRequest,
                uid,
                0,
                now_unix_secs(),
            );
            let pkt = seal_stream_segment(&cipher, &mut nonce, true, meta, &[], None, false).unwrap();

            let (matched_entry, _, _) = authenticate_udp_datagram(
                &snap,
                cgnat_ip,
                true,
                &replay,
                &ip_cache,
                &ban_tracker,
                &inflight,
                &pkt,
            )
            .await
            .unwrap();
            assert_eq!(matched_entry.user.id, uid);
        }

        // Both CGNAT users reside in `ip_cache.get_hints(cgnat_ip)` in MRU order `[60, 25]`!
        assert_eq!(ip_cache.get_hints(cgnat_ip).as_slice(), &[60, 25]);

        // Spoofed UDP wrong-password bursts must NOT ban the source IP, while pre-banned TCP IPs are still dropped.
        let attacker_ip: IpAddr = "203.0.113.199".parse().unwrap();
        for round in 0..3u8 {
            let bad_pkt = [0x30 + round; MIERU_MIN_PACKET_LEN];
            assert!(
                authenticate_udp_datagram(
                    &snap,
                    attacker_ip,
                    false,
                    &replay,
                    &ip_cache,
                    &ban_tracker,
                    &inflight,
                    &bad_pkt,
                )
                .await
                .is_err()
            );
        }
        assert!(!ban_tracker.is_banned(attacker_ip));

        // Once banned by TCP wrong-password attempts, UDP packets from that IP are immediately rejected.
        for _ in 0..3 {
            ban_tracker.record_fail(attacker_ip);
        }
        assert!(ban_tracker.is_banned(attacker_ip));
        assert!(
            authenticate_udp_datagram(
                &snap,
                attacker_ip,
                false,
                &replay,
                &ip_cache,
                &ban_tracker,
                &inflight,
                &[0x99; MIERU_MIN_PACKET_LEN],
            )
            .await
            .is_err()
        );
    }
}
