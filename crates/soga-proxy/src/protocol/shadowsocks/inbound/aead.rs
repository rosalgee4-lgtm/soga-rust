use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use bytes::{Bytes, BytesMut};
use rand::RngCore;
use smallvec::SmallVec;
use soga_crypto::aead::{
    AEAD_TAG_LEN, AeadCipher, AeadCipherKind, evp_bytes_to_key_md5, hkdf_sha1_ss_subkey,
    increment_nonce_le,
};
use soga_crypto::replay::ShardedBloomReplayFilter;
use tokio::sync::oneshot;

use super::ERR_SS_IP_FORBIDDEN;
use crate::buffer::SlidingReadBuf;
use crate::candidates::{
    BanTracker, InflightIpMap, InflightLeaderState, InflightRole, TRIAL_CANCEL_POLL_STRIDE,
    acquire_trial_permit_within_deadline, acquire_udp_trial_permit_within_deadline,
    global_udp_trial_semaphore, is_uid_excluded, recv_inflight_leader_state,
};
use crate::chain::AuthFailedWithStream;
use crate::ip_cache::IpUserCache;
use crate::protocol::shadowsocks::stream::SsStream;
use crate::{BoxStream, ConnectionMeta, InboundOutcome, ProxyUser, TargetAddr, canonical_ip};

#[derive(Clone, Debug)]
pub struct SsAeadUser {
    pub uid: u32,
    pub password: String,
    pub master_key: Vec<u8>,
}

impl SsAeadUser {
    pub fn new(uid: u32, password: &str, kind: AeadCipherKind) -> Self {
        let master_key = evp_bytes_to_key_md5(password.as_bytes(), kind.key_len());
        Self {
            uid,
            password: password.to_string(),
            master_key,
        }
    }
}

#[derive(Default)]
pub struct SsAeadUserSnapshot {
    pub users: Vec<Arc<SsAeadUser>>,
    pub by_uid: HashMap<u32, Arc<SsAeadUser>>,
}

impl SsAeadUserSnapshot {
    pub fn from_users(list: &[ProxyUser], kind: AeadCipherKind, prev: Option<&Self>) -> Self {
        let mut users = Vec::with_capacity(list.len());
        let mut by_uid = HashMap::with_capacity(list.len());
        for u in list {
            let secret = u.credential.as_secret_str();
            let entry = if let Some(p) = prev
                && let Some(existing) = p.by_uid.get(&u.id)
                && existing.password == secret
                && existing.master_key.len() == kind.key_len()
            {
                Arc::clone(existing)
            } else {
                Arc::new(SsAeadUser::new(u.id, secret, kind))
            };
            by_uid.insert(u.id, Arc::clone(&entry));
            users.push(entry);
        }
        Self { users, by_uid }
    }
}

/// Trials a single user against the 18-byte encrypted length header (`[2B len_be || 16B tag]`).
/// Uses stack buffers for HKDF subkey and initial zero nonce so failed trials perform zero heap allocations.
pub fn trial_decrypt_first_len(
    kind: AeadCipherKind,
    user: &SsAeadUser,
    salt: &[u8],
    enc_len18: &[u8; 2 + AEAD_TAG_LEN],
) -> Option<(AeadCipher, Vec<u8>, usize)> {
    let key_len = kind.key_len();
    let nonce_len = kind.nonce_len();
    let mut subkey = [0u8; 32];
    hkdf_sha1_ss_subkey(&user.master_key, salt, &mut subkey[..key_len]);
    let cipher = AeadCipher::new(kind, &subkey[..key_len]).ok()?;
    let zero_nonce = [0u8; 24];
    let mut scratch = *enc_len18;
    let plain = cipher
        .open_in_place(&zero_nonce[..nonce_len], &[], &mut scratch)
        .ok()?;
    let raw_len = u16::from_be_bytes([plain[0], plain[1]]);
    if raw_len == 0 || (raw_len & !0x3FFF) != 0 {
        return None;
    }
    let mut nonce = vec![0u8; nonce_len];
    increment_nonce_le(&mut nonce);
    Some((cipher, nonce, usize::from(raw_len)))
}

/// Handles a classic Shadowsocks AEAD TCP inbound stream with the full 8-stage anti-flood pipeline:
/// Stage 2 (`BanTracker::is_banned`) -> Stage 3 (`replay_filter.check_readonly`) ->
/// Stage 4 (`IpUserCache::get_hints` 64-UID MRU O(1) fast-path) -> Stage 5 (`InflightIpMap` Singleflight) ->
/// Stage 6/7 (`acquire_trial_permit_within_deadline` zero-timer queue gate) -> Stage 8 (`spawn_blocking` every-50 cancel check).
#[allow(clippy::too_many_arguments)]
pub async fn handle_aead_tcp_stream(
    kind: AeadCipherKind,
    snap: Arc<SsAeadUserSnapshot>,
    replay_filter: &ShardedBloomReplayFilter,
    ip_cache: &Arc<IpUserCache>,
    inflight: &InflightIpMap,
    ban_tracker: &Arc<BanTracker>,
    mut stream: BoxStream,
    mut meta: ConnectionMeta,
) -> Result<InboundOutcome> {
    let client_ip = meta.effective_client_ip();

    // Stage 2 (pre-read): Reject already-banned IPs before allocating/waiting on handshake bytes.
    if ban_tracker.is_banned(client_ip) {
        tracing::warn!("{ERR_SS_IP_FORBIDDEN}: {client_ip}");
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            ERR_SS_IP_FORBIDDEN,
        ));
    }

    let salt_len = kind.salt_len();
    let probe_len = salt_len + 2 + AEAD_TAG_LEN;
    let mut wire_buf = SlidingReadBuf::with_capacity(4096);
    if let Err(e) = wire_buf.fill_exact(&mut stream, probe_len).await {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            return Err(AuthFailedWithStream::into_anyhow(
                stream,
                "truncated shadowsocks handshake",
            ));
        }
        return Err(e.into());
    }

    // Stage 2 (post-read): Re-check in case client IP was banned while dripping header bytes.
    if ban_tracker.is_banned(client_ip) {
        tracing::warn!("{ERR_SS_IP_FORBIDDEN}: {client_ip}");
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            ERR_SS_IP_FORBIDDEN,
        ));
    }

    let mut salt_arr = [0u8; 32];
    salt_arr[..salt_len].copy_from_slice(&wire_buf.as_slice()[..salt_len]);
    let salt = &salt_arr[..salt_len];

    // Stage 3: Read-only salt replay precheck (anti-pollution before user authentication).
    if replay_filter.check_readonly(salt) {
        if ban_tracker.record_fail(client_ip) {
            tracing::warn!("{ERR_SS_IP_FORBIDDEN}: {client_ip}");
        }
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            "shadowsocks salt replayed",
        ));
    }

    let len_chunk18: [u8; 2 + AEAD_TAG_LEN] = wire_buf.as_slice()[salt_len..probe_len]
        .try_into()
        .unwrap();
    wire_buf.consume(probe_len);

    // Stage 4: `IpUserCache` 64-UID MRU O(1) synchronous fast-path (supports CGNAT shared public IPs!).
    let mut matched: Option<(Arc<SsAeadUser>, AeadCipher, Vec<u8>, usize)> = None;
    let mut excluded_uids: SmallVec<[u32; 8]> = SmallVec::new();

    for hint_uid in ip_cache.get_hints(client_ip) {
        if is_uid_excluded(hint_uid, &excluded_uids) {
            continue;
        }
        if let Some(user) = snap.by_uid.get(&hint_uid) {
            if let Some((c, n, l)) = trial_decrypt_first_len(kind, user, salt, &len_chunk18) {
                ban_tracker.clear(client_ip);
                matched = Some((Arc::clone(user), c, n, l));
                break;
            }
            excluded_uids.push(hint_uid);
        }
    }

    // Stage 5: Same-IP `InflightIpMap` Singleflight Leader/Follower election.
    let mut leader_guard = if matched.is_none() {
        match inflight.acquire_or_subscribe(client_ip) {
            InflightRole::Leader(guard) => Some(guard),
            InflightRole::Follower(mut rx) => match recv_inflight_leader_state(&mut rx).await {
                InflightLeaderState::Exhausted => {
                    return Err(AuthFailedWithStream::into_anyhow(
                        stream,
                        "no shadowsocks aead user matched",
                    ));
                }
                InflightLeaderState::Matched(leader_uid) => {
                    if !is_uid_excluded(leader_uid, &excluded_uids)
                        && let Some(user) = snap.by_uid.get(&leader_uid)
                    {
                        if let Some((c, n, l)) =
                            trial_decrypt_first_len(kind, user, salt, &len_chunk18)
                        {
                            ban_tracker.clear(client_ip);
                            matched = Some((Arc::clone(user), c, n, l));
                        } else {
                            // Shared-NAT multi-user fallback: exclude Leader's UID and degrade to Stage 6!
                            excluded_uids.push(leader_uid);
                        }
                    }
                    None
                }
                InflightLeaderState::Aborted | InflightLeaderState::Pending => None,
            },
        }
    } else {
        None
    };

    // Stage 6/7/8: Uncached full-table scan gated by timer-free `acquire_trial_permit_within_deadline()` in `spawn_blocking`.
    if matched.is_none() {
        let Some(permit) = acquire_trial_permit_within_deadline().await else {
            if let Some(guard) = leader_guard.take() {
                guard.finish_aborted();
            }
            return Err(AuthFailedWithStream::into_anyhow(
                stream,
                "shadowsocks aead trial queue timeout",
            ));
        };

        if ban_tracker.is_banned(client_ip) {
            drop(permit);
            if let Some(guard) = leader_guard.take() {
                guard.finish_aborted();
            }
            tracing::warn!("{ERR_SS_IP_FORBIDDEN}: {client_ip}");
            return Err(AuthFailedWithStream::into_anyhow(
                stream,
                ERR_SS_IP_FORBIDDEN,
            ));
        }

        let (cancel_probe_tx, _cancel_anchor_rx) = oneshot::channel::<()>();
        let snap_for_worker = Arc::clone(&snap);
        let ban_for_worker = Arc::clone(ban_tracker);

        enum TcpTrialScan {
            Matched(Arc<SsAeadUser>, AeadCipher, Vec<u8>, usize),
            Cancelled,
            Exhausted,
        }

        let scan_res = tokio::task::spawn_blocking(move || {
            let salt_slice = &salt_arr[..salt_len];
            let mut failed_trials = 0usize;
            for user in &snap_for_worker.users {
                if is_uid_excluded(user.uid, &excluded_uids) {
                    continue;
                }
                if failed_trials != 0 && failed_trials % TRIAL_CANCEL_POLL_STRIDE == 0 {
                    if cancel_probe_tx.is_closed() || ban_for_worker.is_banned(client_ip) {
                        return TcpTrialScan::Cancelled;
                    }
                }
                if let Some((c, n, l)) =
                    trial_decrypt_first_len(kind, user, salt_slice, &len_chunk18)
                {
                    return TcpTrialScan::Matched(Arc::clone(user), c, n, l);
                }
                failed_trials += 1;
            }
            TcpTrialScan::Exhausted
        })
        .await;

        drop(permit);

        match scan_res {
            Ok(TcpTrialScan::Matched(u, c, n, l)) => {
                ip_cache.record(client_ip, u.uid);
                ban_tracker.clear(client_ip);
                if let Some(guard) = leader_guard.take() {
                    guard.finish_matched(u.uid);
                }
                matched = Some((u, c, n, l));
            }
            Ok(TcpTrialScan::Exhausted) => {
                if let Some(guard) = leader_guard.take() {
                    guard.finish_exhausted();
                }
                if ban_tracker.record_fail(client_ip) {
                    tracing::warn!("{ERR_SS_IP_FORBIDDEN}: {client_ip}");
                }
                return Err(AuthFailedWithStream::into_anyhow(
                    stream,
                    "no shadowsocks aead user matched",
                ));
            }
            Ok(TcpTrialScan::Cancelled) | Err(_) => {
                if let Some(guard) = leader_guard.take() {
                    guard.finish_aborted();
                }
                let err_msg = if ban_tracker.is_banned(client_ip) {
                    ERR_SS_IP_FORBIDDEN
                } else {
                    "shadowsocks client disconnected during handshake"
                };
                return Err(AuthFailedWithStream::into_anyhow(stream, err_msg));
            }
        }
    }

    let Some((user, cipher, mut nonce, first_chunk_len)) = matched else {
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            "no shadowsocks aead user matched",
        ));
    };

    let first_body_frame = first_chunk_len + AEAD_TAG_LEN;
    if let Err(e) = wire_buf.fill_exact(&mut stream, first_body_frame).await {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            return Err(AuthFailedWithStream::into_anyhow(
                stream,
                "truncated shadowsocks first payload chunk",
            ));
        }
        return Err(e.into());
    }
    let Ok(first_plain) =
        cipher.open_in_place(&nonce, &[], &mut wire_buf.as_mut_slice()[..first_body_frame])
    else {
        if ban_tracker.record_fail(client_ip) {
            tracing::warn!("{ERR_SS_IP_FORBIDDEN}: {client_ip}");
        }
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            "shadowsocks first payload chunk authentication failed",
        ));
    };
    increment_nonce_le(&mut nonce);

    if !replay_filter.insert(salt) {
        if ban_tracker.record_fail(client_ip) {
            tracing::warn!("{ERR_SS_IP_FORBIDDEN}: {client_ip}");
        }
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            "shadowsocks salt replayed",
        ));
    }
    ip_cache.record(client_ip, user.uid);
    ban_tracker.clear(client_ip);

    let mut plain_acc = BytesMut::from(first_plain);
    wire_buf.consume(first_body_frame);

    // First chunk normally holds `SOCKS5 TargetAddr || InitialPayload`, though fragmented clients
    // could split across chunks; handle both cleanly via `SlidingReadBuf`!
    let target = loop {
        match TargetAddr::decode_socks5_slice(&plain_acc) {
            Ok((addr, consumed)) => {
                let _ = plain_acc.split_to(consumed);
                break addr;
            }
            Err(_) if plain_acc.len() < 260 => {
                let Some(next) = read_one_extra_aead_chunk(
                    &mut stream,
                    &mut wire_buf,
                    &cipher,
                    &mut nonce,
                )
                .await?
                else {
                    return Err(AuthFailedWithStream::into_anyhow(
                        stream,
                        "invalid fragmented shadowsocks target address",
                    ));
                };
                plain_acc.extend_from_slice(&next);
            }
            Err(_) => {
                return Err(AuthFailedWithStream::into_anyhow(
                    stream,
                    "invalid shadowsocks target address",
                ));
            }
        }
    };

    let leftover_wire = BytesMut::from(wire_buf.as_slice());
    meta.user_id = Some(user.uid);
    meta.target = Some(target);
    let ss_stream = SsStream::new_aead_server(
        stream,
        kind,
        &user.master_key,
        cipher,
        nonce,
        plain_acc,
        leftover_wire,
    )?;

    Ok(InboundOutcome::Stream {
        stream: Box::new(ss_stream),
        meta,
    })
}

async fn read_one_extra_aead_chunk(
    reader: &mut BoxStream,
    wire_buf: &mut SlidingReadBuf,
    cipher: &AeadCipher,
    nonce: &mut [u8],
) -> Result<Option<Bytes>> {
    let len_frame = 2 + AEAD_TAG_LEN;
    if wire_buf.fill_exact(reader, len_frame).await.is_err() {
        return Ok(None);
    }
    let plain_len = match cipher.open_in_place(nonce, &[], &mut wire_buf.as_mut_slice()[..len_frame])
    {
        Ok(s) => [s[0], s[1]],
        Err(_) => return Ok(None),
    };
    increment_nonce_le(nonce);
    wire_buf.consume(len_frame);

    let chunk_len = (u16::from_be_bytes(plain_len) & 0x3FFF) as usize;
    let body_frame = chunk_len + AEAD_TAG_LEN;
    if wire_buf.fill_exact(reader, body_frame).await.is_err() {
        return Ok(None);
    }
    let out = match cipher.open_in_place(nonce, &[], &mut wire_buf.as_mut_slice()[..body_frame]) {
        Ok(s) => Bytes::copy_from_slice(s),
        Err(_) => return Ok(None),
    };
    increment_nonce_le(nonce);
    wire_buf.consume(body_frame);
    Ok(Some(out))
}

#[inline]
fn try_decrypt_aead_udp_user(
    kind: AeadCipherKind,
    user: &SsAeadUser,
    packet: &[u8],
) -> Option<(TargetAddr, Bytes)> {
    let salt_len = kind.salt_len();
    let key_len = kind.key_len();
    let nonce_len = kind.nonce_len();
    let salt = &packet[..salt_len];
    let ciphertext = &packet[salt_len..];

    let mut subkey = [0u8; 32];
    hkdf_sha1_ss_subkey(&user.master_key, salt, &mut subkey[..key_len]);
    let cipher = AeadCipher::new(kind, &subkey[..key_len]).ok()?;
    let zero_nonce = [0u8; 24];
    let plain = cipher.open(&zero_nonce[..nonce_len], &[], ciphertext).ok()?;
    let (addr, consumed) = TargetAddr::decode_socks5_slice(&plain).ok()?;
    Some((addr, Bytes::copy_from_slice(&plain[consumed..])))
}

/// Asynchronously trial-decrypts a classic Shadowsocks AEAD UDP packet (`[Salt || AEAD(SOCKS5Addr || Payload)]`)
/// using `BanTracker` + `IpUserCache` 64-UID MRU fast-path + `InflightIpMap` Singleflight +
/// `acquire_udp_trial_permit_within_deadline()` + `spawn_blocking`.
pub async fn decrypt_aead_udp_packet_async(
    kind: AeadCipherKind,
    snap: Arc<SsAeadUserSnapshot>,
    ip_cache: &Arc<IpUserCache>,
    inflight: &InflightIpMap,
    ban_tracker: &Arc<BanTracker>,
    client_ip: IpAddr,
    packet: Bytes,
) -> Result<(u32, TargetAddr, Bytes)> {
    let client_ip = canonical_ip(client_ip);
    if ban_tracker.is_banned(client_ip) {
        bail!("{ERR_SS_IP_FORBIDDEN}");
    }

    let salt_len = kind.salt_len();
    if packet.len() < salt_len + 7 + AEAD_TAG_LEN {
        bail!("shadowsocks aead udp packet too short: {}", packet.len());
    }

    // Stage 4: `IpUserCache` 64-UID MRU O(1) fast-path.
    let mut excluded_uids: SmallVec<[u32; 8]> = SmallVec::new();
    for hint_uid in ip_cache.get_hints(client_ip) {
        if is_uid_excluded(hint_uid, &excluded_uids) {
            continue;
        }
        if let Some(user) = snap.by_uid.get(&hint_uid) {
            if let Some((addr, payload)) = try_decrypt_aead_udp_user(kind, user, &packet) {
                ip_cache.record(client_ip, hint_uid);
                ban_tracker.clear(client_ip);
                return Ok((hint_uid, addr, payload));
            }
            excluded_uids.push(hint_uid);
        }
    }

    // Stage 5: Same-IP `InflightIpMap` Singleflight Leader/Follower election.
    let mut leader_guard = match inflight.acquire_or_subscribe(client_ip) {
        InflightRole::Leader(guard) => Some(guard),
        InflightRole::Follower(mut rx) => match recv_inflight_leader_state(&mut rx).await {
            InflightLeaderState::Exhausted => bail!("no shadowsocks aead user matched udp packet"),
            InflightLeaderState::Matched(leader_uid) => {
                if !is_uid_excluded(leader_uid, &excluded_uids)
                    && let Some(user) = snap.by_uid.get(&leader_uid)
                {
                    if let Some((addr, payload)) = try_decrypt_aead_udp_user(kind, user, &packet) {
                        ip_cache.record(client_ip, leader_uid);
                        ban_tracker.clear(client_ip);
                        return Ok((leader_uid, addr, payload));
                    }
                    excluded_uids.push(leader_uid);
                }
                None
            }
            InflightLeaderState::Aborted | InflightLeaderState::Pending => None,
        },
    };

    // Stage 6 & Stage 7: Timer-free dedicated UDP trial semaphore acquisition.
    let Some(permit) = acquire_udp_trial_permit_within_deadline().await else {
        if let Some(guard) = leader_guard.take() {
            guard.finish_aborted();
        }
        bail!("shadowsocks aead udp trial queue timeout");
    };

    if ban_tracker.is_banned(client_ip) {
        drop(permit);
        if let Some(guard) = leader_guard.take() {
            guard.finish_aborted();
        }
        bail!("{ERR_SS_IP_FORBIDDEN}");
    }

    let (cancel_probe_tx, _cancel_anchor_rx) = oneshot::channel::<()>();
    let ban_for_worker = Arc::clone(ban_tracker);
    enum UdpTrialScan {
        Matched(u32, TargetAddr, Bytes),
        CancelledByBan,
        Exhausted,
    }

    let scan_res = tokio::task::spawn_blocking(move || {
        let mut failed_trials = 0usize;
        for user in &snap.users {
            if is_uid_excluded(user.uid, &excluded_uids) {
                continue;
            }
            if failed_trials != 0 && failed_trials % TRIAL_CANCEL_POLL_STRIDE == 0 {
                if cancel_probe_tx.is_closed() || ban_for_worker.is_banned(client_ip) {
                    return UdpTrialScan::CancelledByBan;
                }
            }
            if let Some((addr, payload)) = try_decrypt_aead_udp_user(kind, user, &packet) {
                return UdpTrialScan::Matched(user.uid, addr, payload);
            }
            failed_trials += 1;
        }
        UdpTrialScan::Exhausted
    })
    .await?;

    drop(permit);

    match scan_res {
        UdpTrialScan::Matched(uid, addr, payload) => {
            ip_cache.record(client_ip, uid);
            ban_tracker.clear(client_ip);
            if let Some(guard) = leader_guard.take() {
                guard.finish_matched(uid);
            }
            Ok((uid, addr, payload))
        }
        UdpTrialScan::CancelledByBan => {
            if let Some(guard) = leader_guard.take() {
                guard.finish_aborted();
            }
            if ban_tracker.is_banned(client_ip) {
                bail!("{ERR_SS_IP_FORBIDDEN}");
            }
            bail!("shadowsocks client disconnected during handshake")
        }
        UdpTrialScan::Exhausted => {
            if let Some(guard) = leader_guard.take() {
                guard.finish_exhausted();
            }
            bail!("no shadowsocks aead user matched udp packet")
        }
    }
}

/// Synchronously trial-decrypts a classic Shadowsocks AEAD UDP packet (`[Salt || AEAD(SOCKS5Addr || Payload)]`).
pub fn decrypt_aead_udp_packet(
    kind: AeadCipherKind,
    snap: &SsAeadUserSnapshot,
    ip_cache: &IpUserCache,
    ban_tracker: &BanTracker,
    client_ip: IpAddr,
    packet: &[u8],
) -> Result<(u32, TargetAddr, Bytes)> {
    let client_ip = canonical_ip(client_ip);
    if ban_tracker.is_banned(client_ip) {
        bail!("{ERR_SS_IP_FORBIDDEN}");
    }

    let salt_len = kind.salt_len();
    if packet.len() < salt_len + 7 + AEAD_TAG_LEN {
        bail!("shadowsocks aead udp packet too short: {}", packet.len());
    }

    let mut excluded_uids: SmallVec<[u32; 8]> = SmallVec::new();
    for hint_uid in ip_cache.get_hints(client_ip) {
        if is_uid_excluded(hint_uid, &excluded_uids) {
            continue;
        }
        if let Some(user) = snap.by_uid.get(&hint_uid) {
            if let Some((addr, payload)) = try_decrypt_aead_udp_user(kind, user, packet) {
                ip_cache.record(client_ip, hint_uid);
                ban_tracker.clear(client_ip);
                return Ok((hint_uid, addr, payload));
            }
            excluded_uids.push(hint_uid);
        }
    }

    let _permit = global_udp_trial_semaphore()
        .try_acquire()
        .map_err(|_| anyhow!("shadowsocks aead udp trial semaphore busy"))?;

    let mut failed_trials = 0usize;
    for user in &snap.users {
        if is_uid_excluded(user.uid, &excluded_uids) {
            continue;
        }
        if failed_trials != 0
            && failed_trials % TRIAL_CANCEL_POLL_STRIDE == 0
            && ban_tracker.is_banned(client_ip)
        {
            bail!("{ERR_SS_IP_FORBIDDEN}");
        }
        if let Some((addr, payload)) = try_decrypt_aead_udp_user(kind, user, packet) {
            ban_tracker.clear(client_ip);
            ip_cache.record(client_ip, user.uid);
            return Ok((user.uid, addr, payload));
        }
        failed_trials += 1;
    }

    bail!("no shadowsocks aead user matched udp packet")
}

/// Encrypts a classic Shadowsocks AEAD UDP packet (`[Salt || AEAD(SOCKS5Addr || Payload)]`).
pub fn encrypt_aead_udp_packet(
    kind: AeadCipherKind,
    master_key: &[u8],
    target: &TargetAddr,
    payload: &[u8],
) -> Result<Bytes> {
    let salt_len = kind.salt_len();
    let mut salt = vec![0u8; salt_len];
    rand::thread_rng().fill_bytes(&mut salt);

    let mut subkey = [0u8; 32];
    let key_len = kind.key_len();
    hkdf_sha1_ss_subkey(master_key, &salt, &mut subkey[..key_len]);
    let cipher = AeadCipher::new(kind, &subkey[..key_len])?;
    let zero_nonce = [0u8; 24];
    let nonce_len = kind.nonce_len();

    let mut plain = BytesMut::with_capacity(32 + payload.len());
    target.encode_socks5(&mut plain)?;
    plain.extend_from_slice(payload);

    let mut out = BytesMut::with_capacity(salt_len + plain.len() + AEAD_TAG_LEN);
    out.extend_from_slice(&salt);
    let body_start = out.len();
    out.extend_from_slice(&plain);
    let tag =
        cipher.seal_in_place_separate_tag(&zero_nonce[..nonce_len], &[], &mut out[body_start..])?;
    out.extend_from_slice(&tag);
    Ok(out.freeze())
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::candidates::BanConfig;
    use crate::protocol::shadowsocks::stream::SsStream;
    use crate::user::PanelCredential;

    #[tokio::test]
    async fn test_ss_aead_udp_trial_semaphore_isolation_never_blocks_tcp_login() {
        let kind = AeadCipherKind::Aes128Gcm;
        let users = vec![ProxyUser {
            id: 42,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("ss-iso-secret".to_string()),
        }];
        let snap = Arc::new(SsAeadUserSnapshot::from_users(&users, kind, None));
        let replay = ShardedBloomReplayFilter::with_capacity(1024);
        let ip_cache = Arc::new(IpUserCache::new(Duration::from_secs(60)));
        let inflight = InflightIpMap::new();
        let ban = Arc::new(BanTracker::new(BanConfig::default()));

        // Saturate 100% of `global_udp_trial_semaphore()` permits (simulating forged-IP UDP garbage flood).
        let udp_sem = global_udp_trial_semaphore();
        let mut held_udp_permits = Vec::new();
        while let Ok(p) = udp_sem.clone().try_acquire_owned() {
            held_udp_permits.push(p);
        }

        // Uncached TCP AEAD handshake MUST still authenticate immediately via independent `TRIAL_SEMAPHORE`!
        let (cli_raw, srv_raw) = tokio::io::duplex(4096);
        let master_key = snap.by_uid[&42].master_key.clone();
        let cli_task = tokio::spawn(async move {
            let salt = vec![0x77u8; kind.salt_len()];
            let mut hdr = BytesMut::new();
            TargetAddr::new("1.1.1.1", 80)
                .encode_socks5(&mut hdr)
                .unwrap();
            let mut cli_ss =
                SsStream::new_aead_client(Box::new(cli_raw), kind, master_key, &salt, &hdr)
                    .unwrap();
            cli_ss.write_all(b"GET /").await.unwrap();
            cli_ss.flush().await.unwrap();
            cli_ss
        });

        let tcp_meta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 50000),
            "tcp",
        );
        let tcp_outcome = tokio::time::timeout(
            Duration::from_secs(2),
            handle_aead_tcp_stream(
                kind,
                Arc::clone(&snap),
                &replay,
                &ip_cache,
                &inflight,
                &ban,
                Box::new(srv_raw),
                tcp_meta,
            ),
        )
        .await
        .expect("TCP trial decryption must never starve when UDP trial semaphore is saturated")
        .unwrap();

        // Release held UDP permits right after proving TCP succeeded while UDP semaphore had 0 permits.
        drop(held_udp_permits);

        match tcp_outcome {
            InboundOutcome::Stream { mut stream, meta } => {
                assert_eq!(meta.user_id, Some(42));
                assert_eq!(meta.target, Some(TargetAddr::new("1.1.1.1", 80)));
                let mut req = [0u8; 5];
                stream.read_exact(&mut req).await.unwrap();
                assert_eq!(&req, b"GET /");
            }
            _ => panic!("expected authenticated TCP SsStream"),
        }
        let _ = cli_task.await.unwrap();

        // Also verify uncached `decrypt_aead_udp_packet_async` succeeds on the UDP trial semaphore.
        let udp_pkt = encrypt_aead_udp_packet(
            kind,
            &snap.by_uid[&42].master_key,
            &TargetAddr::new("8.8.8.8", 53),
            b"udp-dns",
        )
        .unwrap();
        let uncached_udp_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        let (uid, dst, body) = decrypt_aead_udp_packet_async(
            kind,
            snap,
            &ip_cache,
            &inflight,
            &ban,
            uncached_udp_ip,
            udp_pkt,
        )
        .await
        .unwrap();
        assert_eq!(uid, 42);
        assert_eq!(dst, TargetAddr::new("8.8.8.8", 53));
        assert_eq!(&body[..], b"udp-dns");

        // Spoofed UDP garbage packets MUST NOT trigger `BanTracker::record_fail` (`0xcaaac0` is TCP-only in `soga_orig`).
        let strict_ban = Arc::new(BanTracker::new(BanConfig {
            enable: true,
            max_fails: 1,
            window: Duration::from_secs(60),
            ban_duration: Duration::from_secs(600),
        }));
        let victim_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let bad_udp = Bytes::from_static(&[0xAA; 64]);
        let snap2 = Arc::new(SsAeadUserSnapshot::from_users(&users, kind, None));
        for _ in 0..4 {
            assert!(
                decrypt_aead_udp_packet_async(
                    kind,
                    Arc::clone(&snap2),
                    &ip_cache,
                    &inflight,
                    &strict_ban,
                    victim_ip,
                    bad_udp.clone(),
                )
                .await
                .is_err()
            );
            assert!(
                decrypt_aead_udp_packet(kind, &snap2, &ip_cache, &strict_ban, victim_ip, &bad_udp)
                    .is_err()
            );
        }
        assert!(
            !strict_ban.is_banned(victim_ip),
            "spoofed UDP authentication failures must never ban victim IP"
        );
    }
}
