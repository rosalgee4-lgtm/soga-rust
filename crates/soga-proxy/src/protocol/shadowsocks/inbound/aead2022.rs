use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use parking_lot::Mutex;
use rand::RngCore;
use soga_crypto::aead::{
    AEAD_TAG_LEN, AeadCipher, AeadCipherKind, blake3_ss2022_identity_subkey,
    blake3_ss2022_session_subkey, increment_nonce_le,
};
use soga_crypto::replay::TimedExactReplayFilter;

use super::ERR_SS_IP_FORBIDDEN;
use crate::buffer::SlidingReadBuf;
use crate::candidates::BanTracker;
use crate::chain::AuthFailedWithStream;
use crate::protocol::shadowsocks::stream::SsStream;
use crate::protocol::shadowsocks::{
    aes_ecb_decrypt_block, aes_ecb_encrypt_block, decode_ss2022_user_psk,
    is_ss2022_timestamp_valid, ss2022_user_hash, unix_now_secs_u64,
};
use crate::{BoxStream, ConnectionMeta, InboundOutcome, ProxyUser, TargetAddr, canonical_ip};

#[derive(Clone, Debug)]
pub struct Ss2022User {
    pub uid: u32,
    pub raw_secret: String,
    pub u_psk: Vec<u8>,
    pub user_hash: [u8; 16],
}

impl Ss2022User {
    pub fn new(uid: u32, secret: &str, kind: AeadCipherKind) -> Result<Self> {
        let u_psk = decode_ss2022_user_psk(secret, kind.key_len())?;
        let user_hash = ss2022_user_hash(&u_psk);
        Ok(Self {
            uid,
            raw_secret: secret.to_string(),
            u_psk,
            user_hash,
        })
    }
}

#[derive(Default)]
pub struct Ss2022UserSnapshot {
    pub users: Vec<Arc<Ss2022User>>,
    pub by_uid: HashMap<u32, Arc<Ss2022User>>,
    pub by_user_hash: HashMap<[u8; 16], Arc<Ss2022User>>,
}

impl Ss2022UserSnapshot {
    pub fn from_users(list: &[ProxyUser], kind: AeadCipherKind, prev: Option<&Self>) -> Self {
        let mut users = Vec::with_capacity(list.len());
        let mut by_uid = HashMap::with_capacity(list.len());
        let mut by_user_hash = HashMap::with_capacity(list.len());

        for u in list {
            let secret = u.credential.as_secret_str();
            let entry = if let Some(p) = prev
                && let Some(existing) = p.by_uid.get(&u.id)
                && existing.raw_secret == secret
                && existing.u_psk.len() == kind.key_len()
            {
                Arc::clone(existing)
            } else {
                match Ss2022User::new(u.id, secret, kind) {
                    Ok(user) => Arc::new(user),
                    Err(err) => {
                        tracing::warn!("skip ss2022 user {}: {err}", u.id);
                        continue;
                    }
                }
            };
            by_uid.insert(u.id, Arc::clone(&entry));
            by_user_hash.insert(entry.user_hash, Arc::clone(&entry));
            users.push(entry);
        }

        Self {
            users,
            by_uid,
            by_user_hash,
        }
    }
}

/// Throttled inline self-GC interval for SS2022 UDP sessions (`60s`).
pub const SS2022_UDP_SELF_GC_INTERVAL: Duration = Duration::from_secs(60);
/// Default idle lifetime before inline self-GC evicts an inactive SS2022 UDP session (`300s`).
pub const SS2022_UDP_SESSION_MAX_IDLE: Duration = Duration::from_secs(300);

/// 128-packet sliding anti-replay window + server packet counter + monotonic activity timestamp
/// for an SS2022 UDP `ClientSessionID`.
#[derive(Debug)]
pub struct Ss2022UdpSessionState {
    pub uid: u32,
    pub client_session_id: u64,
    pub server_session_id: u64,
    pub server_packet_id: u64,
    pub last_active: Instant,
    max_client_packet_id: Option<u64>,
    window_bitmap: u128,
}

impl Ss2022UdpSessionState {
    pub fn new(uid: u32, client_session_id: u64) -> Self {
        let mut server_session_id = rand::random::<u64>();
        while server_session_id == client_session_id {
            server_session_id = rand::random::<u64>();
        }
        Self {
            uid,
            client_session_id,
            server_session_id,
            server_packet_id: 0,
            last_active: Instant::now(),
            max_client_packet_id: None,
            window_bitmap: 0,
        }
    }

    pub fn accept_packet_id(&mut self, pkt_id: u64) -> bool {
        let accepted = match self.max_client_packet_id {
            None => {
                self.max_client_packet_id = Some(pkt_id);
                self.window_bitmap = 1;
                true
            }
            Some(max_id) => {
                if pkt_id > max_id {
                    let shift = pkt_id - max_id;
                    if shift >= 128 {
                        self.window_bitmap = 1;
                    } else {
                        self.window_bitmap = (self.window_bitmap << shift) | 1;
                    }
                    self.max_client_packet_id = Some(pkt_id);
                    true
                } else {
                    let diff = max_id - pkt_id;
                    if diff >= 128 {
                        false
                    } else {
                        let mask = 1u128 << diff;
                        if (self.window_bitmap & mask) != 0 {
                            false
                        } else {
                            self.window_bitmap |= mask;
                            true
                        }
                    }
                }
            }
        };
        if accepted {
            self.last_active = Instant::now();
        }
        accepted
    }
}

#[inline]
pub(crate) fn canonical_peer_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical_ip(addr.ip()), addr.port())
}

/// Evicts SS2022 UDP sessions idle for `>= max_idle` and synchronously prunes invalidated
/// `client_session_id` mappings in `uid_last_session` and `peer_uid_last_session` without holding locks across maps.
pub fn evict_expired_ss2022_udp_sessions(
    udp_sessions: &DashMap<u64, Arc<Mutex<Ss2022UdpSessionState>>>,
    uid_last_session: &DashMap<u32, u64>,
    peer_uid_last_session: &DashMap<(SocketAddr, u32), u64>,
    max_idle: Duration,
) {
    let now = Instant::now();
    udp_sessions.retain(|_, state_arc| {
        now.saturating_duration_since(state_arc.lock().last_active) < max_idle
    });

    let stale_uids: Vec<(u32, u64)> = uid_last_session
        .iter()
        .filter_map(|r| {
            let sid = *r.value();
            (!udp_sessions.contains_key(&sid)).then_some((*r.key(), sid))
        })
        .collect();
    for (uid, stale_sid) in stale_uids {
        uid_last_session.remove_if(&uid, |_, &cur_sid| cur_sid == stale_sid);
    }

    let stale_peer_uids: Vec<((SocketAddr, u32), u64)> = peer_uid_last_session
        .iter()
        .filter_map(|r| {
            let sid = *r.value();
            (!udp_sessions.contains_key(&sid)).then_some((*r.key(), sid))
        })
        .collect();
    for (key, stale_sid) in stale_peer_uids {
        peer_uid_last_session.remove_if(&key, |_, &cur_sid| cur_sid == stale_sid);
    }
}

#[inline]
fn record_ss2022_fail(ban_tracker: &BanTracker, client_ip: IpAddr) {
    if ban_tracker.record_fail(client_ip) {
        tracing::warn!("{ERR_SS_IP_FORBIDDEN}: {client_ip}");
    }
}

/// Handles SIP022 Shadowsocks-2022 TCP inbound stream (both single-user and O(1) EIH multi-user).
pub async fn handle_ss2022_tcp_stream(
    kind: AeadCipherKind,
    server_i_psk: Option<&[u8]>,
    snap: &Ss2022UserSnapshot,
    replay_filter: &TimedExactReplayFilter,
    ban_tracker: &BanTracker,
    mut stream: BoxStream,
    mut meta: ConnectionMeta,
) -> Result<InboundOutcome> {
    let client_ip = meta.effective_client_ip();
    if ban_tracker.is_banned(client_ip) {
        tracing::warn!("{ERR_SS_IP_FORBIDDEN}: {client_ip}");
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            ERR_SS_IP_FORBIDDEN,
        ));
    }

    let salt_len = kind.salt_len();
    let use_eih = server_i_psk.is_some()
        && matches!(kind, AeadCipherKind::Aes128Gcm | AeadCipherKind::Aes256Gcm);
    let eih_len = if use_eih { 16 } else { 0 };
    // Fixed header chunk: [Type=0 (1B)][Timestamp: u64 BE (8B)][VarHeaderLen: u16 BE (2B)] + 16B Tag = 27B
    let fixed_chunk_len = 11 + AEAD_TAG_LEN;
    let initial_len = salt_len + eih_len + fixed_chunk_len;

    let mut wire_buf = SlidingReadBuf::with_capacity(4096);
    if let Err(e) = wire_buf.fill_exact(&mut stream, initial_len).await {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            return Err(AuthFailedWithStream::into_anyhow(
                stream,
                "truncated shadowsocks 2022 handshake",
            ));
        }
        return Err(e.into());
    }

    if ban_tracker.is_banned(client_ip) {
        tracing::warn!("{ERR_SS_IP_FORBIDDEN}: {client_ip}");
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            ERR_SS_IP_FORBIDDEN,
        ));
    }

    let request_salt = wire_buf.as_slice()[..salt_len].to_vec();
    let now_secs = unix_now_secs_u64();
    if replay_filter.check_readonly(&request_salt, now_secs) {
        record_ss2022_fail(ban_tracker, client_ip);
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            "shadowsocks 2022 salt replayed",
        ));
    }

    let user: Arc<Ss2022User> = if use_eih {
        let i_psk = server_i_psk.expect("checked use_eih");
        let mut identity_subkey = [0u8; 32];
        blake3_ss2022_identity_subkey(
            i_psk,
            &request_salt,
            &mut identity_subkey[..kind.key_len()],
        );
        let mut eih_block: [u8; 16] = wire_buf.as_slice()[salt_len..salt_len + 16]
            .try_into()
            .unwrap();
        aes_ecb_decrypt_block(&identity_subkey[..kind.key_len()], &mut eih_block)?;
        let Some(found) = snap.by_user_hash.get(&eih_block) else {
            record_ss2022_fail(ban_tracker, client_ip);
            return Err(AuthFailedWithStream::into_anyhow(
                stream,
                "no shadowsocks 2022 EIH user matched",
            ));
        };
        Arc::clone(found)
    } else if let Some(first_user) = snap.users.first() {
        Arc::clone(first_user)
    } else if let Some(i_psk) = server_i_psk {
        Arc::new(Ss2022User {
            uid: 0,
            raw_secret: String::new(),
            u_psk: i_psk.to_vec(),
            user_hash: ss2022_user_hash(i_psk),
        })
    } else {
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            "no shadowsocks 2022 user configured",
        ));
    };

    let mut session_subkey = [0u8; 32];
    blake3_ss2022_session_subkey(
        &user.u_psk,
        &request_salt,
        &mut session_subkey[..kind.key_len()],
    );
    let cipher = AeadCipher::new(kind, &session_subkey[..kind.key_len()])?;
    let mut nonce = vec![0u8; kind.nonce_len()];

    let Ok(fixed_plain) = cipher.open_in_place(
        &nonce,
        &[],
        &mut wire_buf.as_mut_slice()[salt_len + eih_len..initial_len],
    ) else {
        record_ss2022_fail(ban_tracker, client_ip);
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            "shadowsocks 2022 fixed header authentication failed",
        ));
    };
    increment_nonce_le(&mut nonce);

    if fixed_plain[0] != 0x00 {
        record_ss2022_fail(ban_tracker, client_ip);
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            "invalid shadowsocks 2022 request stream type",
        ));
    }
    let peer_ts = u64::from_be_bytes(fixed_plain[1..9].try_into().unwrap());
    if !is_ss2022_timestamp_valid(peer_ts, now_secs) {
        record_ss2022_fail(ban_tracker, client_ip);
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            "shadowsocks 2022 timestamp out of range",
        ));
    }
    let var_header_len = u16::from_be_bytes([fixed_plain[9], fixed_plain[10]]) as usize;
    wire_buf.consume(initial_len);
    if var_header_len < 7 {
        record_ss2022_fail(ban_tracker, client_ip);
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            "shadowsocks 2022 variable header too short",
        ));
    }

    let var_frame_len = var_header_len + AEAD_TAG_LEN;
    if let Err(e) = wire_buf.fill_exact(&mut stream, var_frame_len).await {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            return Err(AuthFailedWithStream::into_anyhow(
                stream,
                "truncated shadowsocks 2022 variable header",
            ));
        }
        return Err(e.into());
    }
    let Ok(var_plain) =
        cipher.open_in_place(&nonce, &[], &mut wire_buf.as_mut_slice()[..var_frame_len])
    else {
        record_ss2022_fail(ban_tracker, client_ip);
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            "shadowsocks 2022 variable header authentication failed",
        ));
    };
    increment_nonce_le(&mut nonce);

    // Variable header layout: `[SOCKS5 TargetAddr][PadLen: u16 BE][Padding (PadLen B)][InitialPayload]`
    let Ok((target, addr_len)) = TargetAddr::decode_socks5_slice(var_plain) else {
        record_ss2022_fail(ban_tracker, client_ip);
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            "invalid shadowsocks 2022 target address",
        ));
    };
    if var_plain.len() < addr_len + 2 {
        record_ss2022_fail(ban_tracker, client_ip);
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            "truncated shadowsocks 2022 padding length",
        ));
    }
    let pad_len = u16::from_be_bytes([var_plain[addr_len], var_plain[addr_len + 1]]) as usize;
    if pad_len > 900 || var_plain.len() < addr_len + 2 + pad_len {
        record_ss2022_fail(ban_tracker, client_ip);
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            "invalid shadowsocks 2022 padding length",
        ));
    }
    let payload_offset = addr_len + 2 + pad_len;
    let initial_payload = &var_plain[payload_offset..];
    // SIP022 anti-probing requirement: reject zero-padding empty-payload first frame!
    if pad_len == 0 && initial_payload.is_empty() {
        record_ss2022_fail(ban_tracker, client_ip);
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            "shadowsocks 2022 empty first frame without padding",
        ));
    }

    if !replay_filter.check_and_insert(&request_salt, now_secs) {
        return Err(AuthFailedWithStream::into_anyhow(
            stream,
            "shadowsocks 2022 salt replayed",
        ));
    }

    let initial_plain_buf = BytesMut::from(initial_payload);
    wire_buf.consume(var_frame_len);
    let leftover_wire = BytesMut::from(wire_buf.as_slice());

    ban_tracker.clear(client_ip);
    meta.user_id = Some(user.uid);
    meta.target = Some(target);

    let ss_stream = SsStream::new_ss2022_server(
        stream,
        kind,
        &user.u_psk,
        request_salt,
        cipher,
        nonce,
        initial_plain_buf,
        leftover_wire,
    )?;

    Ok(InboundOutcome::Stream {
        stream: Box::new(ss_stream),
        meta,
    })
}

/// Decrypts an inbound SIP022 Shadowsocks-2022 UDP packet 
/// enforcing [`BanTracker`] IP gating and failure accounting.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_ss2022_udp_packet(
    kind: AeadCipherKind,
    server_i_psk: Option<&[u8]>,
    snap: &Ss2022UserSnapshot,
    ban_tracker: &BanTracker,
    udp_sessions: &DashMap<u64, Arc<Mutex<Ss2022UdpSessionState>>>,
    uid_last_session: &DashMap<u32, u64>,
    peer_uid_last_session: &DashMap<(SocketAddr, u32), u64>,
    last_udp_gc: &Mutex<Instant>,
    wire_peer: Option<SocketAddr>,
    client_ip: IpAddr,
    packet: &[u8],
) -> Result<(u32, TargetAddr, Bytes)> {
    let client_ip = canonical_ip(client_ip);
    if ban_tracker.is_banned(client_ip) {
        bail!("{ERR_SS_IP_FORBIDDEN}");
    }

    let res = decrypt_ss2022_udp_packet_inner(
        kind,
        server_i_psk,
        snap,
        udp_sessions,
        uid_last_session,
        peer_uid_last_session,
        last_udp_gc,
        wire_peer,
        packet,
    );
    match res {
        Ok(ok) => {
            ban_tracker.clear(client_ip);
            Ok(ok)
        }
        Err((err, should_record_fail)) => {
            if should_record_fail {
                record_ss2022_fail(ban_tracker, client_ip);
            }
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn decrypt_ss2022_udp_packet_inner(
    kind: AeadCipherKind,
    server_i_psk: Option<&[u8]>,
    snap: &Ss2022UserSnapshot,
    udp_sessions: &DashMap<u64, Arc<Mutex<Ss2022UdpSessionState>>>,
    uid_last_session: &DashMap<u32, u64>,
    peer_uid_last_session: &DashMap<(SocketAddr, u32), u64>,
    last_udp_gc: &Mutex<Instant>,
    wire_peer: Option<SocketAddr>,
    packet: &[u8],
) -> std::result::Result<(u32, TargetAddr, Bytes), (anyhow::Error, bool)> {
    let now_secs = unix_now_secs_u64();

    if kind == AeadCipherKind::ChaCha20Poly1305 {
        if packet.len() < 24 + 16 + 11 + 7 + AEAD_TAG_LEN {
            return Err((anyhow!("shadowsocks 2022 chacha20 udp packet too short"), true));
        }
        let user = snap
            .users
            .first()
            .cloned()
            .ok_or_else(|| (anyhow!("no shadowsocks 2022 user configured"), true))?;
        let xcipher = AeadCipher::new(AeadCipherKind::XChaCha20Poly1305, &user.u_psk)
            .map_err(|e| (e, true))?;
        let plain = xcipher
            .open(&packet[..24], &[], &packet[24..])
            .map_err(|e| (e, true))?;
        if plain.len() < 16 + 11 + 7 {
            return Err((anyhow!("invalid shadowsocks 2022 chacha20 udp body"), true));
        }
        let client_session_id = u64::from_be_bytes(plain[0..8].try_into().unwrap());
        let packet_id = u64::from_be_bytes(plain[8..16].try_into().unwrap());
        let body = &plain[16..];
        let (addr, payload) =
            parse_ss2022_client_udp_body(body, now_secs).map_err(|e| (e, true))?;

        validate_and_record_udp_session(
            udp_sessions,
            uid_last_session,
            peer_uid_last_session,
            last_udp_gc,
            wire_peer,
            user.uid,
            client_session_id,
            packet_id,
        )?;
        return Ok((user.uid, addr, payload));
    }

    let use_eih = server_i_psk.is_some();
    let min_hdr = if use_eih { 32 } else { 16 };
    if packet.len() < min_hdr + 11 + 7 + AEAD_TAG_LEN {
        return Err((anyhow!("shadowsocks 2022 packet too short"), true));
    }

    let (user, sep_hdr): (Arc<Ss2022User>, [u8; 16]) = if use_eih {
        let i_psk = server_i_psk.expect("checked use_eih");
        let mut sep: [u8; 16] = packet[0..16].try_into().unwrap();
        aes_ecb_decrypt_block(i_psk, &mut sep).map_err(|e| (e, true))?;
        let mut eih: [u8; 16] = packet[16..32].try_into().unwrap();
        aes_ecb_decrypt_block(i_psk, &mut eih).map_err(|e| (e, true))?;
        for i in 0..16 {
            eih[i] ^= sep[i];
        }
        let found = snap
            .by_user_hash
            .get(&eih)
            .ok_or_else(|| (anyhow!("no shadowsocks user matches"), true))?;
        (Arc::clone(found), sep)
    } else {
        let first = snap
            .users
            .first()
            .ok_or_else(|| (anyhow!("no shadowsocks 2022 user configured"), true))?;
        let mut sep: [u8; 16] = packet[0..16].try_into().unwrap();
        aes_ecb_decrypt_block(&first.u_psk, &mut sep).map_err(|e| (e, true))?;
        (Arc::clone(first), sep)
    };

    let client_session_id = u64::from_be_bytes(sep_hdr[0..8].try_into().unwrap());
    let packet_id = u64::from_be_bytes(sep_hdr[8..16].try_into().unwrap());

    let mut subkey = [0u8; 32];
    blake3_ss2022_session_subkey(&user.u_psk, &sep_hdr[0..8], &mut subkey[..kind.key_len()]);
    let cipher = AeadCipher::new(kind, &subkey[..kind.key_len()]).map_err(|e| (e, true))?;
    let nonce = &sep_hdr[4..16]; // 12-byte nonce = [session_id_low32 || packet_id_be64]
    let plain = cipher
        .open(nonce, &[], &packet[min_hdr..])
        .map_err(|e| (e, true))?;

    let (addr, payload) =
        parse_ss2022_client_udp_body(&plain, now_secs).map_err(|e| (e, true))?;
    validate_and_record_udp_session(
        udp_sessions,
        uid_last_session,
        peer_uid_last_session,
        last_udp_gc,
        wire_peer,
        user.uid,
        client_session_id,
        packet_id,
    )?;

    Ok((user.uid, addr, payload))
}

fn parse_ss2022_client_udp_body(body: &[u8], now_secs: u64) -> Result<(TargetAddr, Bytes)> {
    if body.len() < 11 || body[0] != 0x00 {
        bail!("invalid shadowsocks 2022 packet");
    }
    let ts = u64::from_be_bytes(body[1..9].try_into().unwrap());
    if !is_ss2022_timestamp_valid(ts, now_secs) {
        bail!("shadowsocks 2022 timestamp out of range");
    }
    let pad_len = u16::from_be_bytes([body[9], body[10]]) as usize;
    if body.len() < 11 + pad_len + 7 {
        bail!("invalid shadowsocks 2022 udp padding");
    }
    let after_pad = &body[11 + pad_len..];
    let (addr, addr_len) = TargetAddr::decode_socks5_slice(after_pad)?;
    Ok((addr, Bytes::copy_from_slice(&after_pad[addr_len..])))
}

#[allow(clippy::too_many_arguments)]
fn validate_and_record_udp_session(
    udp_sessions: &DashMap<u64, Arc<Mutex<Ss2022UdpSessionState>>>,
    uid_last_session: &DashMap<u32, u64>,
    peer_uid_last_session: &DashMap<(SocketAddr, u32), u64>,
    last_udp_gc: &Mutex<Instant>,
    wire_peer: Option<SocketAddr>,
    uid: u32,
    client_session_id: u64,
    packet_id: u64,
) -> std::result::Result<(), (anyhow::Error, bool)> {
    let now = Instant::now();
    if let Some(mut last_gc) = last_udp_gc.try_lock()
        && now.saturating_duration_since(*last_gc) >= SS2022_UDP_SELF_GC_INTERVAL
    {
        *last_gc = now;
        drop(last_gc);
        evict_expired_ss2022_udp_sessions(
            udp_sessions,
            uid_last_session,
            peer_uid_last_session,
            SS2022_UDP_SESSION_MAX_IDLE,
        );
    }

    let entry = udp_sessions
        .entry(client_session_id)
        .or_insert_with(|| Arc::new(Mutex::new(Ss2022UdpSessionState::new(uid, client_session_id))))
        .clone();
    {
        let mut guard = entry.lock();
        if guard.uid != uid {
            return Err((anyhow!("shadowsocks datagram from another user"), true));
        }
        if !guard.accept_packet_id(packet_id) {
            // User AEAD authentication already succeeded; do NOT count lossy/reordered/duplicate
            // UDP packets against `BanTracker` so authenticated users cannot self-ban!
            return Err((anyhow!("shadowsocks salt replayed"), false));
        }
    }
    if let Some(peer) = wire_peer {
        peer_uid_last_session.insert((canonical_peer_addr(peer), uid), client_session_id);
    }
    uid_last_session.insert(uid, client_session_id);
    Ok(())
}

/// Encrypts a server->client SIP022 Shadowsocks-2022 UDP response packet.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_ss2022_udp_packet(
    kind: AeadCipherKind,
    user: &Ss2022User,
    udp_sessions: &DashMap<u64, Arc<Mutex<Ss2022UdpSessionState>>>,
    uid_last_session: &DashMap<u32, u64>,
    peer_uid_last_session: &DashMap<(SocketAddr, u32), u64>,
    wire_peer: Option<SocketAddr>,
    target: &TargetAddr,
    payload: &[u8],
) -> Result<Bytes> {
    let client_session_id = wire_peer
        .and_then(|peer| {
            peer_uid_last_session
                .get(&(canonical_peer_addr(peer), user.uid))
                .map(|r| *r)
        })
        .filter(|sid| udp_sessions.contains_key(sid))
        .or_else(|| uid_last_session.get(&user.uid).map(|r| *r))
        .unwrap_or(0);
    let (server_session_id, server_packet_id) = if let Some(sess) = udp_sessions.get(&client_session_id)
    {
        let mut g = sess.lock();
        g.last_active = Instant::now();
        let pid = g.server_packet_id;
        g.server_packet_id = g.server_packet_id.wrapping_add(1);
        (g.server_session_id, pid)
    } else {
        (rand::random::<u64>(), 0)
    };

    let now_secs = unix_now_secs_u64();

    if kind == AeadCipherKind::ChaCha20Poly1305 {
        let mut nonce24 = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut nonce24);
        let mut body = BytesMut::with_capacity(64 + payload.len());
        body.put_u64(server_session_id);
        body.put_u64(server_packet_id);
        body.put_u8(0x01); // server->client header type
        body.put_u64(now_secs);
        body.put_u64(client_session_id);
        body.put_u16(0); // padding_len = 0
        target.encode_socks5(&mut body)?;
        body.extend_from_slice(payload);

        let xcipher = AeadCipher::new(AeadCipherKind::XChaCha20Poly1305, &user.u_psk)?;
        let mut out = BytesMut::with_capacity(24 + body.len() + AEAD_TAG_LEN);
        out.extend_from_slice(&nonce24);
        out.extend_from_slice(&body);
        let tag = xcipher.seal_in_place_separate_tag(&nonce24, &[], &mut out[24..])?;
        out.extend_from_slice(&tag);
        return Ok(out.freeze());
    }

    let mut sep_hdr = [0u8; 16];
    sep_hdr[0..8].copy_from_slice(&server_session_id.to_be_bytes());
    sep_hdr[8..16].copy_from_slice(&server_packet_id.to_be_bytes());

    let mut subkey = [0u8; 32];
    blake3_ss2022_session_subkey(&user.u_psk, &sep_hdr[0..8], &mut subkey[..kind.key_len()]);
    let cipher = AeadCipher::new(kind, &subkey[..kind.key_len()])?;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&sep_hdr[4..16]);

    // Server->client AES-ECB separate header is encrypted with user's `uPSK` (no EIH on downlink)
    let mut enc_sep = sep_hdr;
    aes_ecb_encrypt_block(&user.u_psk, &mut enc_sep)?;

    let mut body = BytesMut::with_capacity(48 + payload.len());
    body.put_u8(0x01);
    body.put_u64(now_secs);
    body.put_u64(client_session_id);
    body.put_u16(0); // pad_len = 0
    target.encode_socks5(&mut body)?;
    body.extend_from_slice(payload);

    let mut out = BytesMut::with_capacity(16 + body.len() + AEAD_TAG_LEN);
    out.extend_from_slice(&enc_sep);
    out.extend_from_slice(&body);
    let tag = cipher.seal_in_place_separate_tag(&nonce, &[], &mut out[16..])?;
    out.extend_from_slice(&tag);
    Ok(out.freeze())
}
