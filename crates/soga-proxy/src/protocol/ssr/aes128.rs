use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use bytes::{BufMut, Bytes, BytesMut};
use rand::{Rng, RngCore};
use smallvec::SmallVec;

use super::SsrUser;
use super::auth::{SsrAuthData, SsrMacKind, md5_user_key, ssr_unix_now_u32, ssr_unix_now_u64};
use crate::TargetAddr;
use crate::buffer::SlidingReadBuf;

pub const SSR_AES128_MAX_CHUNK_PAYLOAD: usize = 8000;

/// Stateful post-handshake chunk framing for SSR `auth_aes128_md5` and `auth_aes128_sha1`.
pub struct AuthAes128Codec {
    mac_kind: SsrMacKind,
    read_base_key: Vec<u8>,
    read_pack_id: u32,
    write_base_key: Vec<u8>,
    write_pack_id: u32,
    pending_read_size: Option<usize>,
}

impl AuthAes128Codec {
    pub fn new(
        mac_kind: SsrMacKind,
        read_iv: &[u8],
        write_iv: &[u8],
        user_key: &[u8],
        initial_read_pack_id: u32,
        initial_write_pack_id: u32,
    ) -> Self {
        let mut read_base_key = Vec::with_capacity(read_iv.len() + user_key.len() + 4);
        read_base_key.extend_from_slice(read_iv);
        read_base_key.extend_from_slice(user_key);
        read_base_key.extend_from_slice(&0u32.to_le_bytes());

        let mut write_base_key = Vec::with_capacity(write_iv.len() + user_key.len() + 4);
        write_base_key.extend_from_slice(write_iv);
        write_base_key.extend_from_slice(user_key);
        write_base_key.extend_from_slice(&0u32.to_le_bytes());

        Self {
            mac_kind,
            read_base_key,
            read_pack_id: initial_read_pack_id,
            write_base_key,
            write_pack_id: initial_write_pack_id,
            pending_read_size: None,
        }
    }

    pub fn set_read_iv(&mut self, read_iv: &[u8], user_key: &[u8]) {
        self.read_base_key.clear();
        self.read_base_key.extend_from_slice(read_iv);
        self.read_base_key.extend_from_slice(user_key);
        self.read_base_key.extend_from_slice(&0u32.to_le_bytes());
    }

    /// Encodes one chunk (`<= 8000` bytes):
    /// `[size: u16 LE][head_mac: 2B][rand_len = 0x01: 1B][payload][tail_mac: 4B]`.
    pub fn encode_chunk(&mut self, payload: &[u8], dst: &mut BytesMut) -> Result<()> {
        let total_size = payload.len() + 9;
        if total_size > usize::from(u16::MAX) {
            bail!("ssr aes128 chunk too large: {total_size}");
        }

        let klen = self.write_base_key.len();
        self.write_base_key[klen - 4..].copy_from_slice(&self.write_pack_id.to_le_bytes());
        self.write_pack_id = self.write_pack_id.wrapping_add(1);

        let frame_start = dst.len();
        let size_bytes = (total_size as u16).to_le_bytes();
        let head_mac = self.mac_kind.compute(&self.write_base_key, &[&size_bytes]);

        dst.extend_from_slice(&size_bytes);
        dst.extend_from_slice(&head_mac[..2]);
        dst.put_u8(0x01); // 1-byte random padding field (`rand_len = 1`, 0 extra bytes)
        dst.extend_from_slice(payload);

        let tail_mac = self
            .mac_kind
            .compute(&self.write_base_key, &[&dst[frame_start..]]);
        dst.extend_from_slice(&tail_mac[..4]);
        Ok(())
    }

    pub fn encode_payload(&mut self, mut data: &[u8], dst: &mut BytesMut) -> Result<()> {
        while !data.is_empty() {
            let n = data.len().min(SSR_AES128_MAX_CHUNK_PAYLOAD);
            self.encode_chunk(&data[..n], dst)?;
            data = &data[n..];
        }
        Ok(())
    }

    #[inline]
    pub const fn has_partial_frame(&self) -> bool {
        self.pending_read_size.is_some()
    }

    pub fn decode_next_from_sliding(
        &mut self,
        src: &mut SlidingReadBuf,
        dst: &mut SlidingReadBuf,
    ) -> Result<bool> {
        let frame_size = match self.pending_read_size {
            Some(sz) => sz,
            None => {
                if src.len() < 4 {
                    return Ok(false);
                }
                let head = &src.as_slice()[..4];
                let klen = self.read_base_key.len();
                self.read_base_key[klen - 4..].copy_from_slice(&self.read_pack_id.to_le_bytes());
                let head_mac = self.mac_kind.compute(&self.read_base_key, &[&head[0..2]]);
                if head_mac[0..2] != head[2..4] {
                    bail!("ssr frame mismatch");
                }
                let sz = usize::from(u16::from_le_bytes([head[0], head[1]]));
                if !(9..=0x4000).contains(&sz) {
                    bail!("ssr frame too long");
                }
                self.pending_read_size = Some(sz);
                sz
            }
        };

        if src.len() < frame_size {
            return Ok(false);
        }

        self.pending_read_size = None;
        let frame = &src.as_slice()[..frame_size];

        let klen = self.read_base_key.len();
        self.read_base_key[klen - 4..].copy_from_slice(&self.read_pack_id.to_le_bytes());
        self.read_pack_id = self.read_pack_id.wrapping_add(1);

        let expected_tail = self
            .mac_kind
            .compute(&self.read_base_key, &[&frame[..frame_size - 4]]);
        if expected_tail[..4] != frame[frame_size - 4..] {
            bail!("ssr aes128 chunk tail mac mismatch");
        }

        let rand_first = frame[4];
        let rand_total = if rand_first < 128 {
            usize::from(rand_first)
        } else {
            if frame_size < 11 {
                bail!("ssr aes128 extended padding truncated");
            }
            usize::from(u16::from_le_bytes([frame[5], frame[6]]))
        };
        if 4 + rand_total + 4 > frame_size {
            bail!("ssr aes128 padding overflows frame size");
        }

        let payload_start = 4 + rand_total;
        let payload_end = frame_size - 4;
        if payload_end > payload_start {
            dst.extend_from_slice(&frame[payload_start..payload_end]);
        }
        src.consume(frame_size);
        Ok(true)
    }

    pub fn decode_next_chunk(&mut self, src: &mut BytesMut) -> Result<Option<Bytes>> {
        let frame_size = match self.pending_read_size {
            Some(sz) => sz,
            None => {
                if src.len() < 4 {
                    return Ok(None);
                }
                let klen = self.read_base_key.len();
                self.read_base_key[klen - 4..].copy_from_slice(&self.read_pack_id.to_le_bytes());
                let head_mac = self.mac_kind.compute(&self.read_base_key, &[&src[0..2]]);
                if head_mac[0..2] != src[2..4] {
                    bail!("ssr frame mismatch");
                }
                let sz = usize::from(u16::from_le_bytes([src[0], src[1]]));
                if !(9..=0x4000).contains(&sz) {
                    bail!("ssr frame too long");
                }
                self.pending_read_size = Some(sz);
                sz
            }
        };

        if src.len() < frame_size {
            return Ok(None);
        }

        self.pending_read_size = None;
        let frame = src.split_to(frame_size);

        let klen = self.read_base_key.len();
        self.read_base_key[klen - 4..].copy_from_slice(&self.read_pack_id.to_le_bytes());
        self.read_pack_id = self.read_pack_id.wrapping_add(1);

        let expected_tail = self
            .mac_kind
            .compute(&self.read_base_key, &[&frame[..frame_size - 4]]);
        if expected_tail[..4] != frame[frame_size - 4..] {
            bail!("ssr aes128 chunk tail mac mismatch");
        }

        // Parse variable random-padding field starting at offset 4
        let rand_first = frame[4];
        let rand_total = if rand_first < 128 {
            usize::from(rand_first)
        } else {
            if frame_size < 11 {
                bail!("ssr aes128 extended padding truncated");
            }
            usize::from(u16::from_le_bytes([frame[5], frame[6]]))
        };
        if 4 + rand_total + 4 > frame_size {
            bail!("ssr aes128 padding overflows frame size");
        }

        let payload_start = 4 + rand_total;
        let payload_end = frame_size - 4;
        Ok(Some(frame.freeze().slice(payload_start..payload_end)))
    }
}

/// Encodes the client's first `auth_aes128_md5` / `auth_aes128_sha1` handshake frame:
/// - 7-byte header: `[check_head (1B)] [mac0[0..6] (6B)]` where `mac0 = HMAC(client_iv || node_key, &[check_head])`
/// - 4-byte O(1) obfuscated UID: `(uid ^ u32_le(mac0[6..10])).to_le_bytes()`
/// - 16-byte AES-128 `AuthData` encrypted under `user_md5_key`
/// - 4-byte header MAC: `HMAC(client_iv || user_md5_key, &hdr[7..27])[0..4]`
/// - `[random_padding (rand_len B)] [initial_payload] [4B packet_mac]`
pub fn encode_client_first_frame(
    mac_kind: SsrMacKind,
    client_iv: &[u8],
    node_key: &[u8],
    uid: u32,
    user_password: &str,
    client_id: u32,
    connection_id: u32,
    initial_payload: &[u8],
) -> Result<(BytesMut, [u8; 16])> {
    let user_md5 = md5_user_key(user_password);
    let rand_len: u16 = rand::thread_rng().gen_range(1..=32);
    let pack_len = 31 + usize::from(rand_len) + initial_payload.len() + 4;
    if pack_len > usize::from(u16::MAX) {
        bail!("ssr initial handshake packet too large");
    }

    let mut node_mac_key = Vec::with_capacity(client_iv.len() + node_key.len());
    node_mac_key.extend_from_slice(client_iv);
    node_mac_key.extend_from_slice(node_key);

    let mut user_mac_key = Vec::with_capacity(client_iv.len() + 16);
    user_mac_key.extend_from_slice(client_iv);
    user_mac_key.extend_from_slice(&user_md5);

    let check_head: u8 = rand::random();
    let mac0 = mac_kind.compute(&node_mac_key, &[&[check_head]]);
    let uid_mask = u32::from_le_bytes(mac0[6..10].try_into().unwrap());
    let uid_enc = (uid ^ uid_mask).to_le_bytes();

    let auth_data = SsrAuthData {
        utc_time: ssr_unix_now_u32(),
        client_id,
        connection_id,
        pack_or_overhead: pack_len as u16,
        rand_or_reserve: rand_len,
    };
    let enc_auth = auth_data.encrypt(&user_md5, mac_kind.salt_str())?;

    let mut out = BytesMut::with_capacity(pack_len);
    out.put_u8(check_head);
    out.extend_from_slice(&mac0[0..6]);
    out.extend_from_slice(&uid_enc);
    out.extend_from_slice(&enc_auth);

    let part2_mac = mac_kind.compute(&user_mac_key, &[&out[7..27]]);
    out.extend_from_slice(&part2_mac[0..4]);

    let pad_start = out.len();
    out.resize(pad_start + usize::from(rand_len), 0);
    rand::thread_rng().fill_bytes(&mut out[pad_start..]);

    out.extend_from_slice(initial_payload);

    let full_mac = mac_kind.compute(&user_mac_key, &[&out[..]]);
    out.extend_from_slice(&full_mac[0..4]);

    Ok((out, user_md5))
}

pub struct DecodedAes128Handshake {
    pub uid: u32,
    pub client_id: u32,
    pub user_key: SmallVec<[u8; 32]>,
    pub initial_payload: BytesMut,
}

/// Decodes the 31-byte SSR `auth_aes128_*` header with **O(1) 4-byte UID extraction** from the 7-byte header MAC,
/// then verifies and extracts the initial payload once `pack_len` bytes are buffered.
pub fn try_decode_server_first_frame(
    mac_kind: SsrMacKind,
    client_iv: &[u8],
    node_key: &[u8],
    users_by_uid: &HashMap<u32, Arc<SsrUser>>,
    decrypted_buf: &mut BytesMut,
) -> Result<Option<DecodedAes128Handshake>> {
    try_decode_server_first_frame_with_fallback(
        mac_kind,
        client_iv,
        node_key,
        users_by_uid,
        None,
        decrypted_buf,
    )
}

/// Decodes the 31-byte SSR `auth_aes128_*` header, supporting optional `single_port_mode`
/// `obfs_host` UID fallback when `protocol_param` is omitted.
pub fn try_decode_server_first_frame_with_fallback(
    mac_kind: SsrMacKind,
    client_iv: &[u8],
    node_key: &[u8],
    users_by_uid: &HashMap<u32, Arc<SsrUser>>,
    fallback_obfs_uid: Option<u32>,
    decrypted_buf: &mut BytesMut,
) -> Result<Option<DecodedAes128Handshake>> {
    if decrypted_buf.len() < 31 {
        return Ok(None);
    }

    let mut node_mac_key = Vec::with_capacity(client_iv.len() + node_key.len());
    node_mac_key.extend_from_slice(client_iv);
    node_mac_key.extend_from_slice(node_key);

    // 1. Verify 7-byte Part 1 header: `[check_head (1B)] [mac0[0..6] (6B)]`
    let mac0 = mac_kind.compute(&node_mac_key, &[&decrypted_buf[0..1]]);
    if mac0[0..6] != decrypted_buf[1..7] {
        bail!("ssr auth header mismatch");
    }

    // 2. O(1) 4-byte UID extraction using `mac0[6..10]` mask, plus optional `obfs_host` fallback
    let uid_mask = u32::from_le_bytes(mac0[6..10].try_into().unwrap());
    let raw_uid_field = u32::from_le_bytes(decrypted_buf[7..11].try_into().unwrap());
    let raw_uid = raw_uid_field ^ uid_mask;

    let mut candidates: SmallVec<[(u32, &[u8]); 3]> = SmallVec::new();
    if let Some(user) = users_by_uid.get(&raw_uid) {
        candidates.push((raw_uid, &user.md5_password));
    }
    if let Some(h_uid) = fallback_obfs_uid {
        if h_uid != raw_uid
            && let Some(h_user) = users_by_uid.get(&h_uid)
        {
            candidates.push((h_uid, &h_user.md5_password));
        }
        candidates.push((h_uid, node_key));
    }

    if candidates.is_empty() {
        bail!("no ssr user with id {raw_uid}");
    }

    let enc_auth: &[u8; 16] = decrypted_buf[11..27].try_into().unwrap();
    let now_secs = ssr_unix_now_u64();
    let mut matched: Option<(u32, &[u8], Vec<u8>, SsrAuthData)> = None;
    let mut last_err = None;

    for (cand_uid, cand_key) in candidates {
        let mut user_mac_key = Vec::with_capacity(client_iv.len() + cand_key.len());
        user_mac_key.extend_from_slice(client_iv);
        user_mac_key.extend_from_slice(cand_key);

        let part2_mac = mac_kind.compute(&user_mac_key, &[&decrypted_buf[7..27]]);
        if part2_mac[0..4] != decrypted_buf[27..31] {
            continue;
        }
        match SsrAuthData::decrypt_and_verify(enc_auth, cand_key, mac_kind.salt_str(), now_secs) {
            Ok(ad) => {
                matched = Some((cand_uid, cand_key, user_mac_key, ad));
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }

    let Some((uid, user_key_slice, user_mac_key, auth_data)) = matched else {
        if let Some(e) = last_err {
            return Err(e);
        }
        bail!("ssr auth header mismatch");
    };

    let pack_len = usize::from(auth_data.pack_or_overhead);
    let rand_len = usize::from(auth_data.rand_or_reserve);
    if pack_len < 35 + rand_len || pack_len > 0x4000 {
        bail!("invalid first ssr frame length: {pack_len}");
    }

    if decrypted_buf.len() < pack_len {
        return Ok(None);
    }

    let first_pack = decrypted_buf.split_to(pack_len);
    let expected_full_mac = mac_kind.compute(&user_mac_key, &[&first_pack[..pack_len - 4]]);
    if expected_full_mac[0..4] != first_pack[pack_len - 4..] {
        bail!("ssr first frame mac mismatch");
    }

    let initial_payload = BytesMut::from(&first_pack[31 + rand_len..pack_len - 4]);
    Ok(Some(DecodedAes128Handshake {
        uid,
        client_id: auth_data.client_id,
        user_key: SmallVec::from_slice(user_key_slice),
        initial_payload,
    }))
}

/// Encodes a client->server SSR `auth_aes128_*` UDP payload (inside outer stream cipher):
/// `[UID_LE (4B)][SOCKS5 TargetAddr][Payload][4B HMAC(user_md5_key,..)]`.
pub fn encode_aes128_udp_client(
    mac_kind: SsrMacKind,
    uid: u32,
    user_md5_key: &[u8; 16],
    target: &TargetAddr,
    payload: &[u8],
) -> Result<BytesMut> {
    let mut buf = BytesMut::with_capacity(4 + 32 + payload.len() + 4);
    buf.put_u32_le(uid);
    target.encode_socks5(&mut buf)?;
    buf.extend_from_slice(payload);
    let mac = mac_kind.compute(user_md5_key, &[&buf]);
    buf.extend_from_slice(&mac[0..4]);
    Ok(buf)
}

/// Decodes a client->server SSR `auth_aes128_*` UDP payload with O(1) UID lookup.
pub fn decode_aes128_udp_server(
    mac_kind: SsrMacKind,
    users_by_uid: &HashMap<u32, Arc<SsrUser>>,
    decrypted_body: &[u8],
) -> Result<(u32, TargetAddr, Bytes)> {
    if decrypted_body.len() < 4 + 7 + 4 {
        bail!("ssr aes128 udp packet too short");
    }
    let uid = u32::from_le_bytes(decrypted_body[0..4].try_into().unwrap());
    let user = users_by_uid
        .get(&uid)
        .ok_or_else(|| anyhow!("no ssr user with id {uid}"))?;
    let body_end = decrypted_body.len() - 4;
    let mac = mac_kind.compute(&user.md5_password, &[&decrypted_body[..body_end]]);
    if mac[0..4] != decrypted_body[body_end..] {
        bail!("ssr aes128 udp mac mismatch");
    }
    let (addr, consumed) = TargetAddr::decode_socks5_slice(&decrypted_body[4..body_end])?;
    Ok((
        uid,
        addr,
        Bytes::copy_from_slice(&decrypted_body[4 + consumed..body_end]),
    ))
}

/// Encodes a server->client SSR `auth_aes128_*` UDP response payload (`[SOCKS5 TargetAddr][Payload][4B HMAC(node_key,..)]`).
pub fn encode_aes128_udp_server(
    mac_kind: SsrMacKind,
    node_key: &[u8],
    target: &TargetAddr,
    payload: &[u8],
) -> Result<BytesMut> {
    let mut buf = BytesMut::with_capacity(32 + payload.len() + 4);
    target.encode_socks5(&mut buf)?;
    buf.extend_from_slice(payload);
    let mac = mac_kind.compute(node_key, &[&buf]);
    buf.extend_from_slice(&mac[0..4]);
    Ok(buf)
}

pub fn decode_aes128_udp_client(
    mac_kind: SsrMacKind,
    node_key: &[u8],
    decrypted_body: &[u8],
) -> Result<(TargetAddr, Bytes)> {
    if decrypted_body.len() < 7 + 4 {
        bail!("ssr aes128 udp response too short");
    }
    let body_end = decrypted_body.len() - 4;
    let mac = mac_kind.compute(node_key, &[&decrypted_body[..body_end]]);
    if mac[0..4] != decrypted_body[body_end..] {
        bail!("ssr aes128 udp response mac mismatch");
    }
    let (addr, consumed) = TargetAddr::decode_socks5_slice(&decrypted_body[..body_end])?;
    Ok((
        addr,
        Bytes::copy_from_slice(&decrypted_body[consumed..body_end]),
    ))
}
