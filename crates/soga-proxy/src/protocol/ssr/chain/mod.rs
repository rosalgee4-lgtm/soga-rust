pub mod padding;

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use bytes::{BufMut, Bytes, BytesMut};
use rand::RngCore;
use smallvec::SmallVec;
use soga_crypto::aead::hmac_md5;
use soga_crypto::stream::StreamCipher;

use self::padding::{AuthChainVariant, ChainPaddingShaper};
use super::SsrUser;
use super::auth::{
    SsrAuthData, SsrMacKind, derive_ssr_chain_rc4, ssr_unix_now_u32, ssr_unix_now_u64,
};
use crate::TargetAddr;
use crate::buffer::SlidingReadBuf;

pub const SSR_CHAIN_DEFAULT_OVERHEAD: u16 = 4;
pub const SSR_CHAIN_DEFAULT_TCP_MSS: u16 = 1460;

/// Stateful bidirectional chunk codec for SSR `auth_chain_a` through `auth_chain_f`.
pub struct AuthChainCodec {
    is_server: bool,
    tcp_mss: u16,
    max_chunk_payload: usize,
    shaper: ChainPaddingShaper,
    user_key: Vec<u8>,
    read_rc4: StreamCipher,
    read_last_hash: [u8; 16],
    read_pack_id: u32,
    pending_read_frame: Option<(usize, usize, usize)>, // (data_len, total_pad, front_pad)
    write_rc4: StreamCipher,
    write_last_hash: [u8; 16],
    write_pack_id: u32,
}

impl AuthChainCodec {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        is_server: bool,
        variant: AuthChainVariant,
        node_key: &[u8],
        user_key: &[u8],
        read_init_hash: [u8; 16],
        write_init_hash: [u8; 16],
        overhead: u16,
        tcp_mss: u16,
        chain_f_interval_secs: u64,
    ) -> Result<Self> {
        let shaper = ChainPaddingShaper::new(variant, node_key, overhead, chain_f_interval_secs);
        // SSR `auth_chain_a`..`f`: both uplink and downlink RC4 stream ciphers are
        // derived from `Base64(user_key) + Base64(first_mac)` (`last_client_hash`), while
        // per-chunk length masking and padding PRNGs chain from `read_init_hash` / `write_init_hash`.
        let client_init_hash = if is_server {
            &read_init_hash
        } else {
            &write_init_hash
        };
        let read_rc4 = derive_ssr_chain_rc4(user_key, client_init_hash)?;
        let write_rc4 = derive_ssr_chain_rc4(user_key, client_init_hash)?;
        let max_chunk_payload = usize::from(tcp_mss.max(512))
            .saturating_sub(usize::from(overhead))
            .max(256)
            .min(2800);

        Ok(Self {
            is_server,
            tcp_mss: tcp_mss.max(512),
            max_chunk_payload,
            shaper,
            user_key: user_key.to_vec(),
            read_rc4,
            read_last_hash: read_init_hash,
            read_pack_id: 1,
            pending_read_frame: None,
            write_rc4,
            write_last_hash: write_init_hash,
            write_pack_id: 1,
        })
    }

    fn encode_single_chunk(
        &mut self,
        prefix: &[u8],
        payload: &[u8],
        dst: &mut BytesMut,
    ) -> Result<()> {
        let data_len = prefix.len() + payload.len();
        if data_len > usize::from(u16::MAX) {
            bail!("ssr auth_chain chunk exceeds u16 limit");
        }
        let (total_pad, front_pad) =
            self.shaper.compute_frame_padding(&self.write_last_hash, data_len);
        let back_pad = total_pad - front_pad;

        let len_mask = u16::from_le_bytes([self.write_last_hash[14], self.write_last_hash[15]]);
        let wire_len = (data_len as u16) ^ len_mask;

        let frame_start = dst.len();
        dst.reserve(2 + total_pad + data_len + 2);
        dst.put_u16_le(wire_len);

        if front_pad > 0 {
            let p = dst.len();
            dst.resize(p + front_pad, 0);
            rand::thread_rng().fill_bytes(&mut dst[p..]);
        }

        let enc_start = dst.len();
        dst.extend_from_slice(prefix);
        dst.extend_from_slice(payload);
        self.write_rc4.try_apply(&mut dst[enc_start..])?;

        if back_pad > 0 {
            let p = dst.len();
            dst.resize(p + back_pad, 0);
            rand::thread_rng().fill_bytes(&mut dst[p..]);
        }

        let mut mac_key: SmallVec<[u8; 64]> = SmallVec::with_capacity(self.user_key.len() + 4);
        mac_key.extend_from_slice(&self.user_key);
        mac_key.extend_from_slice(&self.write_pack_id.to_le_bytes());
        self.write_pack_id = self.write_pack_id.wrapping_add(1);

        let new_hash = hmac_md5(&mac_key, &dst[frame_start..]);
        self.write_last_hash = new_hash;
        dst.extend_from_slice(&new_hash[0..2]);
        Ok(())
    }

    #[inline]
    pub const fn has_partial_frame(&self) -> bool {
        self.pending_read_frame.is_some()
    }

    pub fn decode_next_from_sliding(
        &mut self,
        src: &mut SlidingReadBuf,
        dst: &mut SlidingReadBuf,
    ) -> Result<bool> {
        let (data_len, total_pad, front_pad) = match self.pending_read_frame {
            Some(t) => t,
            None => {
                if src.len() < 2 {
                    return Ok(false);
                }
                let head = src.as_slice();
                let wire_u16 = u16::from_le_bytes([head[0], head[1]]);
                let mask = u16::from_le_bytes([self.read_last_hash[14], self.read_last_hash[15]]);
                let dlen = usize::from(wire_u16 ^ mask);
                if dlen > 0x4000 {
                    bail!("ssr frame too long");
                }
                let (tpad, fpad) = self.shaper.compute_frame_padding(&self.read_last_hash, dlen);
                let tup = (dlen, tpad, fpad);
                self.pending_read_frame = Some(tup);
                tup
            }
        };

        let full_frame_len = 2 + total_pad + data_len + 2;
        if src.len() < full_frame_len {
            return Ok(false);
        }

        self.pending_read_frame = None;

        let mut mac_key: SmallVec<[u8; 64]> = SmallVec::with_capacity(self.user_key.len() + 4);
        mac_key.extend_from_slice(&self.user_key);
        mac_key.extend_from_slice(&self.read_pack_id.to_le_bytes());
        let is_first_read_pack = self.read_pack_id == 1;
        self.read_pack_id = self.read_pack_id.wrapping_add(1);

        let new_hash = hmac_md5(&mac_key, &src.as_slice()[..full_frame_len - 2]);
        if new_hash[0..2] != src.as_slice()[full_frame_len - 2..full_frame_len] {
            bail!("ssr frame mismatch");
        }
        self.read_last_hash = new_hash;

        let data_start = 2 + front_pad;
        let data_end = data_start + data_len;
        self.read_rc4
            .try_apply(&mut src.as_mut_slice()[data_start..data_end])?;

        let plain_start = if !self.is_server && is_first_read_pack {
            if data_len < 2 {
                bail!("ssr auth_chain first server chunk missing 2B tcp_mss");
            }
            data_start + 2
        } else {
            data_start
        };
        if data_end > plain_start {
            dst.extend_from_slice(&src.as_slice()[plain_start..data_end]);
        }
        src.consume(full_frame_len);
        Ok(true)
    }

    pub fn encode_payload(&mut self, mut data: &[u8], dst: &mut BytesMut) -> Result<()> {
        if self.is_server && self.write_pack_id == 1 {
            // First server->client chunk prepends 2-byte `tcp_mss` ( L140869)
            let mss_prefix = self.tcp_mss.to_le_bytes();
            let first_take = data.len().min(self.max_chunk_payload.saturating_sub(2));
            self.encode_single_chunk(&mss_prefix, &data[..first_take], dst)?;
            data = &data[first_take..];
        } else if data.is_empty() {
            return Ok(());
        }

        while !data.is_empty() {
            let take = data.len().min(self.max_chunk_payload);
            self.encode_single_chunk(&[], &data[..take], dst)?;
            data = &data[take..];
        }
        Ok(())
    }

    pub fn decode_next_chunk(&mut self, src: &mut BytesMut) -> Result<Option<Bytes>> {
        let (data_len, total_pad, front_pad) = match self.pending_read_frame {
            Some(t) => t,
            None => {
                if src.len() < 2 {
                    return Ok(None);
                }
                let wire_u16 = u16::from_le_bytes([src[0], src[1]]);
                let mask = u16::from_le_bytes([self.read_last_hash[14], self.read_last_hash[15]]);
                let dlen = usize::from(wire_u16 ^ mask);
                if dlen > 0x4000 {
                    bail!("ssr frame too long");
                }
                let (tpad, fpad) = self.shaper.compute_frame_padding(&self.read_last_hash, dlen);
                let tup = (dlen, tpad, fpad);
                self.pending_read_frame = Some(tup);
                tup
            }
        };

        let full_frame_len = 2 + total_pad + data_len + 2;
        if src.len() < full_frame_len {
            return Ok(None);
        }

        self.pending_read_frame = None;
        let mut frame = src.split_to(full_frame_len);

        let mut mac_key = Vec::with_capacity(self.user_key.len() + 4);
        mac_key.extend_from_slice(&self.user_key);
        mac_key.extend_from_slice(&self.read_pack_id.to_le_bytes());
        let is_first_read_pack = self.read_pack_id == 1;
        self.read_pack_id = self.read_pack_id.wrapping_add(1);

        let new_hash = hmac_md5(&mac_key, &frame[..full_frame_len - 2]);
        if new_hash[0..2] != frame[full_frame_len - 2..] {
            bail!("ssr frame mismatch");
        }
        self.read_last_hash = new_hash;

        let data_start = 2 + front_pad;
        let data_end = data_start + data_len;
        self.read_rc4
            .try_apply(&mut frame[data_start..data_end])?;

        let mut plain_slice = frame.freeze().slice(data_start..data_end);
        if !self.is_server && is_first_read_pack {
            if plain_slice.len() < 2 {
                bail!("ssr auth_chain first server chunk missing 2B tcp_mss");
            }
            let _peer_mss = u16::from_le_bytes([plain_slice[0], plain_slice[1]]);
            plain_slice = plain_slice.slice(2..);
        }

        Ok(Some(plain_slice))
    }
}

/// Encodes the 36-byte client handshake header + initial encrypted chunk for `auth_chain_a`..`auth_chain_f`.
#[allow(clippy::too_many_arguments)]
pub fn encode_chain_client_handshake(
    variant: AuthChainVariant,
    client_iv: &[u8],
    node_key: &[u8],
    uid: u32,
    user_password: &str,
    client_id: u32,
    connection_id: u32,
    overhead: u16,
    tcp_mss: u16,
    chain_f_interval_secs: u64,
    initial_payload: &[u8],
) -> Result<(BytesMut, AuthChainCodec)> {
    encode_chain_client_handshake_with_key(
        variant,
        client_iv,
        node_key,
        uid,
        user_password.as_bytes(),
        client_id,
        connection_id,
        overhead,
        tcp_mss,
        chain_f_interval_secs,
        initial_payload,
    )
}

/// Encodes the 36-byte client handshake header + initial encrypted chunk for `auth_chain_a`..`auth_chain_f`
/// using an explicit `user_key` byte slice (`user_password.as_bytes()` when `protocol_param` is configured,
/// or `node_key` when `protocol_param` is empty).
#[allow(clippy::too_many_arguments)]
pub fn encode_chain_client_handshake_with_key(
    variant: AuthChainVariant,
    client_iv: &[u8],
    node_key: &[u8],
    uid: u32,
    user_key: &[u8],
    client_id: u32,
    connection_id: u32,
    overhead: u16,
    tcp_mss: u16,
    chain_f_interval_secs: u64,
    initial_payload: &[u8],
) -> Result<(BytesMut, AuthChainCodec)> {
    let mut rand4 = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut rand4);

    let mut node_mac_key = Vec::with_capacity(client_iv.len() + node_key.len());
    node_mac_key.extend_from_slice(client_iv);
    node_mac_key.extend_from_slice(node_key);

    let first_mac = SsrMacKind::Md5.compute_16(&node_mac_key, &[&rand4]);
    let uid_mask = u32::from_le_bytes(first_mac[8..12].try_into().unwrap());
    let uid_xor = (uid ^ uid_mask).to_le_bytes();

    let auth_data = SsrAuthData {
        utc_time: ssr_unix_now_u32(),
        client_id,
        connection_id,
        pack_or_overhead: overhead,
        rand_or_reserve: 0,
    };
    let enc_auth = auth_data.encrypt(user_key, variant.salt_str())?;

    let mut out = BytesMut::with_capacity(36 + initial_payload.len() + 256);
    out.extend_from_slice(&rand4);
    out.extend_from_slice(&first_mac[0..8]);
    out.extend_from_slice(&uid_xor);
    out.extend_from_slice(&enc_auth);

    let second_mac = SsrMacKind::Md5.compute_16(user_key, &[&out[12..32]]);
    out.extend_from_slice(&second_mac[0..4]);

    // Client reads server hash chain seeded with `second_mac` (`last_server_hash`), writes client
    // hash chain seeded with `first_mac` (`last_client_hash`); both RC4 directions derive from `first_mac`.
    let mut codec = AuthChainCodec::new(
        false,
        variant,
        node_key,
        user_key,
        second_mac,
        first_mac,
        overhead,
        tcp_mss,
        chain_f_interval_secs,
    )?;
    if !initial_payload.is_empty() {
        codec.encode_payload(initial_payload, &mut out)?;
    }

    Ok((out, codec))
}

/// Decodes the 36-byte client handshake header for `auth_chain_a`..`auth_chain_f` with **O(1) 4-byte UID extraction** ( L121593).
pub fn try_decode_chain_server_handshake(
    variant: AuthChainVariant,
    client_iv: &[u8],
    node_key: &[u8],
    users_by_uid: &HashMap<u32, Arc<SsrUser>>,
    tcp_mss: u16,
    chain_f_interval_secs: u64,
    decrypted_buf: &mut BytesMut,
) -> Result<Option<(u32, AuthChainCodec)>> {
    Ok(try_decode_chain_server_handshake_with_fallback(
        variant,
        client_iv,
        node_key,
        users_by_uid,
        None,
        tcp_mss,
        chain_f_interval_secs,
        decrypted_buf,
    )?
    .map(|(uid, _cid, codec)| (uid, codec)))
}

/// Decodes the 36-byte client handshake header for `auth_chain_a`..`auth_chain_f`, returning
/// `(uid, client_id, codec)` and supporting `single_port_modeobfs_host` fallback.
#[allow(clippy::too_many_arguments)]
pub fn try_decode_chain_server_handshake_with_fallback(
    variant: AuthChainVariant,
    client_iv: &[u8],
    node_key: &[u8],
    users_by_uid: &HashMap<u32, Arc<SsrUser>>,
    fallback_obfs_uid: Option<u32>,
    tcp_mss: u16,
    chain_f_interval_secs: u64,
    decrypted_buf: &mut BytesMut,
) -> Result<Option<(u32, u32, AuthChainCodec)>> {
    if decrypted_buf.len() < 36 {
        return Ok(None);
    }

    let hdr = decrypted_buf.split_to(36);
    let mut node_mac_key = Vec::with_capacity(client_iv.len() + node_key.len());
    node_mac_key.extend_from_slice(client_iv);
    node_mac_key.extend_from_slice(node_key);

    // 1. Verify 12-byte Part 1: `[rand4 (4B)] [first_mac[0..8] (8B)]`
    let first_mac = SsrMacKind::Md5.compute_16(&node_mac_key, &[&hdr[0..4]]);
    if first_mac[0..8] != hdr[4..12] {
        bail!("ssr auth header mismatch");
    }

    // 2. O(1) 4-byte UID extraction via `first_mac[8..12]` XOR mask + optional `obfs_host` fallback!
    let uid_mask = u32::from_le_bytes(first_mac[8..12].try_into().unwrap());
    let raw_uid = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) ^ uid_mask;

    let mut candidates: SmallVec<[(u32, &[u8]); 3]> = SmallVec::new();
    if let Some(user) = users_by_uid.get(&raw_uid) {
        candidates.push((raw_uid, user.raw_password.as_bytes()));
    }
    if let Some(h_uid) = fallback_obfs_uid {
        if h_uid != raw_uid
            && let Some(h_user) = users_by_uid.get(&h_uid)
        {
            candidates.push((h_uid, h_user.raw_password.as_bytes()));
        }
        candidates.push((h_uid, node_key));
    }

    if candidates.is_empty() {
        bail!("no ssr user with id {raw_uid}");
    }

    let enc_auth: &[u8; 16] = hdr[16..32].try_into().unwrap();
    let now_secs = ssr_unix_now_u64();
    let mut matched: Option<(u32, &[u8], [u8; 16], SsrAuthData)> = None;
    let mut last_err = None;

    for (cand_uid, cand_key) in candidates {
        let second_mac = SsrMacKind::Md5.compute_16(cand_key, &[&hdr[12..32]]);
        if second_mac[0..4] != hdr[32..36] {
            continue;
        }
        match SsrAuthData::decrypt_and_verify(enc_auth, cand_key, variant.salt_str(), now_secs) {
            Ok(ad) => {
                matched = Some((cand_uid, cand_key, second_mac, ad));
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }

    let Some((uid, user_key, second_mac, auth_data)) = matched else {
        if let Some(e) = last_err {
            return Err(e);
        }
        bail!("ssr auth header mismatch");
    };

    if auth_data.pack_or_overhead > 1457 {
        bail!("invalid ssr auth overhead");
    }

    // Server reads client hash chain seeded with `first_mac` (`last_client_hash`), writes server
    // hash chain seeded with `second_mac` (`last_server_hash`); both RC4 directions derive from `first_mac`.
    let codec = AuthChainCodec::new(
        true,
        variant,
        node_key,
        user_key,
        first_mac,
        second_mac,
        auth_data.pack_or_overhead,
        tcp_mss,
        chain_f_interval_secs,
    )?;

    Ok(Some((uid, auth_data.client_id, codec)))
}

/// Encodes an `auth_chain_a`..`auth_chain_f` UDP payload:
/// - Client->Server (`is_client = true`):
///   `[RC4(SOCKS5Addr || Payload)][RandomPad (0..127 B)][Rand3 (3B)][(UID ^ u32_le(md5[0..4])) (4B)][HMAC_MD5(user_key,..)[0] (1B)]`
/// - Server->Client (`is_client = false`):
///   `[RC4(SOCKS5Addr || Payload)][RandomPad (0..127 B)][Rand7 (7B)][HMAC_MD5(user_key,..)[0] (1B)]`
pub fn encode_chain_udp_body(
    is_client: bool,
    node_key: &[u8],
    uid: u32,
    user_key: &[u8],
    target: &TargetAddr,
    payload: &[u8],
) -> Result<BytesMut> {
    let mut rand_hdr = [0u8; 7];
    rand::thread_rng().fill_bytes(&mut rand_hdr);
    let hdr_len = if is_client { 3 } else { 7 };

    let md5_h = hmac_md5(node_key, &rand_hdr[..hdr_len]);
    let mut rc4 = derive_ssr_chain_rc4(user_key, &md5_h)?;

    let pad_len = ChainPaddingShaper::udp_padding_len(&md5_h);
    let mut out = BytesMut::with_capacity(32 + payload.len() + pad_len + 8);
    target.encode_socks5(&mut out)?;
    out.extend_from_slice(payload);
    rc4.try_apply(&mut out)?;

    if pad_len > 0 {
        let p = out.len();
        out.resize(p + pad_len, 0);
        rand::thread_rng().fill_bytes(&mut out[p..]);
    }

    out.extend_from_slice(&rand_hdr[..hdr_len]);
    if is_client {
        let uid_mask = u32::from_le_bytes(md5_h[0..4].try_into().unwrap());
        out.put_u32_le(uid ^ uid_mask);
    }

    let check_mac = hmac_md5(user_key, &out);
    out.put_u8(check_mac[0]);
    Ok(out)
}

/// Decodes a client->server `auth_chain_*` UDP payload with O(1) 4-byte UID extraction.
pub fn decode_chain_udp_server(
    node_key: &[u8],
    users_by_uid: &HashMap<u32, Arc<SsrUser>>,
    body: &[u8],
) -> Result<(u32, TargetAddr, Bytes)> {
    // Trailer is `[Rand3 (3B)][UID_XOR (4B)][CheckByte (1B)]` = 8 bytes + >= 7B SOCKS5Addr
    if body.len() < 7 + 8 {
        bail!("ssr auth_chain udp packet too short");
    }
    let len = body.len();
    let rand3 = &body[len - 8..len - 5];
    let uid_enc = u32::from_le_bytes(body[len - 5..len - 1].try_into().unwrap());
    let check_byte = body[len - 1];

    let md5_h = hmac_md5(node_key, rand3);
    let uid_mask = u32::from_le_bytes(md5_h[0..4].try_into().unwrap());
    let uid = uid_enc ^ uid_mask;

    let user = users_by_uid
        .get(&uid)
        .ok_or_else(|| anyhow!("no ssr user with id {uid}"))?;
    let user_key = user.raw_password.as_bytes();

    let expected_mac = hmac_md5(user_key, &body[..len - 1]);
    if expected_mac[0] != check_byte {
        bail!("ssr auth_chain udp mac mismatch");
    }

    let pad_len = ChainPaddingShaper::udp_padding_len(&md5_h);
    if len < 8 + pad_len + 7 {
        bail!("ssr auth_chain udp padding overflow");
    }
    let enc_end = len - 8 - pad_len;
    let mut plain = body[..enc_end].to_vec();
    let mut rc4 = derive_ssr_chain_rc4(user_key, &md5_h)?;
    rc4.try_apply(&mut plain)?;

    let (addr, consumed) = TargetAddr::decode_socks5_slice(&plain)?;
    Ok((uid, addr, Bytes::copy_from_slice(&plain[consumed..])))
}

/// Decodes a server->client `auth_chain_*` UDP response payload.
pub fn decode_chain_udp_client(
    node_key: &[u8],
    user_key: &[u8],
    body: &[u8],
) -> Result<(TargetAddr, Bytes)> {
    // Trailer is `[Rand7 (7B)][CheckByte (1B)]` = 8 bytes
    if body.len() < 7 + 8 {
        bail!("ssr auth_chain udp response too short");
    }
    let len = body.len();
    let rand7 = &body[len - 8..len - 1];
    let check_byte = body[len - 1];

    let expected_mac = hmac_md5(user_key, &body[..len - 1]);
    if expected_mac[0] != check_byte {
        bail!("ssr auth_chain udp response mac mismatch");
    }

    let md5_h = hmac_md5(node_key, rand7);
    let pad_len = ChainPaddingShaper::udp_padding_len(&md5_h);
    if len < 8 + pad_len + 7 {
        bail!("ssr auth_chain udp response padding overflow");
    }
    let enc_end = len - 8 - pad_len;
    let mut plain = body[..enc_end].to_vec();
    let mut rc4 = derive_ssr_chain_rc4(user_key, &md5_h)?;
    rc4.try_apply(&mut plain)?;

    let (addr, consumed) = TargetAddr::decode_socks5_slice(&plain)?;
    Ok((addr, Bytes::copy_from_slice(&plain[consumed..])))
}
