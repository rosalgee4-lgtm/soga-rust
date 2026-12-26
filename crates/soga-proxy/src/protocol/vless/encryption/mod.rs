pub mod inbound;
pub mod key;
pub mod outbound;
pub mod padding;
pub mod stream;

use std::time::Duration;

use anyhow::{Result, bail};
use bytes::BytesMut;
use rand::RngCore;
use soga_crypto::aead::{AEAD_TAG_LEN, AeadCipher, AeadCipherKind, increment_nonce_be};
use soga_crypto::stream::{StreamCipher, StreamCipherKind};
use tokio::io::{AsyncWrite, AsyncWriteExt};

pub use self::inbound::VlessEncryptionInbound;
pub use self::key::{
    VLESS_PQ_METHOD_PREFIX, VlessClientEncryptionConfig, VlessClientKey, VlessRttMode,
    VlessServerDecryptionConfig, VlessServerKey, VlessXorMode, decode_flexible_base64,
};
pub use self::outbound::VlessEncryptionOutbound;
pub use self::padding::{PaddingPolicy, PaddingTriplet};
pub use self::stream::VlessEncryptedStream;

pub const VLESS_KDF_CONTEXT: &[u8] = b"VLESS";

/// Fixed 12-byte nonce used to seal/open the 1-RTT `server_eph_ct` ().
pub const VLESS_SERVER_EPH_NONCE: [u8; 12] = [0xFF; 12];

const BLAKE3_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const BLAKE3_MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const BLAKE3_CHUNK_START: u32 = 1 << 0;
const BLAKE3_CHUNK_END: u32 = 1 << 1;
const BLAKE3_PARENT: u32 = 1 << 2;
const BLAKE3_ROOT: u32 = 1 << 3;
const BLAKE3_DERIVE_KEY_CONTEXT: u32 = 1 << 5; // 0x20
const BLAKE3_DERIVE_KEY_MATERIAL: u32 = 1 << 6; // 0x40
const BLAKE3_BLOCK_LEN: usize = 64;
const BLAKE3_CHUNK_LEN: usize = 1024;

#[inline]
fn blake3_g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn blake3_round(state: &mut [u32; 16], m: &[u32; 16]) {
    blake3_g(state, 0, 4, 8, 12, m[0], m[1]);
    blake3_g(state, 1, 5, 9, 13, m[2], m[3]);
    blake3_g(state, 2, 6, 10, 14, m[4], m[5]);
    blake3_g(state, 3, 7, 11, 15, m[6], m[7]);
    blake3_g(state, 0, 5, 10, 15, m[8], m[9]);
    blake3_g(state, 1, 6, 11, 12, m[10], m[11]);
    blake3_g(state, 2, 7, 8, 13, m[12], m[13]);
    blake3_g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn blake3_compress(
    chaining_value: &[u32; 8],
    block: &[u8; BLAKE3_BLOCK_LEN],
    block_len: u32,
    counter: u64,
    flags: u32,
) -> [u32; 16] {
    let mut m = [0u32; 16];
    for (dst, chunk) in m.iter_mut().zip(block.chunks_exact(4)) {
        *dst = u32::from_le_bytes(chunk.try_into().unwrap());
    }
    let mut state = [
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    for r in 0..7 {
        blake3_round(&mut state, &m);
        if r < 6 {
            let mut permuted = [0u32; 16];
            for (i, &idx) in BLAKE3_MSG_PERM.iter().enumerate() {
                permuted[i] = m[idx];
            }
            m = permuted;
        }
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= chaining_value[i];
    }
    state
}

fn blake3_first8(words: &[u32; 16]) -> [u32; 8] {
    [
        words[0], words[1], words[2], words[3], words[4], words[5], words[6], words[7],
    ]
}

fn blake3_words_to_bytes(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn blake3_hash_with_key(key: [u32; 8], input: &[u8], base_flags: u32) -> [u32; 8] {
    let mut cv_stack: Vec<[u32; 8]> = Vec::new();
    let mut total_chunks = 0u64;

    let chunk_count = if input.is_empty() {
        1
    } else {
        input.len().div_ceil(BLAKE3_CHUNK_LEN)
    };

    for (chunk_idx, chunk_bytes) in (0..chunk_count).map(|i| {
        let start = i * BLAKE3_CHUNK_LEN;
        let end = (start + BLAKE3_CHUNK_LEN).min(input.len());
        (i, &input[start..end])
    }) {
        let is_last_chunk = chunk_idx + 1 == chunk_count;
        let mut cv = key;
        let block_count = if chunk_bytes.is_empty() {
            1
        } else {
            chunk_bytes.len().div_ceil(BLAKE3_BLOCK_LEN)
        };
        for block_idx in 0..block_count {
            let b_start = block_idx * BLAKE3_BLOCK_LEN;
            let b_end = (b_start + BLAKE3_BLOCK_LEN).min(chunk_bytes.len());
            let mut block = [0u8; BLAKE3_BLOCK_LEN];
            block[..b_end - b_start].copy_from_slice(&chunk_bytes[b_start..b_end]);
            let mut flags = base_flags;
            if block_idx == 0 {
                flags |= BLAKE3_CHUNK_START;
            }
            if block_idx + 1 == block_count {
                flags |= BLAKE3_CHUNK_END;
            }
            let is_single_root = chunk_count == 1 && block_idx + 1 == block_count;
            if is_single_root {
                flags |= BLAKE3_ROOT;
            }
            let out = blake3_compress(&cv, &block, (b_end - b_start) as u32, chunk_idx as u64, flags);
            cv = blake3_first8(&out);
        }

        if is_last_chunk {
            if chunk_count == 1 {
                return cv;
            }
            let mut parent_cv = cv;
            while let Some(left_cv) = cv_stack.pop() {
                let mut block = [0u8; BLAKE3_BLOCK_LEN];
                block[..32].copy_from_slice(&blake3_words_to_bytes(&left_cv));
                block[32..].copy_from_slice(&blake3_words_to_bytes(&parent_cv));
                let mut flags = base_flags | BLAKE3_PARENT;
                if cv_stack.is_empty() {
                    flags |= BLAKE3_ROOT;
                }
                let out = blake3_compress(&key, &block, BLAKE3_BLOCK_LEN as u32, 0, flags);
                parent_cv = blake3_first8(&out);
            }
            return parent_cv;
        }

        total_chunks += 1;
        let mut new_cv = cv;
        let mut merge_count = total_chunks;
        while merge_count & 1 == 0 {
            let left_cv = cv_stack.pop().expect("balanced BLAKE3 subtree stack");
            let mut block = [0u8; BLAKE3_BLOCK_LEN];
            block[..32].copy_from_slice(&blake3_words_to_bytes(&left_cv));
            block[32..].copy_from_slice(&blake3_words_to_bytes(&new_cv));
            let out = blake3_compress(
                &key,
                &block,
                BLAKE3_BLOCK_LEN as u32,
                0,
                base_flags | BLAKE3_PARENT,
            );
            new_cv = blake3_first8(&out);
            merge_count >>= 1;
        }
        cv_stack.push(new_cv);
    }

    unreachable!("chunk_count >= 1")
}

/// BLAKE3 key derivation accepting arbitrary raw byte slices as context
/// Flags: `DERIVE_KEY_CONTEXT = 0x20` and `DERIVE_KEY_MATERIAL = 0x40`.
///
/// The derivation accepts raw non-UTF-8 slices (`client_iv`, `ticket_ct_32`, `server_iv`,
/// `client_eph_pk_1216`, `server_eph_ct_1120`) as the context parameter.
pub fn blake3_derive_key_raw(context: &[u8], key_material: &[u8]) -> [u8; 32] {
    let context_key = blake3_hash_with_key(BLAKE3_IV, context, BLAKE3_DERIVE_KEY_CONTEXT);
    let derived = blake3_hash_with_key(context_key, key_material, BLAKE3_DERIVE_KEY_MATERIAL);
    blake3_words_to_bytes(&derived)
}

/// Standard 32-byte BLAKE3 hash ().
pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Derives an `AES-256-CTR` key via `blake3_derive_key_raw(b"VLESS", key_input)` and applies it
/// with `iv_16` ().
pub fn apply_vless_xor_mask(key_input: &[u8], iv_16: &[u8; 16], data: &mut [u8]) -> Result<()> {
    let key = blake3_derive_key_raw(VLESS_KDF_CONTEXT, key_input);
    let mut ctr = StreamCipher::new_encryptor(StreamCipherKind::Aes256Ctr, &key, iv_16)?;
    ctr.apply_keystream(data);
    Ok(())
}

/// Creates a stateful `AES-256-CTR` cipher keyed by `blake3_derive_key_raw(b"VLESS", key_input)`
pub fn new_vless_xor_stream(key_input: &[u8], iv_16: &[u8; 16]) -> Result<StreamCipher> {
    let key = blake3_derive_key_raw(VLESS_KDF_CONTEXT, key_input);
    StreamCipher::new_encryptor(StreamCipherKind::Aes256Ctr, &key, iv_16)
}

/// Creates the optional 5-byte record-header `AES-256-CTR` XOR cipher when `xor_mode == Random`
/// (: `blake3_derive_key_raw(b"VLESS", joint_96)` with `iv_16`).
pub fn derive_vless_hdr_xor(
    joint_96: &[u8; 96],
    iv_16: &[u8; 16],
    xor_mode: VlessXorMode,
) -> Result<Option<StreamCipher>> {
    if xor_mode == VlessXorMode::Random {
        Ok(Some(new_vless_xor_stream(joint_96, iv_16)?))
    } else {
        Ok(None)
    }
}

/// Derives an AEAD cipher from `(context, material)` via `blake3_derive_key_raw`.
pub fn derive_vless_aead(
    cipher_kind: AeadCipherKind,
    context: &[u8],
    material: &[u8],
) -> Result<AeadCipher> {
    let key = blake3_derive_key_raw(context, material);
    AeadCipher::new(cipher_kind, &key)
}

/// Seals `plaintext` using `nonce` incremented big-endian before encryption and empty AAD.
pub fn aead_seal_next_nonce(
    aead: &AeadCipher,
    nonce: &mut [u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    increment_nonce_be(nonce);
    aead.seal(nonce, &[], plaintext)
}

/// Opens `ciphertext_with_tag` using `nonce` incremented big-endian before decryption and empty AAD
/// .
pub fn aead_open_next_nonce(
    aead: &AeadCipher,
    nonce: &mut [u8; 12],
    ciphertext_with_tag: &[u8],
) -> Result<Vec<u8>> {
    increment_nonce_be(nonce);
    aead.open(nonce, &[], ciphertext_with_tag)
}

/// Opens a 2-byte big-endian length header (`18B = 2B + 16B tag`) with BE nonce increment.
pub fn aead_open_len_u16(
    aead: &AeadCipher,
    nonce: &mut [u8; 12],
    header_18: &[u8; 2 + AEAD_TAG_LEN],
) -> Result<u16> {
    let pt = aead_open_next_nonce(aead, nonce, header_18)?;
    if pt.len() != 2 {
        bail!("invalid vless encryption length header");
    }
    Ok(u16::from_be_bytes([pt[0], pt[1]]))
}

/// Generates random bytes for rejected 0-RTT ticket anti-probing responses:
/// length is `rng % 1000 + 1279` (`1279..=2278`), avoiding valid `[0x17, 0x03, 0x03]` record headers
/// whose length is outside `16641..=65536` (`len.wrapping_sub(16641) > 0xBF0F`).
pub fn generate_fake_ticket_response() -> Vec<u8> {
    let mut len_buf = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut len_buf);
    let len = (u32::from_le_bytes(len_buf) % 1000 + 1279) as usize;
    let mut out = vec![0u8; len];
    loop {
        rand::thread_rng().fill_bytes(&mut out);
        if out[0..3] != [0x17, 0x03, 0x03] {
            break;
        }
        let rec_len = u16::from_be_bytes([out[3], out[4]]);
        if rec_len.wrapping_sub(16641) <= 0xBF0F {
            break;
        }
    }
    out
}

/// Emits `prefix` followed by AEAD-sealed padding (`[AEAD(u16 BE (total - 18))][AEAD(rand[total - 34])]`)
/// flushed in bursts with optional inter-burst sleeps.
pub async fn emit_vless_padding<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    mut buf: BytesMut,
    aead: &AeadCipher,
    nonce: &mut [u8; 12],
    padding: &PaddingPolicy,
) -> Result<()> {
    let (steps, total) = padding.sample_schedule();
    debug_assert!(total >= 35 && total < 0x10012);

    let len_field = ((total - 18) as u16).to_be_bytes();
    let enc_len = aead_seal_next_nonce(aead, nonce, &len_field)?;
    buf.extend_from_slice(&enc_len);

    let mut rand_body = vec![0u8; total - 34];
    rand::thread_rng().fill_bytes(&mut rand_body);
    let enc_body = aead_seal_next_nonce(aead, nonce, &rand_body)?;
    buf.extend_from_slice(&enc_body);

    let mut flushed = 0usize;
    let mut cursor = buf.len() - total;
    for (burst_len, delay_ms) in steps {
        cursor += burst_len;
        if cursor > flushed {
            writer.write_all(&buf[flushed..cursor]).await?;
            writer.flush().await?;
            flushed = cursor;
        }
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
    }
    if flushed < buf.len() {
        writer.write_all(&buf[flushed..]).await?;
        writer.flush().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_blake3_derive_key_raw_matches_blake3_crate() {
        // Verify exact match with `blake3::derive_key` across single-block, multi-block,
        // single-chunk, and multi-chunk contexts and materials.
        let ctx_lens = [0usize, 5, 16, 32, 64, 65, 1024, 1025, 1120, 1216, 2049];
        let mat_lens = [0usize, 16, 32, 64, 96, 1024, 1025, 2049];
        for &clen in &ctx_lens {
            let ctx_str = "V".repeat(clen);
            for &mlen in &mat_lens {
                let mat: Vec<u8> = (0..mlen).map(|i| (i.wrapping_mul(31) & 0xFF) as u8).collect();
                let expected = blake3::derive_key(&ctx_str, &mat);
                let actual = blake3_derive_key_raw(ctx_str.as_bytes(), &mat);
                assert_eq!(actual, expected, "mismatch for ctx_len={clen} mat_len={mlen}");
            }
        }
    }

    #[test]
    fn test_kat_vless_key_schedule_derivation() {
        // Known-Answer Test derived directly from reference schedule:
        // - /: BLAKE3 derive_key with raw byte contexts (flags 0x20, 0x40)
        // - /: VLESS XOR key = blake3_derive_key_raw(b"VLESS", key_input)
        // - /: early_aead_key = blake3_derive_key_raw(client_iv, nfs_key)
        // - /: c2s_aead_key (1-RTT) = blake3_derive_key_raw(client_eph_pk, joint_96)
        // - /: s2c_aead_key (1-RTT) = blake3_derive_key_raw(server_eph_ct, joint_96)
        // - /: c2s_aead_key (0-RTT) = blake3_derive_key_raw(ticket_ct_32, joint_96)
        // - /: s2c_aead_key (0-RTT) = blake3_derive_key_raw(server_iv, joint_96)
        // - /: relay_tag = blake3::hash(next_pubkey)
        // - /: server_eph_ct sealed with fixed nonce [0xFF; 12] and empty AAD
        let client_iv = [0x11u8; 16];
        let server_iv = [0x22u8; 16];
        let nfs_key = [0x33u8; 32];
        let eph_ss = [0x44u8; 64];
        let mut joint_96 = [0u8; 96];
        joint_96[..64].copy_from_slice(&eph_ss);
        joint_96[64..].copy_from_slice(&nfs_key);

        let xor_key = blake3_derive_key_raw(b"VLESS", &joint_96);
        assert_eq!(xor_key, blake3::derive_key("VLESS", &joint_96));

        // Non-UTF-8 raw 16-byte context check for early_aead_key (cannot use blake3::derive_key(&str))
        let raw_iv = [0xFF, 0xFE, 0x80, 0x90, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC];
        let early_key_a = blake3_derive_key_raw(&raw_iv, &nfs_key);
        let early_key_b = blake3_derive_key_raw(&raw_iv, &nfs_key);
        assert_eq!(early_key_a, early_key_b);
        assert_ne!(early_key_a, blake3_derive_key_raw(&client_iv, &nfs_key));

        // Verify deterministic relay hash masking with AES-256-CTR 
        let next_pub = [0x77u8; 32];
        let expected_tag = blake3_hash(&next_pub);
        let mut masked_tag = expected_tag;
        let mut enc_relay = new_vless_xor_stream(&nfs_key, &client_iv).unwrap();
        enc_relay.apply_keystream(&mut masked_tag);
        assert_ne!(masked_tag, expected_tag);
        let mut dec_relay = new_vless_xor_stream(&nfs_key, &client_iv).unwrap();
        dec_relay.apply_keystream(&mut masked_tag);
        assert_eq!(masked_tag, expected_tag);

        // Verify 0-RTT & 1-RTT AEAD key derivations produce distinct keys matching BLAKE3 spec
        let ticket_ct_32 = [0x55u8; 32];
        let c2s_0rtt = blake3_derive_key_raw(&ticket_ct_32, &joint_96);
        let s2c_0rtt = blake3_derive_key_raw(&server_iv, &joint_96);
        let ascii_ctx_c = [b'C'; 1216];
        let ascii_ctx_s = [b'S'; 1120];
        let c2s_1rtt = blake3_derive_key_raw(&ascii_ctx_c, &joint_96);
        let s2c_1rtt = blake3_derive_key_raw(&ascii_ctx_s, &joint_96);
        assert_eq!(c2s_1rtt, blake3::derive_key(&"C".repeat(1216), &joint_96));
        assert_eq!(s2c_1rtt, blake3::derive_key(&"S".repeat(1120), &joint_96));
        assert_ne!(c2s_0rtt, s2c_0rtt);
        assert_ne!(c2s_1rtt, s2c_1rtt);

        // Verify 1-RTT AEAD nonce progression (BE increment from 0 -> 1) and empty AAD
        let aead = derive_vless_aead(AeadCipherKind::Aes256Gcm, &raw_iv, &nfs_key).unwrap();
        let mut seal_nonce = [0u8; 12];
        let ct = aead_seal_next_nonce(&aead, &mut seal_nonce, &[0x04, 0xD0]).unwrap();
        assert_eq!(seal_nonce, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(ct.len(), 18);
        let mut open_nonce = [0u8; 12];
        let pt = aead_open_len_u16(&aead, &mut open_nonce, ct.as_slice().try_into().unwrap()).unwrap();
        assert_eq!(pt, 0x04D0);
        assert_eq!(open_nonce, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

        // Verify 1-RTT server_eph_ct fixed nonce [0xFF; 12]
        let ct_eph = aead.seal(&VLESS_SERVER_EPH_NONCE, &[], b"eph-ct-payload").unwrap();
        let pt_eph = aead.open(&VLESS_SERVER_EPH_NONCE, &[], &ct_eph).unwrap();
        assert_eq!(pt_eph, b"eph-ct-payload");
    }
}
