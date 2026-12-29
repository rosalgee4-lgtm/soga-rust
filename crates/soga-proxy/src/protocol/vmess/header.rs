use anyhow::{Result, anyhow, bail};
use bytes::{BufMut, BytesMut};
use md5::{Digest as Md5Digest, Md5};
use rand::RngCore;
use sha2::Sha256;
use soga_crypto::aead::{AEAD_TAG_LEN, AeadCipher, AeadCipherKind, hmac_md5, hmac_sha256};
use soga_crypto::stream::{StreamCipher, StreamCipherKind};
use tokio::io::{AsyncRead, AsyncReadExt};

use super::addr::{decode_vmess_addr_slice, encode_vmess_addr};
use super::{
    KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV, KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY,
    KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV, KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY,
    KDF_SALT_CONST_VMESS_AEAD_KDF, KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
    KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY, OPT_CHUNK_STREAM, VMESS_VERSION,
    VmessCommand, VmessSecurity, VmessUserEntry, fnv1a_32,
};
use crate::TargetAddr;

#[inline]
pub fn unix_timestamp_secs() -> i64 {
    soga_common::ntp::now_secs() as i64
}

/// Nested recursive HMAC-SHA256 KDF defined by the V2Ray VMess AEAD specification.
///
/// Base PRF $H_0(M) = \text{HMAC-SHA256}(\text{key} = \text{"VMess AEAD KDF"}, \text{data} = M)$.
/// Each path segment $p_i$ wraps $H_i$ as the underlying 64B-block / 32B-output hash function of a new HMAC:
/// $H_{i+1}(M) = H_i\big((K_i \oplus \text{opad}) \parallel H_i((K_i \oplus \text{ipad}) \parallel M)\big)$.
pub fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    fn eval_level(path: &[&[u8]], msg_parts: &[&[u8]]) -> [u8; 32] {
        if path.is_empty() {
            let mut total_len = 0usize;
            for p in msg_parts {
                total_len += p.len();
            }
            let mut combined = Vec::with_capacity(total_len);
            for p in msg_parts {
                combined.extend_from_slice(p);
            }
            return hmac_sha256(KDF_SALT_CONST_VMESS_AEAD_KDF, &combined);
        }

        let (&last_key, parent_path) = path.split_last().expect("non-empty path");
        let mut key_block = [0u8; 64];
        if last_key.len() > 64 {
            let hashed = eval_level(parent_path, &[last_key]);
            key_block[..32].copy_from_slice(&hashed);
        } else {
            key_block[..last_key.len()].copy_from_slice(last_key);
        }

        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5Cu8; 64];
        for i in 0..64 {
            ipad[i] ^= key_block[i];
            opad[i] ^= key_block[i];
        }

        let mut inner_parts: Vec<&[u8]> = Vec::with_capacity(1 + msg_parts.len());
        inner_parts.push(&ipad);
        inner_parts.extend_from_slice(msg_parts);
        let inner_digest = eval_level(parent_path, &inner_parts);

        eval_level(parent_path, &[&opad, &inner_digest])
    }

    eval_level(path, &[key])
}

#[inline]
pub fn vmess_kdf_16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = vmess_kdf(key, path);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

#[inline]
pub fn vmess_kdf_12(key: &[u8], path: &[&[u8]]) -> [u8; 12] {
    let full = vmess_kdf(key, path);
    let mut out = [0u8; 12];
    out.copy_from_slice(&full[..12]);
    out
}

/// Creates a 16-byte AES-128-ECB encrypted VMess AEAD `AuthID`.
pub fn create_auth_id(cmd_key: &[u8; 16], timestamp: i64, rand4: [u8; 4]) -> [u8; 16] {
    use aes::Aes128;
    use aes::cipher::{BlockEncrypt, KeyInit};

    let auth_key = vmess_kdf_16(cmd_key, &[super::KDF_SALT_CONST_AUTH_ID_ENCRYPTION_KEY]);
    let cipher = Aes128::new_from_slice(&auth_key).expect("16-byte AES-128 key");

    let mut plain = [0u8; 16];
    plain[0..8].copy_from_slice(&timestamp.to_be_bytes());
    plain[8..12].copy_from_slice(&rand4);
    let crc = super::crc32_ieee(&plain[0..12]);
    plain[12..16].copy_from_slice(&crc.to_be_bytes());

    let mut block = aes::Block::clone_from_slice(&plain);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(block.as_slice());
    out
}

#[derive(Clone, Debug)]
pub struct VmessRequestHeader {
    pub version: u8,
    pub body_iv: [u8; 16],
    pub body_key: [u8; 16],
    pub resp_auth_v: u8,
    pub options: u8,
    pub security: VmessSecurity,
    pub command: VmessCommand,
    pub target: TargetAddr,
    pub is_aead: bool,
}

impl VmessRequestHeader {
    /// Derives `(resp_body_key, resp_body_iv)` for server->client body and response header framing.
    pub fn response_keys(&self) -> ([u8; 16], [u8; 16]) {
        if self.is_aead {
            let k = Sha256::digest(self.body_key);
            let iv = Sha256::digest(self.body_iv);
            let mut out_k = [0u8; 16];
            let mut out_iv = [0u8; 16];
            out_k.copy_from_slice(&k[..16]);
            out_iv.copy_from_slice(&iv[..16]);
            (out_k, out_iv)
        } else {
            let k = Md5::digest(self.body_key);
            let iv = Md5::digest(self.body_iv);
            let mut out_k = [0u8; 16];
            let mut out_iv = [0u8; 16];
            out_k.copy_from_slice(&k);
            out_iv.copy_from_slice(&iv);
            (out_k, out_iv)
        }
    }

    pub fn encode_command_plaintext(&self) -> Result<BytesMut> {
        let pad_len = (rand::random::<u8>() & 0x0F) as usize;
        let mut buf = BytesMut::with_capacity(64 + pad_len);
        buf.put_u8(self.version);
        buf.put_slice(&self.body_iv);
        buf.put_slice(&self.body_key);
        buf.put_u8(self.resp_auth_v);
        buf.put_u8(self.options);
        let p_sec = ((pad_len as u8) << 4) | (self.security.as_byte() & 0x0F);
        buf.put_u8(p_sec);
        buf.put_u8(0x00); // reserved
        buf.put_u8(self.command as u8);

        if self.command != VmessCommand::Mux {
            encode_vmess_addr(&self.target, &mut buf)?;
        }

        if pad_len > 0 {
            let mut pad = [0u8; 15];
            rand::thread_rng().fill_bytes(&mut pad[..pad_len]);
            buf.put_slice(&pad[..pad_len]);
        }

        let checksum = fnv1a_32(&buf);
        buf.put_u32(checksum);
        Ok(buf)
    }

    pub fn decode_command_plaintext(plain: &[u8], is_aead: bool) -> Result<Self> {
        if plain.len() < 38 + 4 {
            bail!("vmess command header too short: {}", plain.len());
        }
        let expected_fnv = u32::from_be_bytes(plain[plain.len() - 4..].try_into().unwrap());
        let actual_fnv = fnv1a_32(&plain[..plain.len() - 4]);
        if expected_fnv != actual_fnv {
            bail!("vmess header checksum mismatch");
        }

        let version = plain[0];
        if version != VMESS_VERSION {
            bail!("unknown vmess version {version}");
        }

        let mut body_iv = [0u8; 16];
        body_iv.copy_from_slice(&plain[1..17]);
        let mut body_key = [0u8; 16];
        body_key.copy_from_slice(&plain[17..33]);

        let resp_auth_v = plain[33];
        let options = plain[34];
        let p_sec = plain[35];
        let pad_len = (p_sec >> 4) as usize;
        let security = VmessSecurity::from_byte(p_sec & 0x0F)?;
        if (options & OPT_CHUNK_STREAM) == 0 && security != VmessSecurity::None {
            bail!("unsupported vmess option {options:08b}");
        }
        let command = VmessCommand::from_byte(plain[37])?;

        let target = if command == VmessCommand::Mux {
            if plain.len() != 38 + pad_len + 4 {
                bail!(
                    "vmess mux header length mismatch: expected {}, got {}",
                    38 + pad_len + 4,
                    plain.len()
                );
            }
            TargetAddr::new("v1.mux.cool", 0)
        } else {
            let addr_region_end = plain.len() - 4;
            if 38 + pad_len > addr_region_end {
                bail!("vmess header padding overflows header length");
            }
            let addr_slice = &plain[38..addr_region_end - pad_len];
            let (addr, consumed) = decode_vmess_addr_slice(addr_slice)?;
            if consumed != addr_slice.len() {
                bail!(
                    "vmess header trailing bytes mismatch: consumed {consumed}, slice {}",
                    addr_slice.len()
                );
            }
            addr
        };

        Ok(Self {
            version,
            body_iv,
            body_key,
            resp_auth_v,
            options,
            security,
            command,
            target,
            is_aead,
        })
    }
}

/// Encodes a full VMess AEAD request header (`16B AuthID || 18B EncLen || 8B Nonce || EncPayload+16B Tag`).
pub fn encode_aead_request_header(
    cmd_key: &[u8; 16],
    hdr: &VmessRequestHeader,
    timestamp: i64,
) -> Result<BytesMut> {
    let mut rand4 = [0u8; 4];
    let mut conn_nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut rand4);
    rand::thread_rng().fill_bytes(&mut conn_nonce);

    let auth_id = create_auth_id(cmd_key, timestamp, rand4);
    let plain_cmd = hdr.encode_command_plaintext()?;
    let cmd_len = u16::try_from(plain_cmd.len())
        .map_err(|_| anyhow!("vmess header plaintext too large: {}", plain_cmd.len()))?;

    let len_key = vmess_kdf_16(
        cmd_key,
        &[
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
            &auth_id,
            &conn_nonce,
        ],
    );
    let len_iv = vmess_kdf_12(
        cmd_key,
        &[
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
            &auth_id,
            &conn_nonce,
        ],
    );
    let len_cipher = AeadCipher::new(AeadCipherKind::Aes128Gcm, &len_key)?;
    let enc_len = len_cipher.seal(&len_iv, &auth_id, &cmd_len.to_be_bytes())?;

    let payload_key = vmess_kdf_16(
        cmd_key,
        &[
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
            &auth_id,
            &conn_nonce,
        ],
    );
    let payload_iv = vmess_kdf_12(
        cmd_key,
        &[
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV,
            &auth_id,
            &conn_nonce,
        ],
    );
    let payload_cipher = AeadCipher::new(AeadCipherKind::Aes128Gcm, &payload_key)?;
    let enc_payload = payload_cipher.seal(&payload_iv, &auth_id, &plain_cmd)?;

    let mut out = BytesMut::with_capacity(16 + 18 + 8 + enc_payload.len());
    out.put_slice(&auth_id);
    out.put_slice(&enc_len);
    out.put_slice(&conn_nonce);
    out.put_slice(&enc_payload);
    Ok(out)
}

/// Decodes a VMess AEAD request header after the 16-byte `auth_id` has been read.
pub async fn decode_aead_request_header<R: AsyncRead + Unpin + ?Sized>(
    cmd_key: &[u8; 16],
    auth_id: &[u8; 16],
    reader: &mut R,
) -> Result<VmessRequestHeader> {
    let mut len_and_nonce = [0u8; 18 + 8];
    reader.read_exact(&mut len_and_nonce).await?;
    decode_aead_request_header_with_prefix(cmd_key, auth_id, &len_and_nonce, reader).await
}

/// Decodes a VMess AEAD request header given the already-read `[18B enc_len || 8B conn_nonce]`.
pub async fn decode_aead_request_header_with_prefix<R: AsyncRead + Unpin + ?Sized>(
    cmd_key: &[u8; 16],
    auth_id: &[u8; 16],
    len_and_nonce: &[u8; 26],
    reader: &mut R,
) -> Result<VmessRequestHeader> {
    let mut enc_len = [0u8; 18];
    enc_len.copy_from_slice(&len_and_nonce[..18]);
    let conn_nonce = &len_and_nonce[18..26];

    let len_key = vmess_kdf_16(
        cmd_key,
        &[
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY,
            auth_id,
            conn_nonce,
        ],
    );
    let len_iv = vmess_kdf_12(
        cmd_key,
        &[
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV,
            auth_id,
            conn_nonce,
        ],
    );
    let len_cipher = AeadCipher::new(AeadCipherKind::Aes128Gcm, &len_key)?;
    let plain_len_bytes = len_cipher.open_in_place(&len_iv, auth_id, &mut enc_len)?;
    let header_len = u16::from_be_bytes([plain_len_bytes[0], plain_len_bytes[1]]) as usize;
    if header_len > 2048 {
        bail!("vmess header length unreasonable: {header_len}");
    }

    let mut enc_payload = vec![0u8; header_len + AEAD_TAG_LEN];
    reader.read_exact(&mut enc_payload).await?;

    let payload_key = vmess_kdf_16(
        cmd_key,
        &[
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY,
            auth_id,
            conn_nonce,
        ],
    );
    let payload_iv = vmess_kdf_12(
        cmd_key,
        &[
            KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV,
            auth_id,
            conn_nonce,
        ],
    );
    let payload_cipher = AeadCipher::new(AeadCipherKind::Aes128Gcm, &payload_key)?;
    let plain = payload_cipher.open_in_place(&payload_iv, auth_id, &mut enc_payload)?;
    VmessRequestHeader::decode_command_plaintext(plain, true)
}

/// Encodes the VMess AEAD server response header (`18B EncRespLen || 20B EncRespHeader`).
pub fn encode_aead_response_header(
    req_body_key: &[u8; 16],
    req_body_iv: &[u8; 16],
    resp_auth_v: u8,
    options: u8,
) -> Result<Vec<u8>> {
    let resp_key_seed = {
        let d = Sha256::digest(req_body_key);
        let mut a = [0u8; 16];
        a.copy_from_slice(&d[..16]);
        a
    };
    let resp_iv_seed = {
        let d = Sha256::digest(req_body_iv);
        let mut a = [0u8; 16];
        a.copy_from_slice(&d[..16]);
        a
    };

    let resp_plain = [resp_auth_v, options, 0x00, 0x00];
    let resp_len = (resp_plain.len() as u16).to_be_bytes();

    let len_key = vmess_kdf_16(&resp_key_seed, &[KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY]);
    let len_iv = vmess_kdf_12(&resp_iv_seed, &[KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV]);
    let len_cipher = AeadCipher::new(AeadCipherKind::Aes128Gcm, &len_key)?;
    let enc_len = len_cipher.seal(&len_iv, &[], &resp_len)?;

    let hdr_key = vmess_kdf_16(
        &resp_key_seed,
        &[KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY],
    );
    let hdr_iv = vmess_kdf_12(
        &resp_iv_seed,
        &[KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV],
    );
    let hdr_cipher = AeadCipher::new(AeadCipherKind::Aes128Gcm, &hdr_key)?;
    let enc_hdr = hdr_cipher.seal(&hdr_iv, &[], &resp_plain)?;

    let mut out = Vec::with_capacity(enc_len.len() + enc_hdr.len());
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&enc_hdr);
    Ok(out)
}

/// Decodes and authenticates the VMess AEAD server response header, returning server `options`.
pub async fn decode_aead_response_header<R: AsyncRead + Unpin + ?Sized>(
    req_body_key: &[u8; 16],
    req_body_iv: &[u8; 16],
    expected_resp_auth_v: u8,
    reader: &mut R,
) -> Result<u8> {
    let resp_key_seed = {
        let d = Sha256::digest(req_body_key);
        let mut a = [0u8; 16];
        a.copy_from_slice(&d[..16]);
        a
    };
    let resp_iv_seed = {
        let d = Sha256::digest(req_body_iv);
        let mut a = [0u8; 16];
        a.copy_from_slice(&d[..16]);
        a
    };

    let mut enc_len = [0u8; 2 + AEAD_TAG_LEN];
    reader.read_exact(&mut enc_len).await?;

    let len_key = vmess_kdf_16(&resp_key_seed, &[KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY]);
    let len_iv = vmess_kdf_12(&resp_iv_seed, &[KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV]);
    let len_cipher = AeadCipher::new(AeadCipherKind::Aes128Gcm, &len_key)?;
    let plain_len_slice = len_cipher.open_in_place(&len_iv, &[], &mut enc_len)?;
    let resp_len = u16::from_be_bytes([plain_len_slice[0], plain_len_slice[1]]) as usize;
    if resp_len < 4 || resp_len > 1024 {
        bail!("unexpected vmess response header");
    }

    let mut enc_hdr = vec![0u8; resp_len + AEAD_TAG_LEN];
    reader.read_exact(&mut enc_hdr).await?;

    let hdr_key = vmess_kdf_16(
        &resp_key_seed,
        &[KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY],
    );
    let hdr_iv = vmess_kdf_12(
        &resp_iv_seed,
        &[KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV],
    );
    let hdr_cipher = AeadCipher::new(AeadCipherKind::Aes128Gcm, &hdr_key)?;
    let plain = hdr_cipher.open_in_place(&hdr_iv, &[], &mut enc_hdr)?;
    if plain[0] != expected_resp_auth_v {
        bail!(
            "vmess response auth v mismatch: expected 0x{expected_resp_auth_v:02x}, got 0x{:02x}",
            plain[0]
        );
    }
    let cmd_len = plain[3] as usize;
    if plain.len() < 4 + cmd_len {
        bail!("vmess response header too short");
    }
    Ok(plain[1])
}

fn legacy_md5_header_iv(timestamp: u64) -> [u8; 16] {
    let ts_be = timestamp.to_be_bytes();
    let mut md5 = Md5::new();
    for _ in 0..4 {
        Md5Digest::update(&mut md5, ts_be);
    }
    let digest = md5.finalize();
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&digest);
    iv
}

/// Encodes a legacy VMess MD5 request header (`16B HMAC-MD5(auth_uuid, ts_be) || AES-128-CFB(cmd_key, iv, plain)`).
pub fn encode_legacy_md5_request_header(
    auth_uuid: &[u8; 16],
    base_cmd_key: &[u8; 16],
    hdr: &VmessRequestHeader,
    timestamp: u64,
) -> Result<BytesMut> {
    let auth_mac = hmac_md5(auth_uuid, &timestamp.to_be_bytes());
    let iv = legacy_md5_header_iv(timestamp);
    let mut plain = hdr.encode_command_plaintext()?;
    let mut cfb = StreamCipher::new_encryptor(StreamCipherKind::Aes128Cfb, base_cmd_key, &iv)?;
    cfb.apply_keystream(&mut plain);

    let mut out = BytesMut::with_capacity(16 + plain.len());
    out.put_slice(&auth_mac);
    out.put_slice(&plain);
    Ok(out)
}

/// Decodes a legacy VMess MD5 request header incrementally over `AES-128-CFB` (`cmd_key`, `MD5(4 * ts_be)`).
pub async fn decode_legacy_md5_request_header<R: AsyncRead + Unpin + ?Sized>(
    base_cmd_key: &[u8; 16],
    timestamp: u64,
    reader: &mut R,
) -> Result<VmessRequestHeader> {
    let iv = legacy_md5_header_iv(timestamp);
    let mut cfb = StreamCipher::new_decryptor(StreamCipherKind::Aes128Cfb, base_cmd_key, &iv)?;

    // Fixed 38-byte prefix: [Ver(1), IV(16), Key(16), V(1), Opt(1), P|Sec(1), Res(1), Cmd(1)]
    let mut plain = Vec::with_capacity(80);
    let mut prefix = [0u8; 38];
    reader.read_exact(&mut prefix).await?;
    cfb.apply_keystream(&mut prefix);
    if prefix[0] != VMESS_VERSION {
        bail!("unsupported legacy vmess version: {}", prefix[0]);
    }
    plain.extend_from_slice(&prefix);

    let pad_len = (prefix[35] >> 4) as usize;
    let command = VmessCommand::from_byte(prefix[37])?;
    if command != VmessCommand::Mux {
        let mut port_atyp = [0u8; 3];
        reader.read_exact(&mut port_atyp).await?;
        cfb.apply_keystream(&mut port_atyp);
        plain.extend_from_slice(&port_atyp);
        let atyp = port_atyp[2];
        match atyp {
            0x01 => {
                let mut b = [0u8; 4];
                reader.read_exact(&mut b).await?;
                cfb.apply_keystream(&mut b);
                plain.extend_from_slice(&b);
            }
            0x02 => {
                let mut dlen_b = [0u8; 1];
                reader.read_exact(&mut dlen_b).await?;
                cfb.apply_keystream(&mut dlen_b);
                plain.push(dlen_b[0]);
                let mut domain = vec![0u8; dlen_b[0] as usize];
                reader.read_exact(&mut domain).await?;
                cfb.apply_keystream(&mut domain);
                plain.extend_from_slice(&domain);
            }
            0x03 => {
                let mut b = [0u8; 16];
                reader.read_exact(&mut b).await?;
                cfb.apply_keystream(&mut b);
                plain.extend_from_slice(&b);
            }
            other => bail!("unsupported legacy vmess ATYP 0x{other:02x}"),
        }
    }

    let mut tail = vec![0u8; pad_len + 4];
    reader.read_exact(&mut tail).await?;
    cfb.apply_keystream(&mut tail);
    plain.extend_from_slice(&tail);

    VmessRequestHeader::decode_command_plaintext(&plain, false)
}

/// Encodes the 4-byte legacy VMess MD5 response header (`AES-128-CFB(MD5(body_key), MD5(body_iv), [v, opt, 0, 0])`).
pub fn encode_legacy_md5_response_header(
    req_body_key: &[u8; 16],
    req_body_iv: &[u8; 16],
    resp_auth_v: u8,
    options: u8,
) -> Result<Vec<u8>> {
    let resp_key = Md5::digest(req_body_key);
    let resp_iv = Md5::digest(req_body_iv);
    let mut buf = vec![resp_auth_v, options, 0x00, 0x00];
    let mut cfb = StreamCipher::new_encryptor(StreamCipherKind::Aes128Cfb, &resp_key, &resp_iv)?;
    cfb.apply_keystream(&mut buf);
    Ok(buf)
}

/// Decodes the legacy VMess MD5 response header.
pub async fn decode_legacy_md5_response_header<R: AsyncRead + Unpin + ?Sized>(
    req_body_key: &[u8; 16],
    req_body_iv: &[u8; 16],
    expected_resp_auth_v: u8,
    reader: &mut R,
) -> Result<u8> {
    let resp_key = Md5::digest(req_body_key);
    let resp_iv = Md5::digest(req_body_iv);
    let mut cfb = StreamCipher::new_decryptor(StreamCipherKind::Aes128Cfb, &resp_key, &resp_iv)?;
    let mut hdr = [0u8; 4];
    reader.read_exact(&mut hdr).await?;
    cfb.apply_keystream(&mut hdr);
    if hdr[0] != expected_resp_auth_v {
        bail!(
            "legacy vmess response auth v mismatch: expected 0x{expected_resp_auth_v:02x}, got 0x{:02x}",
            hdr[0]
        );
    }
    let cmd_len = hdr[3] as usize;
    if cmd_len > 0 {
        let mut extra = vec![0u8; cmd_len];
        reader.read_exact(&mut extra).await?;
    }
    Ok(hdr[1])
}

/// Fast synchronous trial check over a slice of candidate `VmessUserEntry` objects.
pub fn trial_match_auth_id<'a>(
    entries: &'a [VmessUserEntry],
    e_auid: &[u8; 16],
    now_unix: i64,
    max_skew_secs: i64,
) -> Option<&'a VmessUserEntry> {
    entries
        .iter()
        .find(|entry| entry.verify_auth_id(e_auid, now_unix, max_skew_secs).is_some())
}
