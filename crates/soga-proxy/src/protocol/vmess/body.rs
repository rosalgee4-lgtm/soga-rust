use anyhow::{Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use md5::{Digest as Md5Digest, Md5};
use rand::RngCore;
use soga_crypto::aead::{AEAD_TAG_LEN, AeadCipher, AeadCipherKind, SpongeCursor};
use soga_crypto::stream::{StreamCipher, StreamCipherKind};

use super::{
    OPT_AUTHENTICATED_LENGTH, OPT_CHUNK_MASKING, OPT_CHUNK_STREAM, OPT_GLOBAL_PADDING,
    VmessSecurity, fnv1a_32, vmess_kdf_16,
};

pub const VMESS_MAX_CHUNK_PAYLOAD: usize = 0x3f80;
/// VMess AuthenticatedLength KDF label (`"auth_len"`).
pub const KDF_SALT_CONST_AUTH_LEN: &[u8] = b"auth_len";

/// Shake128 XOF length-mask & global-padding generator (`OPT_CHUNK_MASKING` / `OPT_GLOBAL_PADDING`).
#[derive(Debug)]
pub struct VmessMaskGenerator {
    sponge: SpongeCursor,
}

impl VmessMaskGenerator {
    pub fn new(iv: &[u8; 16]) -> Self {
        Self {
            sponge: SpongeCursor::from_slices(&[iv]),
        }
    }

    #[inline]
    pub fn next_u16(&mut self) -> u16 {
        self.sponge.next_u16_be()
    }
}

enum BodyCipher {
    None,
    Aead {
        cipher: AeadCipher,
        iv_suffix: [u8; 10],
        count: u16,
        len_cipher: Option<AeadCipher>,
        len_iv_suffix: [u8; 10],
        len_count: u16,
    },
    Aes128Cfb(StreamCipher),
}

impl BodyCipher {
    fn tag_overhead(&self, chunked: bool) -> usize {
        match self {
            Self::None => 0,
            Self::Aead { .. } => AEAD_TAG_LEN,
            Self::Aes128Cfb(_) => {
                if chunked {
                    4 // 32-bit FNV-1a prefix
                } else {
                    0
                }
            }
        }
    }
}

/// Stateful VMess body chunk encoder/decoder.
pub struct VmessBodyCodec {
    security: VmessSecurity,
    options: u8,
    cipher: BodyCipher,
    cfb_plain_buf: BytesMut,
    mask: Option<VmessMaskGenerator>,
    pending_frame: Option<PendingFrame>,
}

#[derive(Clone, Copy, Debug)]
struct PendingFrame {
    total_wire_len: usize,
    padding_len: usize,
}

/// Derives the 32-byte VMess ChaCha20-Poly1305 key via double MD5:
/// `K[0..16] = MD5(body_key)`, `K[16..32] = MD5(K[0..16])`.
pub fn derive_vmess_chacha20_key(body_key: &[u8; 16]) -> [u8; 32] {
    let first = Md5::digest(body_key);
    let second = Md5::digest(first);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

impl VmessBodyCodec {
    pub fn new(
        security: VmessSecurity,
        options: u8,
        body_key: &[u8; 16],
        body_iv: &[u8; 16],
        is_decrypt: bool,
    ) -> Result<Self> {
        Self::with_auth_len_keys(
            security,
            options,
            body_key,
            body_iv,
            body_key,
            body_iv,
            is_decrypt,
        )
    }

    /// Constructs a `VmessBodyCodec` where payload encryption and `ShakeMask` use the directional
    /// `(body_key, body_iv)` (`req_*` for uplink, `resp_*` for downlink), while `OPT_AUTHENTICATED_LENGTH`
    /// derives its length AEAD cipher and nonce suffix from `(auth_len_key, auth_len_iv)`
    /// (which is always `(request_body_key, request_body_iv)` in both directions).
    pub fn with_auth_len_keys(
        security: VmessSecurity,
        options: u8,
        body_key: &[u8; 16],
        body_iv: &[u8; 16],
        auth_len_key: &[u8; 16],
        auth_len_iv: &[u8; 16],
        is_decrypt: bool,
    ) -> Result<Self> {
        let security = security.resolved();
        let mask = if (options & (OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING)) != 0 {
            Some(VmessMaskGenerator::new(body_iv))
        } else {
            None
        };

        let mut iv_suffix = [0u8; 10];
        iv_suffix.copy_from_slice(&body_iv[2..12]);

        let mut auth_len_iv_suffix = [0u8; 10];
        auth_len_iv_suffix.copy_from_slice(&auth_len_iv[2..12]);

        let build_auth_len_cipher = |kind: AeadCipherKind| -> Result<(Option<AeadCipher>, [u8; 10])> {
            if (options & OPT_AUTHENTICATED_LENGTH) == 0 {
                return Ok((None, [0u8; 10]));
            }
            // Both request and response directions derive the length AEAD key from
            // `vmess_kdf_16(request_body_key, &[b"auth_len"])` and base their length nonce
            // on `request_body_iv[2..12]`, each maintaining its own u16 chunk counter.
            let derived16 = vmess_kdf_16(auth_len_key, &[KDF_SALT_CONST_AUTH_LEN]);
            let c = match kind {
                AeadCipherKind::Aes128Gcm => AeadCipher::new(kind, &derived16)?,
                AeadCipherKind::ChaCha20Poly1305 => {
                    let k32 = derive_vmess_chacha20_key(&derived16);
                    AeadCipher::new(kind, &k32)?
                }
                _ => unreachable!(),
            };
            Ok((Some(c), auth_len_iv_suffix))
        };

        let cipher = match security {
            VmessSecurity::None | VmessSecurity::Zero => BodyCipher::None,
            VmessSecurity::Aes128Gcm | VmessSecurity::Auto => {
                let cipher = AeadCipher::new(AeadCipherKind::Aes128Gcm, body_key)?;
                let (len_cipher, len_iv_suffix) = build_auth_len_cipher(AeadCipherKind::Aes128Gcm)?;
                BodyCipher::Aead {
                    cipher,
                    iv_suffix,
                    count: 0,
                    len_cipher,
                    len_iv_suffix,
                    len_count: 0,
                }
            }
            VmessSecurity::ChaCha20Poly1305 => {
                let key32 = derive_vmess_chacha20_key(body_key);
                let cipher = AeadCipher::new(AeadCipherKind::ChaCha20Poly1305, &key32)?;
                let (len_cipher, len_iv_suffix) =
                    build_auth_len_cipher(AeadCipherKind::ChaCha20Poly1305)?;
                BodyCipher::Aead {
                    cipher,
                    iv_suffix,
                    count: 0,
                    len_cipher,
                    len_iv_suffix,
                    len_count: 0,
                }
            }
            VmessSecurity::Aes128Cfb => {
                let sc = if is_decrypt {
                    StreamCipher::new_decryptor(StreamCipherKind::Aes128Cfb, body_key, body_iv)?
                } else {
                    StreamCipher::new_encryptor(StreamCipherKind::Aes128Cfb, body_key, body_iv)?
                };
                BodyCipher::Aes128Cfb(sc)
            }
        };

        Ok(Self {
            security,
            options,
            cipher,
            cfb_plain_buf: BytesMut::new(),
            mask,
            pending_frame: None,
        })
    }

    /// Applies the continuous `Aes128Cfb` keystream in-place when `self.security == Aes128Cfb`
    /// (used for legacy MD5 4-byte response headers that share the continuous response CFB stream
    /// with subsequent response body chunks).
    pub fn apply_cfb_prefix_in_place(&mut self, bytes: &mut [u8]) {
        if let BodyCipher::Aes128Cfb(sc) = &mut self.cipher {
            sc.apply_keystream(bytes);
        }
    }

    #[inline]
    pub const fn is_aes128_cfb(&self) -> bool {
        matches!(self.cipher, BodyCipher::Aes128Cfb(_))
    }

    #[inline]
    pub fn is_chunked(&self) -> bool {
        if self.security == VmessSecurity::Zero {
            return false;
        }
        (self.options & OPT_CHUNK_STREAM) != 0
            || matches!(
                self.security,
                VmessSecurity::Aes128Gcm | VmessSecurity::ChaCha20Poly1305
            )
    }

    #[inline]
    pub fn has_pending_frame(&self) -> bool {
        self.pending_frame.is_some() || !self.cfb_plain_buf.is_empty()
    }

    #[inline]
    fn next_padding_and_mask(&mut self) -> (usize, u16) {
        let mut pad_len = 0usize;
        let mut len_mask = 0u16;
        let is_auth_len = matches!(
            &self.cipher,
            BodyCipher::Aead {
                len_cipher: Some(_),
                ..
            }
        );
        if let Some(mask_gen) = &mut self.mask {
            if (self.options & (OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING))
                == (OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING)
            {
                pad_len = (mask_gen.next_u16() % 64) as usize;
            }
            if !is_auth_len && (self.options & OPT_CHUNK_MASKING) != 0 {
                len_mask = mask_gen.next_u16();
            }
        }
        (pad_len, len_mask)
    }

    /// Encodes one plaintext chunk (or empty EOF chunk when `plaintext.is_empty()`) into `dst`.
    pub fn encode_chunk(&mut self, plaintext: &[u8], dst: &mut BytesMut) -> Result<()> {
        if !self.is_chunked() {
            let start = dst.len();
            dst.extend_from_slice(plaintext);
            if let BodyCipher::Aes128Cfb(sc) = &mut self.cipher {
                sc.apply_keystream(&mut dst[start..]);
            }
            return Ok(());
        }

        let chunk_start = dst.len();
        let (padding_len, len_mask) = self.next_padding_and_mask();
        let overhead = self.cipher.tag_overhead(true);
        let raw_size = plaintext.len() + overhead + padding_len;
        if raw_size > usize::from(u16::MAX) {
            bail!("vmess chunk exceeds u16 maximum: {raw_size}");
        }

        // Write length header (either 18B AEAD-authenticated length or 2B Shake128-masked u16)
        match &mut self.cipher {
            BodyCipher::Aead {
                len_cipher: Some(lc),
                len_iv_suffix,
                len_count,
                ..
            } => {
                let mut nonce = [0u8; 12];
                nonce[0..2].copy_from_slice(&len_count.to_be_bytes());
                nonce[2..12].copy_from_slice(len_iv_suffix);
                *len_count = len_count.wrapping_add(1);
                let plain_len_val = ((raw_size - AEAD_TAG_LEN) as u16).to_be_bytes();
                let enc_len = lc.seal(&nonce, &[], &plain_len_val)?;
                dst.extend_from_slice(&enc_len);
            }
            _ => {
                let wire_size = (raw_size as u16) ^ len_mask;
                dst.put_u16(wire_size);
            }
        }

        // Write encrypted payload (or empty EOF marker tag)
        match &mut self.cipher {
            BodyCipher::None => {
                dst.extend_from_slice(plaintext);
                if padding_len > 0 {
                    let pad_start = dst.len();
                    dst.resize(pad_start + padding_len, 0);
                    rand::thread_rng().fill_bytes(&mut dst[pad_start..]);
                }
            }
            BodyCipher::Aead {
                cipher,
                iv_suffix,
                count,
                ..
            } => {
                let mut nonce = [0u8; 12];
                nonce[0..2].copy_from_slice(&count.to_be_bytes());
                nonce[2..12].copy_from_slice(iv_suffix);
                *count = count.wrapping_add(1);
                let start = dst.len();
                dst.extend_from_slice(plaintext);
                let tag = cipher.seal_in_place_separate_tag(&nonce, &[], &mut dst[start..])?;
                dst.extend_from_slice(&tag);
                if padding_len > 0 {
                    let pad_start = dst.len();
                    dst.resize(pad_start + padding_len, 0);
                    rand::thread_rng().fill_bytes(&mut dst[pad_start..]);
                }
            }
            BodyCipher::Aes128Cfb(sc) => {
                let checksum = fnv1a_32(plaintext);
                dst.put_u32(checksum);
                dst.extend_from_slice(plaintext);
                if padding_len > 0 {
                    let pad_start = dst.len();
                    dst.resize(pad_start + padding_len, 0);
                    rand::thread_rng().fill_bytes(&mut dst[pad_start..]);
                }
                // Continuous outer AES-128-CFB over `[2B masked length || 4B FNV1a || payload || padding]`
                sc.apply_keystream(&mut dst[chunk_start..]);
            }
        }

        Ok(())
    }

    /// Encodes an arbitrary-length slice by splitting into `<= VMESS_MAX_CHUNK_PAYLOAD` chunks.
    pub fn encode_payload(&mut self, mut data: &[u8], dst: &mut BytesMut) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if !self.is_chunked() {
            return self.encode_chunk(data, dst);
        }
        while !data.is_empty() {
            let n = data.len().min(VMESS_MAX_CHUNK_PAYLOAD);
            self.encode_chunk(&data[..n], dst)?;
            data = &data[n..];
        }
        Ok(())
    }

    /// Encodes the VMess chunked EOF termination marker (`payload_len == 0`).
    pub fn encode_eof(&mut self, dst: &mut BytesMut) -> Result<()> {
        if self.is_chunked() {
            self.encode_chunk(&[], dst)?;
        }
        Ok(())
    }

    /// Attempts to decode the next chunk from `src`.
    /// Returns:
    /// - `Ok(Some(Bytes))` with non-empty decrypted payload bytes (or empty `Bytes` on EOF chunk!)
    /// - `Ok(None)` when `src` needs more bytes from the transport.
    pub fn decode_chunk(&mut self, src: &mut BytesMut) -> Result<Option<Bytes>> {
        if !self.is_chunked() {
            if src.is_empty() {
                return Ok(None);
            }
            let mut chunk = src.split();
            if let BodyCipher::Aes128Cfb(sc) = &mut self.cipher {
                sc.apply_keystream(&mut chunk);
            }
            return Ok(Some(chunk.freeze()));
        }

        let is_cfb = if let BodyCipher::Aes128Cfb(sc) = &mut self.cipher {
            if !src.is_empty() {
                let mut encrypted = src.split();
                sc.apply_keystream(&mut encrypted);
                self.cfb_plain_buf.extend_from_slice(&encrypted);
            }
            true
        } else {
            false
        };

        let frame = match self.pending_frame {
            Some(f) => f,
            None => {
                let is_auth_len = matches!(
                    &self.cipher,
                    BodyCipher::Aead {
                        len_cipher: Some(_),
                        ..
                    }
                );
                let hdr_len = if is_auth_len { 2 + AEAD_TAG_LEN } else { 2 };
                let avail_len = if is_cfb {
                    self.cfb_plain_buf.len()
                } else {
                    src.len()
                };
                if avail_len < hdr_len {
                    return Ok(None);
                }
                let (padding_len, len_mask) = self.next_padding_and_mask();
                let buf_ref: &mut BytesMut = if is_cfb {
                    &mut self.cfb_plain_buf
                } else {
                    src
                };
                let total_wire_len = match &mut self.cipher {
                    BodyCipher::Aead {
                        len_cipher: Some(lc),
                        len_iv_suffix,
                        len_count,
                        ..
                    } => {
                        let mut enc_hdr = buf_ref.split_to(2 + AEAD_TAG_LEN);
                        let mut nonce = [0u8; 12];
                        nonce[0..2].copy_from_slice(&len_count.to_be_bytes());
                        nonce[2..12].copy_from_slice(len_iv_suffix);
                        *len_count = len_count.wrapping_add(1);
                        let plain_len = lc.open_in_place(&nonce, &[], &mut enc_hdr)?;
                        usize::from(u16::from_be_bytes([plain_len[0], plain_len[1]])) + AEAD_TAG_LEN
                    }
                    _ => {
                        let hdr = buf_ref.split_to(2);
                        let raw_u16 = u16::from_be_bytes([hdr[0], hdr[1]]) ^ len_mask;
                        usize::from(raw_u16)
                    }
                };

                let f = PendingFrame {
                    total_wire_len,
                    padding_len,
                };
                self.pending_frame = Some(f);
                f
            }
        };

        let buf_ref: &mut BytesMut = if is_cfb {
            &mut self.cfb_plain_buf
        } else {
            src
        };
        if buf_ref.len() < frame.total_wire_len {
            return Ok(None);
        }

        self.pending_frame = None;
        let mut frame_bytes = buf_ref.split_to(frame.total_wire_len);
        if frame.total_wire_len < frame.padding_len {
            bail!("vmess chunk too short for global padding");
        }
        let body_len = frame.total_wire_len - frame.padding_len;
        frame_bytes.truncate(body_len);

        let overhead = self.cipher.tag_overhead(true);
        if body_len < overhead {
            bail!("vmess chunk too short: {body_len} < {overhead}");
        }

        match &mut self.cipher {
            BodyCipher::None => Ok(Some(frame_bytes.freeze())),
            BodyCipher::Aead {
                cipher,
                iv_suffix,
                count,
                ..
            } => {
                let mut nonce = [0u8; 12];
                nonce[0..2].copy_from_slice(&count.to_be_bytes());
                nonce[2..12].copy_from_slice(iv_suffix);
                *count = count.wrapping_add(1);
                let pt_len = cipher.open_in_place(&nonce, &[], &mut frame_bytes)?.len();
                frame_bytes.truncate(pt_len);
                Ok(Some(frame_bytes.freeze()))
            }
            BodyCipher::Aes128Cfb(_) => {
                let expected_fnv = u32::from_be_bytes(frame_bytes[0..4].try_into().unwrap());
                let payload = frame_bytes.split_off(4);
                if payload.is_empty() {
                    // Legacy CFB EOF marker (`len == 4`, FNV1a(""))
                    return Ok(Some(Bytes::new()));
                }
                let actual_fnv = fnv1a_32(&payload);
                if expected_fnv != actual_fnv {
                    bail!("vmess cfb chunk fnv1a mismatch");
                }
                Ok(Some(payload.freeze()))
            }
        }
    }
}
