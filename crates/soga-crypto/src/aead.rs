use std::fmt;
use std::str::FromStr;

use aes_gcm::aead::AeadInPlace as RustCryptoAeadInPlace;
use aes_gcm::aead::consts::U12;
use aes_gcm::{AesGcm, KeyInit as AesGcmKeyInit};
use anyhow::{Result, anyhow, bail};
use blake2::Blake2b;
use blake2::digest::consts::U32 as Blake2U32;
use bytes::BytesMut;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use poly1305::Poly1305;
use ring::aead::{
    AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce as RingNonce, UnboundKey,
};
use sha1::Sha1;
use sha2::Sha256;
use sha3::digest::{ExtendableOutput, Update as Sha3Update, XofReader};
use sha3::{Sha3_256, Shake128, Shake128Reader, Shake256, Shake256Reader};

/// 192-bit key / 96-bit nonce AES-GCM instantiation on top of RustCrypto `aes-gcm`.
pub type Aes192Gcm = AesGcm<aes::Aes192, U12>;

/// Standard AEAD authentication tag length in bytes (128 bits).
pub const AEAD_TAG_LEN: usize = 16;

/// HKDF-SHA1 info string for classic Shadowsocks AEAD subkey derivation.
pub const SS_SUBKEY_INFO: &[u8] = b"ss-subkey";

pub const SS2022_SESSION_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";

/// BLAKE3 `derive_key` context string for Shadowsocks-2022 EIH identity headers.
pub const SS2022_IDENTITY_SUBKEY_CONTEXT: &str = "shadowsocks 2022 identity subkey";

const AEAD_KEY_LENS: [usize; 5] = [16, 24, 32, 32, 32];

/// Supported AEAD cipher suites across Shadowsocks, Shadowsocks-2022, VMess, VLESS, REALITY, and Mieru.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AeadCipherKind {
    Aes128Gcm = 0,
    Aes192Gcm = 1,
    Aes256Gcm = 2,
    ChaCha20Poly1305 = 3,
    XChaCha20Poly1305 = 4,
}

impl AeadCipherKind {
    pub const ALL: [Self; 5] = [
        Self::Aes128Gcm,
        Self::Aes192Gcm,
        Self::Aes256Gcm,
        Self::ChaCha20Poly1305,
        Self::XChaCha20Poly1305,
    ];

    #[inline]
    pub const fn key_len(self) -> usize {
        AEAD_KEY_LENS[self as usize]
    }

    #[inline]
    pub const fn salt_len(self) -> usize {
        AEAD_KEY_LENS[self as usize]
    }

    #[inline]
    pub const fn nonce_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 => 24,
            Self::Aes128Gcm | Self::Aes192Gcm | Self::Aes256Gcm | Self::ChaCha20Poly1305 => 12,
        }
    }

    #[inline]
    pub const fn tag_len(self) -> usize {
        AEAD_TAG_LEN
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes192Gcm => "aes-192-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-ietf-poly1305",
            Self::XChaCha20Poly1305 => "xchacha20-ietf-poly1305",
        }
    }

    /// Parses standard, Shadowsocks, and Shadowsocks-2022 cipher identifiers.
    pub fn from_name(name: &str) -> Option<Self> {
        let normalized = name.trim();
        if normalized.eq_ignore_ascii_case("aes-128-gcm")
            || normalized.eq_ignore_ascii_case("aead_aes_128_gcm")
            || normalized.eq_ignore_ascii_case("2022-blake3-aes-128-gcm")
            || normalized.eq_ignore_ascii_case("aes128gcm")
        {
            Some(Self::Aes128Gcm)
        } else if normalized.eq_ignore_ascii_case("aes-192-gcm")
            || normalized.eq_ignore_ascii_case("aead_aes_192_gcm")
            || normalized.eq_ignore_ascii_case("2022-blake3-aes-192-gcm")
            || normalized.eq_ignore_ascii_case("aes192gcm")
        {
            Some(Self::Aes192Gcm)
        } else if normalized.eq_ignore_ascii_case("aes-256-gcm")
            || normalized.eq_ignore_ascii_case("aead_aes_256_gcm")
            || normalized.eq_ignore_ascii_case("2022-blake3-aes-256-gcm")
            || normalized.eq_ignore_ascii_case("aes256gcm")
        {
            Some(Self::Aes256Gcm)
        } else if normalized.eq_ignore_ascii_case("chacha20-ietf-poly1305")
            || normalized.eq_ignore_ascii_case("chacha20-poly1305")
            || normalized.eq_ignore_ascii_case("aead_chacha20_poly1305")
            || normalized.eq_ignore_ascii_case("2022-blake3-chacha20-poly1305")
            || normalized.eq_ignore_ascii_case("chacha20poly1305")
        {
            Some(Self::ChaCha20Poly1305)
        } else if normalized.eq_ignore_ascii_case("xchacha20-ietf-poly1305")
            || normalized.eq_ignore_ascii_case("xchacha20-poly1305")
            || normalized.eq_ignore_ascii_case("2022-blake3-xchacha20-poly1305")
            || normalized.eq_ignore_ascii_case("xchacha20poly1305")
        {
            Some(Self::XChaCha20Poly1305)
        } else {
            None
        }
    }

    #[inline]
    pub fn is_ss2022_cipher_name(name: &str) -> bool {
        let trimmed = name.trim();
        trimmed
            .as_bytes()
            .get(..12)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"2022-blake3-"))
    }
}

impl fmt::Display for AeadCipherKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AeadCipherKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_name(s).ok_or_else(|| anyhow!("unsupported aead cipher: {s}"))
    }
}

enum AeadBackend {
    /// Assembly-accelerated `ring::aead::LessSafeKey` for AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305.
    Ring(LessSafeKey),
    /// RustCrypto `AesGcm<aes::Aes192, U12>` for 24-byte key AES-192-GCM.
    Aes192Gcm(Box<Aes192Gcm>),
    /// RustCrypto `chacha20poly1305::XChaCha20Poly1305` for 24-byte nonce XChaCha20-Poly1305.
    XChaCha20Poly1305(Box<chacha20poly1305::XChaCha20Poly1305>),
}

/// Unified hybrid-backend AEAD cipher.
pub struct AeadCipher {
    kind: AeadCipherKind,
    backend: AeadBackend,
}

impl fmt::Debug for AeadCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AeadCipher")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl AeadCipher {
    /// Constructs a new `AeadCipher` from the cipher kind and raw key bytes.
    pub fn new(kind: AeadCipherKind, key: &[u8]) -> Result<Self> {
        let expected = kind.key_len();
        if key.len() != expected {
            bail!(
                "invalid aead key length for {}: expected {}, got {}",
                kind,
                expected,
                key.len()
            );
        }

        let backend = match kind {
            AeadCipherKind::Aes128Gcm => {
                let unbound = UnboundKey::new(&AES_128_GCM, key)
                    .map_err(|_| anyhow!("failed to initialize AES-128-GCM key"))?;
                AeadBackend::Ring(LessSafeKey::new(unbound))
            }
            AeadCipherKind::Aes256Gcm => {
                let unbound = UnboundKey::new(&AES_256_GCM, key)
                    .map_err(|_| anyhow!("failed to initialize AES-256-GCM key"))?;
                AeadBackend::Ring(LessSafeKey::new(unbound))
            }
            AeadCipherKind::ChaCha20Poly1305 => {
                let unbound = UnboundKey::new(&CHACHA20_POLY1305, key)
                    .map_err(|_| anyhow!("failed to initialize ChaCha20-Poly1305 key"))?;
                AeadBackend::Ring(LessSafeKey::new(unbound))
            }
            AeadCipherKind::Aes192Gcm => {
                let cipher = <Aes192Gcm as AesGcmKeyInit>::new_from_slice(key)
                    .map_err(|_| anyhow!("failed to initialize AES-192-GCM key"))?;
                AeadBackend::Aes192Gcm(Box::new(cipher))
            }
            AeadCipherKind::XChaCha20Poly1305 => {
                let cipher =
                    <chacha20poly1305::XChaCha20Poly1305 as chacha20poly1305::KeyInit>::new_from_slice(
                        key,
                    )
                    .map_err(|_| anyhow!("failed to initialize XChaCha20-Poly1305 key"))?;
                AeadBackend::XChaCha20Poly1305(Box::new(cipher))
            }
        };

        Ok(Self { kind, backend })
    }

    #[inline]
    pub const fn kind(&self) -> AeadCipherKind {
        self.kind
    }

    #[inline]
    pub const fn key_len(&self) -> usize {
        self.kind.key_len()
    }

    #[inline]
    pub const fn nonce_len(&self) -> usize {
        self.kind.nonce_len()
    }

    #[inline]
    pub const fn tag_len(&self) -> usize {
        AEAD_TAG_LEN
    }

    /// Encrypts `buffer` in place and returns the detached 16-byte authentication tag.
    pub fn seal_in_place_separate_tag(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN]> {
        let expected_nonce = self.kind.nonce_len();
        if nonce.len() != expected_nonce {
            bail!(
                "invalid aead nonce length for {}: expected {}, got {}",
                self.kind,
                expected_nonce,
                nonce.len()
            );
        }

        match &self.backend {
            AeadBackend::Ring(key) => {
                let ring_nonce = RingNonce::try_assume_unique_for_key(nonce)
                    .map_err(|_| anyhow!("invalid ring nonce length"))?;
                let tag = key
                    .seal_in_place_separate_tag(ring_nonce, Aad::from(aad), buffer)
                    .map_err(|_| anyhow!("aead seal_in_place failed"))?;
                let mut out = [0u8; AEAD_TAG_LEN];
                out.copy_from_slice(tag.as_ref());
                Ok(out)
            }
            AeadBackend::Aes192Gcm(cipher) => {
                let n = aes_gcm::Nonce::from_slice(nonce);
                let tag = cipher
                    .encrypt_in_place_detached(n, aad, buffer)
                    .map_err(|_| anyhow!("AES-192-GCM seal_in_place failed"))?;
                let mut out = [0u8; AEAD_TAG_LEN];
                out.copy_from_slice(tag.as_slice());
                Ok(out)
            }
            AeadBackend::XChaCha20Poly1305(cipher) => {
                let n = chacha20poly1305::XNonce::from_slice(nonce);
                let tag = cipher
                    .encrypt_in_place_detached(n, aad, buffer)
                    .map_err(|_| anyhow!("XChaCha20-Poly1305 seal_in_place failed"))?;
                let mut out = [0u8; AEAD_TAG_LEN];
                out.copy_from_slice(tag.as_slice());
                Ok(out)
            }
        }
    }

    /// Alias matching `WORKSPACE_CONTRACT.md`: seals `buffer_with_plaintext` in place and returns the 16-byte tag.
    #[inline]
    pub fn seal_in_place(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer_with_plaintext: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN]> {
        self.seal_in_place_separate_tag(nonce, aad, buffer_with_plaintext)
    }

    /// Encrypts `buffer` in place and appends the 16-byte authentication tag (works with `Vec<u8>`, `BytesMut`, etc.).
    pub fn seal_in_place_append_tag<B>(&self, nonce: &[u8], aad: &[u8], buffer: &mut B) -> Result<()>
    where
        B: AsMut<[u8]> + Extend<u8>,
    {
        let tag = self.seal_in_place_separate_tag(nonce, aad, buffer.as_mut())?;
        buffer.extend(tag);
        Ok(())
    }

    /// Authenticates and decrypts `buffer` in place using a detached 16-byte `tag`.
    /// On authentication failure, zeroes `buffer` to prevent unauthenticated plaintext leakage.
    pub fn open_in_place_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<()> {
        let expected_nonce = self.kind.nonce_len();
        if nonce.len() != expected_nonce {
            bail!(
                "invalid aead nonce length for {}: expected {}, got {}",
                self.kind,
                expected_nonce,
                nonce.len()
            );
        }

        match &self.backend {
            AeadBackend::Ring(key) => {
                let mut combined = Vec::with_capacity(buffer.len() + AEAD_TAG_LEN);
                combined.extend_from_slice(buffer);
                combined.extend_from_slice(tag);
                let ring_nonce = RingNonce::try_assume_unique_for_key(nonce)
                    .map_err(|_| anyhow!("invalid ring nonce length"))?;
                match key.open_in_place(ring_nonce, Aad::from(aad), &mut combined) {
                    Ok(plain) => {
                        buffer.copy_from_slice(plain);
                        Ok(())
                    }
                    Err(_) => {
                        buffer.fill(0);
                        bail!("aead authentication failed")
                    }
                }
            }
            AeadBackend::Aes192Gcm(cipher) => {
                let n = aes_gcm::Nonce::from_slice(nonce);
                let t = aes_gcm::Tag::from_slice(tag);
                if cipher.decrypt_in_place_detached(n, aad, buffer, t).is_err() {
                    buffer.fill(0);
                    bail!("aead authentication failed");
                }
                Ok(())
            }
            AeadBackend::XChaCha20Poly1305(cipher) => {
                let n = chacha20poly1305::XNonce::from_slice(nonce);
                let t = chacha20poly1305::Tag::from_slice(tag);
                if cipher.decrypt_in_place_detached(n, aad, buffer, t).is_err() {
                    buffer.fill(0);
                    bail!("aead authentication failed");
                }
                Ok(())
            }
        }
    }

    /// Authenticates and decrypts `buffer_with_tag` (`ciphertext || 16B tag`) in place,
    /// returning the decrypted plaintext prefix slice.
    /// On authentication failure, zeroes the ciphertext region before returning `Err`.
    pub fn open_in_place<'a>(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer_with_tag: &'a mut [u8],
    ) -> Result<&'a [u8]> {
        let plain = self.open_in_place_mut(nonce, aad, buffer_with_tag)?;
        Ok(&*plain)
    }

    /// Mutable variant of [`Self::open_in_place`] returning `&'a mut [u8]`.
    pub fn open_in_place_mut<'a>(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer_with_tag: &'a mut [u8],
    ) -> Result<&'a mut [u8]> {
        let expected_nonce = self.kind.nonce_len();
        if nonce.len() != expected_nonce {
            bail!(
                "invalid aead nonce length for {}: expected {}, got {}",
                self.kind,
                expected_nonce,
                nonce.len()
            );
        }
        if buffer_with_tag.len() < AEAD_TAG_LEN {
            bail!(
                "aead ciphertext too short: {} < {}",
                buffer_with_tag.len(),
                AEAD_TAG_LEN
            );
        }

        let pt_len = buffer_with_tag.len() - AEAD_TAG_LEN;
        match &self.backend {
            AeadBackend::Ring(key) => {
                let ring_nonce = RingNonce::try_assume_unique_for_key(nonce)
                    .map_err(|_| anyhow!("invalid ring nonce length"))?;
                if key
                    .open_in_place(ring_nonce, Aad::from(aad), buffer_with_tag)
                    .is_err()
                {
                    buffer_with_tag[..pt_len].fill(0);
                    bail!("aead authentication failed");
                }
                Ok(&mut buffer_with_tag[..pt_len])
            }
            AeadBackend::Aes192Gcm(cipher) => {
                let (ct, tag_bytes) = buffer_with_tag.split_at_mut(pt_len);
                let n = aes_gcm::Nonce::from_slice(nonce);
                let tag = aes_gcm::Tag::from_slice(tag_bytes);
                if cipher.decrypt_in_place_detached(n, aad, ct, tag).is_err() {
                    ct.fill(0);
                    bail!("aead authentication failed");
                }
                Ok(&mut buffer_with_tag[..pt_len])
            }
            AeadBackend::XChaCha20Poly1305(cipher) => {
                let (ct, tag_bytes) = buffer_with_tag.split_at_mut(pt_len);
                let n = chacha20poly1305::XNonce::from_slice(nonce);
                let tag = chacha20poly1305::Tag::from_slice(tag_bytes);
                if cipher.decrypt_in_place_detached(n, aad, ct, tag).is_err() {
                    ct.fill(0);
                    bail!("aead authentication failed");
                }
                Ok(&mut buffer_with_tag[..pt_len])
            }
        }
    }

    /// Convenience helper sealing a [`BytesMut`] buffer in place and appending the 16-byte tag.
    #[inline]
    pub fn seal_bytes_mut(&self, nonce: &[u8], aad: &[u8], buffer: &mut BytesMut) -> Result<()> {
        buffer.reserve(AEAD_TAG_LEN);
        let tag = self.seal_in_place_separate_tag(nonce, aad, buffer.as_mut())?;
        buffer.extend_from_slice(&tag);
        Ok(())
    }

    /// Allocates and returns `ciphertext || 16B tag`.
    pub fn seal(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN);
        out.extend_from_slice(plaintext);
        let tag = self.seal_in_place_separate_tag(nonce, aad, &mut out)?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Authenticates and decrypts `ciphertext_with_tag` into a newly allocated plaintext `Vec<u8>`.
    pub fn open(&self, nonce: &[u8], aad: &[u8], ciphertext_with_tag: &[u8]) -> Result<Vec<u8>> {
        if ciphertext_with_tag.len() < AEAD_TAG_LEN {
            bail!(
                "aead ciphertext too short: {} < {}",
                ciphertext_with_tag.len(),
                AEAD_TAG_LEN
            );
        }
        let mut buf = ciphertext_with_tag.to_vec();
        let pt_len = self.open_in_place(nonce, aad, &mut buf)?.len();
        buf.truncate(pt_len);
        Ok(buf)
    }
}

/// Little-endian ripple-carry nonce increment ( — Shadowsocks / Shadowsocks-2022).
#[inline]
pub fn increment_nonce_le(nonce: &mut [u8]) {
    for byte in nonce.iter_mut() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            break;
        }
    }
}

/// Big-endian ripple-carry nonce increment (— Mieru / VLESS Encryption).
#[inline]
pub fn increment_nonce_be(nonce: &mut [u8]) {
    for byte in nonce.iter_mut().rev() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            break;
        }
    }
}

/// OpenSSL-compatible `EVP_BytesToKey` with MD5 (1 iteration, un-salted) used by Shadowsocks & SSR.
///
/// $D_0 = \text{MD5}(\text{password})$, $D_i = \text{MD5}(D_{i-1} \parallel \text{password})$.
pub fn evp_bytes_to_key_md5(password: &[u8], key_len: usize) -> Vec<u8> {
    if key_len == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(key_len.div_ceil(16) * 16);
    let mut prev_block: Option<[u8; 16]> = None;

    while out.len() < key_len {
        let mut hasher = Md5::new();
        if let Some(prev) = &prev_block {
            Md5Digest::update(&mut hasher, prev);
        }
        Md5Digest::update(&mut hasher, password);
        let digest = hasher.finalize();
        let mut block = [0u8; 16];
        block.copy_from_slice(&digest);
        out.extend_from_slice(&block);
        prev_block = Some(block);
    }

    out.truncate(key_len);
    out
}

/// Fallible HKDF-SHA1 key derivation.
pub fn try_hkdf_sha1(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    let hk = Hkdf::<Sha1>::new(Some(salt), ikm);
    hk.expand(info, out)
        .map_err(|_| anyhow!("hkdf-sha1 output length {} exceeds maximum", out.len()))
}

/// Classic Shadowsocks AEAD subkey derivation: `HKDF-SHA1(ikm = master_key, salt = salt, info = b"ss-subkey")`.
pub fn hkdf_sha1_ss_subkey(master_key: &[u8], salt: &[u8], out: &mut [u8]) {
    try_hkdf_sha1(master_key, salt, SS_SUBKEY_INFO, out)
        .expect("ss-subkey output length within HKDF-SHA1 limit (5100 bytes)");
}

/// Shadowsocks-2022 session subkey derivation:
/// `BLAKE3::derive_key("shadowsocks 2022 session subkey", psk || salt)`.
pub fn blake3_ss2022_session_subkey(psk: &[u8], salt: &[u8], out: &mut [u8]) {
    blake3_derive_key(SS2022_SESSION_SUBKEY_CONTEXT, &[psk, salt], out);
}

/// Shadowsocks-2022 EIH identity subkey derivation:
/// `BLAKE3::derive_key("shadowsocks 2022 identity subkey", psk || salt)`.
pub fn blake3_ss2022_identity_subkey(psk: &[u8], salt: &[u8], out: &mut [u8]) {
    blake3_derive_key(SS2022_IDENTITY_SUBKEY_CONTEXT, &[psk, salt], out);
}

/// Generic multi-slice BLAKE3 `derive_key` XOF helper.
pub fn blake3_derive_key(context: &str, parts: &[&[u8]], out: &mut [u8]) {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize_xof().fill(out);
}

/// Fallible HKDF-SHA256 key derivation.
pub fn try_hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    hk.expand(info, out)
        .map_err(|_| anyhow!("hkdf-sha256 output length {} exceeds maximum", out.len()))
}

/// HKDF-SHA256 key derivation used by REALITY (`info = b"REALITY"`), TLS 1.3, and VLESS Encryption.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) {
    try_hkdf_sha256(ikm, salt, info, out)
        .expect("output length within HKDF-SHA256 limit (8160 bytes)");
}

/// Computes a 32-byte `SHA3-256` digest.
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    use sha3::Digest;
    let digest = Sha3_256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Computes a 32-byte `BLAKE2b-256` digest over one or more slices (used by Hysteria2 Salamander obfuscation).
pub fn blake2b_256(parts: &[&[u8]]) -> [u8; 32] {
    use blake2::Digest;
    type Blake2b256 = Blake2b<Blake2U32>;
    let mut hasher = Blake2b256::new();
    for part in parts {
        Digest::update(&mut hasher, part);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Computes a 16-byte `HMAC-MD5` tag (used by ShadowsocksR `auth_aes128_md5` and `auth_chain_*` & VMess legacy).
pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = <Hmac<Md5> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    Mac::update(&mut mac, data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    out
}

/// Computes a 20-byte `HMAC-SHA1` tag (used by ShadowsocksR `auth_aes128_sha1`).
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    Mac::update(&mut mac, data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    out
}

/// Computes a 32-byte `HMAC-SHA256` tag (used by VMess AEAD KDF and TLS/REALITY).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    Mac::update(&mut mac, data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// Computes a standalone 16-byte one-time `Poly1305` authenticator tag.
pub fn poly1305_tag(one_time_key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mac = Poly1305::new(one_time_key.into());
    let tag = mac.compute_unpadded(msg);
    let mut out = [0u8; 16];
    out.copy_from_slice(tag.as_slice());
    out
}

/// One-shot `SHAKE128` XOF derivation over one or more input slices.
pub fn shake128_xof(inputs: &[&[u8]], out: &mut [u8]) {
    let mut hasher = Shake128::default();
    for slice in inputs {
        Sha3Update::update(&mut hasher, slice);
    }
    let mut reader = hasher.finalize_xof();
    reader.read(out);
}

/// One-shot `SHAKE256` XOF derivation over one or more input slices.
pub fn shake256_xof(inputs: &[&[u8]], out: &mut [u8]) {
    let mut hasher = Shake256::default();
    for slice in inputs {
        Sha3Update::update(&mut hasher, slice);
    }
    let mut reader = hasher.finalize_xof();
    reader.read(out);
}

enum SpongeState {
    Absorbing128(Shake128),
    Squeezing128(Shake128Reader),
    Absorbing256(Shake256),
    Squeezing256(Shake256Reader),
}

/// Keccak-f[1600] SHAKE128 / SHAKE256 absorb-then-squeeze sponge cursor 
/// used by Mieru for session AEAD key derivation and variable-length padding stream generation.
pub struct SpongeCursor {
    state: SpongeState,
}

impl Default for SpongeCursor {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SpongeCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = match &self.state {
            SpongeState::Absorbing128(_) => "Shake128(Absorbing)",
            SpongeState::Squeezing128(_) => "Shake128(Squeezing)",
            SpongeState::Absorbing256(_) => "Shake256(Absorbing)",
            SpongeState::Squeezing256(_) => "Shake256(Squeezing)",
        };
        f.debug_struct("SpongeCursor").field("mode", &mode).finish()
    }
}

impl SpongeCursor {
    /// Creates a new `SHAKE128` (168-byte rate, `0x1F` domain separator) sponge cursor.
    #[inline]
    pub fn new() -> Self {
        Self::new_shake128()
    }

    #[inline]
    pub fn new_shake128() -> Self {
        Self {
            state: SpongeState::Absorbing128(Shake128::default()),
        }
    }

    #[inline]
    pub fn new_shake256() -> Self {
        Self {
            state: SpongeState::Absorbing256(Shake256::default()),
        }
    }

    /// Initializes a `SHAKE128` sponge cursor and absorbs all provided slices.
    pub fn from_slices(inputs: &[&[u8]]) -> Self {
        let mut cursor = Self::new_shake128();
        for input in inputs {
            cursor.absorb(input);
        }
        cursor
    }

    /// Initializes a `SHAKE256` sponge cursor and absorbs all provided slices.
    pub fn from_slices_shake256(inputs: &[&[u8]]) -> Self {
        let mut cursor = Self::new_shake256();
        for input in inputs {
            cursor.absorb(input);
        }
        cursor
    }

    /// Absorbs `data` into the sponge. Panics if called after squeezing has already started.
    pub fn absorb(&mut self, data: &[u8]) {
        match &mut self.state {
            SpongeState::Absorbing128(hasher) => Sha3Update::update(hasher, data),
            SpongeState::Absorbing256(hasher) => Sha3Update::update(hasher, data),
            SpongeState::Squeezing128(_) | SpongeState::Squeezing256(_) => {
                panic!("cannot absorb into SpongeCursor after squeezing has begun");
            }
        }
    }

    /// Transitions the sponge into squeezing mode (if still absorbing) and fills `out` with XOF bytes.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        if matches!(
            self.state,
            SpongeState::Absorbing128(_) | SpongeState::Absorbing256(_)
        ) {
            let old = std::mem::replace(&mut self.state, SpongeState::Absorbing128(Shake128::default()));
            self.state = match old {
                SpongeState::Absorbing128(h) => SpongeState::Squeezing128(h.finalize_xof()),
                SpongeState::Absorbing256(h) => SpongeState::Squeezing256(h.finalize_xof()),
                other => other,
            };
        }

        match &mut self.state {
            SpongeState::Squeezing128(reader) => reader.read(out),
            SpongeState::Squeezing256(reader) => reader.read(out),
            SpongeState::Absorbing128(_) | SpongeState::Absorbing256(_) => unreachable!(),
        }
    }

    /// Squeezes `len` bytes into a newly allocated `Vec<u8>`.
    pub fn squeeze_vec(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.squeeze(&mut out);
        out
    }

    #[inline]
    pub fn next_u8(&mut self) -> u8 {
        let mut b = [0u8; 1];
        self.squeeze(&mut b);
        b[0]
    }

    #[inline]
    pub fn next_u16_le(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.squeeze(&mut b);
        u16::from_le_bytes(b)
    }

    #[inline]
    pub fn next_u16_be(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.squeeze(&mut b);
        u16::from_be_bytes(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn test_aead_cipher_kind_parsing() {
        let cases = [
            ("aes-128-gcm", AeadCipherKind::Aes128Gcm, 16, 12),
            ("2022-blake3-aes-128-gcm", AeadCipherKind::Aes128Gcm, 16, 12),
            ("aes-192-gcm", AeadCipherKind::Aes192Gcm, 24, 12),
            ("2022-blake3-aes-192-gcm", AeadCipherKind::Aes192Gcm, 24, 12),
            ("aes-256-gcm", AeadCipherKind::Aes256Gcm, 32, 12),
            ("2022-blake3-aes-256-gcm", AeadCipherKind::Aes256Gcm, 32, 12),
            ("chacha20-ietf-poly1305", AeadCipherKind::ChaCha20Poly1305, 32, 12),
            ("chacha20-poly1305", AeadCipherKind::ChaCha20Poly1305, 32, 12),
            (
                "2022-blake3-chacha20-poly1305",
                AeadCipherKind::ChaCha20Poly1305,
                32,
                12,
            ),
            (
                "xchacha20-ietf-poly1305",
                AeadCipherKind::XChaCha20Poly1305,
                32,
                24,
            ),
        ];

        for (name, expected_kind, key_len, nonce_len) in cases {
            let parsed = AeadCipherKind::from_name(name).expect(name);
            assert_eq!(parsed, expected_kind);
            assert_eq!(parsed.key_len(), key_len);
            assert_eq!(parsed.salt_len(), key_len);
            assert_eq!(parsed.nonce_len(), nonce_len);
            assert_eq!(parsed.tag_len(), 16);
        }
        assert!(AeadCipherKind::from_name("aes-128-cfb").is_none());
    }

    #[test]
    fn test_all_aead_ciphers_roundtrip_and_tamper_rejection() {
        let plaintext = b"soga v3.1.0 hybrid ring + RustCrypto AEAD payload verification!";
        let aad = b"associated-protocol-header";

        for kind in AeadCipherKind::ALL {
            let key: Vec<u8> = (0..kind.key_len()).map(|i| (i as u8).wrapping_mul(7) ^ 0xA5).collect();
            let nonce: Vec<u8> = (0..kind.nonce_len()).map(|i| (i as u8) + 1).collect();
            let cipher = AeadCipher::new(kind, &key).unwrap();

            // 1. Allocating seal / open
            let sealed = cipher.seal(&nonce, aad, plaintext).unwrap();
            assert_eq!(sealed.len(), plaintext.len() + 16);
            assert_ne!(&sealed[..plaintext.len()], plaintext);
            let opened = cipher.open(&nonce, aad, &sealed).unwrap();
            assert_eq!(opened, plaintext);

            // 2. In-place append tag with BytesMut + open_in_place
            let mut bm = BytesMut::from(&plaintext[..]);
            cipher.seal_in_place_append_tag(&nonce, aad, &mut bm).unwrap();
            assert_eq!(&bm[..], &sealed[..]);
            let decrypted = cipher.open_in_place(&nonce, aad, &mut bm).unwrap();
            assert_eq!(decrypted, plaintext);

            // 3. Separate tag seal & detached open
            let mut detached_buf = plaintext.to_vec();
            let tag = cipher
                .seal_in_place_separate_tag(&nonce, aad, &mut detached_buf)
                .unwrap();
            cipher
                .open_in_place_detached(&nonce, aad, &mut detached_buf, &tag)
                .unwrap();
            assert_eq!(detached_buf, plaintext);

            // 4. Tampered tag must fail and zero buffer
            let mut tampered = sealed.clone();
            tampered[sealed.len() - 1] ^= 0x01;
            assert!(cipher.open_in_place(&nonce, aad, &mut tampered).is_err());
            assert!(tampered[..plaintext.len()].iter().all(|&b| b == 0));

            // 5. Tampered AAD must fail
            let mut wrong_aad = sealed.clone();
            assert!(cipher.open_in_place(&nonce, b"wrong-aad", &mut wrong_aad).is_err());
        }
    }

    #[test]
    fn test_evp_bytes_to_key_md5_and_hkdf_and_blake3_vectors() {
        // MD5("foobar") = 3858f62230ac3c915f300c664312c63f
        // MD5(D0 || "foobar") = 568378529614d22ddb49237d2f60bfdf
        let key32 = evp_bytes_to_key_md5(b"foobar", 32);
        assert_eq!(
            key32,
            hex_decode("3858f62230ac3c915f300c664312c63f568378529614d22ddb49237d2f60bfdf")
        );
        assert_eq!(&evp_bytes_to_key_md5(b"foobar", 16), &key32[..16]);
        assert_eq!(evp_bytes_to_key_md5(b"foobar", 24).len(), 24);

        // HKDF-SHA1 ss-subkey deterministic check against direct Hkdf<Sha1>
        let salt = [0x11u8; 32];
        let mut subkey = [0u8; 32];
        hkdf_sha1_ss_subkey(&key32, &salt, &mut subkey);
        let mut expected_hkdf = [0u8; 32];
        Hkdf::<Sha1>::new(Some(&salt), &key32)
            .expand(b"ss-subkey", &mut expected_hkdf)
            .unwrap();
        assert_eq!(subkey, expected_hkdf);

        // BLAKE3 SS-2022 session subkey deterministic vector check
        let psk = [0x42u8; 32];
        let ss2022_salt = [0x24u8; 32];
        let mut session_key = [0u8; 32];
        blake3_ss2022_session_subkey(&psk, &ss2022_salt, &mut session_key);

        let mut combined = Vec::from(psk);
        combined.extend_from_slice(&ss2022_salt);
        let expected_b3 = blake3::derive_key("shadowsocks 2022 session subkey", &combined);
        assert_eq!(session_key, expected_b3);

        // HKDF-SHA256 REALITY derivation check
        let mut reality_key = [0u8; 32];
        hkdf_sha256(&[0x99u8; 32], &[0x77u8; 20], b"REALITY", &mut reality_key);
        assert_ne!(reality_key, [0u8; 32]);

        // BLAKE2b-256, HMAC-{MD5,SHA1,SHA256}, and Poly1305 checks
        let b2 = blake2b_256(&[b"salamander", b"-nonce"]);
        assert_ne!(b2, [0u8; 32]);
        assert_eq!(
            hmac_md5(b"key", b"The quick brown fox jumps over the lazy dog"),
            hex_decode("80070713463e7749b90c2dc24911e275")[..]
        );
        assert_eq!(
            hmac_sha1(b"key", b"The quick brown fox jumps over the lazy dog"),
            hex_decode("de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9")[..]
        );
        assert_eq!(
            hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog"),
            hex_decode("f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8")[..]
        );
        assert_ne!(poly1305_tag(&[0x11u8; 32], b"poly1305-msg"), [0u8; 16]);
    }

    #[test]
    fn test_nonce_increments_and_sponge_cursor() {
        let mut le = [0xFF, 0xFF, 0x00, 0x00];
        increment_nonce_le(&mut le);
        assert_eq!(le, [0x00, 0x00, 0x01, 0x00]);

        let mut be = [0x00, 0x00, 0xFF, 0xFF];
        increment_nonce_be(&mut be);
        assert_eq!(be, [0x00, 0x01, 0x00, 0x00]);

        // SpongeCursor multi-chunk squeeze across >2 SHAKE128 blocks (rate = 168 bytes)
        let mut cursor = SpongeCursor::new_shake128();
        cursor.absorb(b"mieru-nonce-prefix");
        cursor.absorb(b"mieru-derived-subkey");

        let mut chunked = vec![0u8; 400];
        cursor.squeeze(&mut chunked[..13]);
        cursor.squeeze(&mut chunked[13..168]);
        cursor.squeeze(&mut chunked[168..337]);
        cursor.squeeze(&mut chunked[337..400]);

        let mut oneshot = vec![0u8; 400];
        shake128_xof(&[b"mieru-nonce-prefix", b"mieru-derived-subkey"], &mut oneshot);
        assert_eq!(chunked, oneshot);
    }

    #[test]
    fn test_multibyte_utf8_cipher_names_do_not_panic() {
        for invalid in [
            "a中文中文",
            "2022-blake3中",
            "  a中文中文  ",
            "  2022-blake3中  ",
            "中文aes-128-gcm",
            "2022-blake3-中文",
        ] {
            assert!(AeadCipherKind::from_name(invalid).is_none());
            assert!(invalid.parse::<AeadCipherKind>().is_err());
        }
        assert!(!AeadCipherKind::is_ss2022_cipher_name("a中文中文"));
        assert!(!AeadCipherKind::is_ss2022_cipher_name("2022-blake3中"));
        assert!(!AeadCipherKind::is_ss2022_cipher_name("中文"));
        assert!(AeadCipherKind::is_ss2022_cipher_name("2022-blake3-中文"));
        assert!(AeadCipherKind::is_ss2022_cipher_name("  2022-BLAKE3-aes-128-gcm  "));
    }
}
