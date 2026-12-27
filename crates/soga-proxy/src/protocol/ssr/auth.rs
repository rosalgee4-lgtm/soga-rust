use aes::Aes128;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use anyhow::{Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use sha1::Sha1;
use smallvec::SmallVec;
use soga_crypto::aead::evp_bytes_to_key_md5;
use soga_crypto::stream::{StreamCipher, StreamCipherKind};

pub const SSR_AUTH_MAX_TIME_SKEW_SECS: u64 = 86_400; // 24 hours

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SsrMacKind {
    Md5,
    Sha1,
}

impl SsrMacKind {
    pub const fn salt_str(self) -> &'static str {
        match self {
            Self::Md5 => "auth_aes128_md5",
            Self::Sha1 => "auth_aes128_sha1",
        }
    }

    pub fn compute(self, key: &[u8], slices: &[&[u8]]) -> [u8; 20] {
        let mut out = [0u8; 20];
        match self {
            Self::Md5 => {
                let mut mac =
                    <Hmac<Md5> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
                for s in slices {
                    Mac::update(&mut mac, s);
                }
                let tag = mac.finalize().into_bytes();
                out[..16].copy_from_slice(&tag);
            }
            Self::Sha1 => {
                let mut mac =
                    <Hmac<Sha1> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
                for s in slices {
                    Mac::update(&mut mac, s);
                }
                let tag = mac.finalize().into_bytes();
                out.copy_from_slice(&tag);
            }
        }
        out
    }

    #[inline]
    pub fn compute_16(self, key: &[u8], slices: &[&[u8]]) -> [u8; 16] {
        let full = self.compute(key, slices);
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        out
    }
}

#[inline]
pub fn unix_timestamp_secs() -> u64 {
    soga_common::ntp::now_secs()
}

#[inline]
pub fn ssr_unix_now_u32() -> u32 {
    unix_timestamp_secs() as u32
}

#[inline]
pub fn ssr_unix_now_u64() -> u64 {
    unix_timestamp_secs()
}

/// Computes the 16-byte MD5 user key used by SSR `auth_aes128_md5` (`MD5(user_password)`).
pub fn md5_user_key(password: &str) -> [u8; 16] {
    let digest = Md5::digest(password.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

/// Computes the 20-byte SHA-1 user key used by SSR `auth_aes128_sha1` (`SHA1(user_password)`).
pub fn sha1_user_key(password: &str) -> [u8; 20] {
    let digest = Sha1::digest(password.as_bytes());
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest);
    out
}

/// Computes the protocol-appropriate SSR `auth_aes128_*` user key:
/// 16-byte `MD5(password)` for `SsrMacKind::Md5`, 20-byte `SHA1(password)` for `SsrMacKind::Sha1`.
pub fn aes128_user_key(mac_kind: SsrMacKind, password: &str) -> SmallVec<[u8; 20]> {
    match mac_kind {
        SsrMacKind::Md5 => SmallVec::from_slice(&md5_user_key(password)),
        SsrMacKind::Sha1 => SmallVec::from_slice(&sha1_user_key(password)),
    }
}

/// Derives the 16-byte AES-128 key for SSR `auth_aes128_*` and `auth_chain_*`:
/// `EVP_BytesToKey_MD5(Base64Std(user_key) || salt_name, 16)`.
pub fn derive_ssr_auth_aes128_key(user_key: &[u8], salt_name: &str) -> [u8; 16] {
    let mut seed = STANDARD.encode(user_key).into_bytes();
    seed.extend_from_slice(salt_name.as_bytes());
    let derived = evp_bytes_to_key_md5(&seed, 16);
    let mut out = [0u8; 16];
    out.copy_from_slice(&derived);
    out
}

/// Initializes the inner RC4 stream cipher for `auth_chain_*`:
/// `RC4(EVP_BytesToKey_MD5(Base64Std(user_key) || Base64Std(hash16), 16))`.
pub fn derive_ssr_chain_rc4(user_key: &[u8], hash16: &[u8; 16]) -> Result<StreamCipher> {
    let mut seed = STANDARD.encode(user_key).into_bytes();
    seed.extend_from_slice(STANDARD.encode(hash16).as_bytes());
    let rc4_key = evp_bytes_to_key_md5(&seed, 16);
    StreamCipher::new_encryptor(StreamCipherKind::Rc4, &rc4_key, &[])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SsrAuthData {
    pub utc_time: u32,
    pub client_id: u32,
    pub connection_id: u32,
    pub pack_or_overhead: u16,
    pub rand_or_reserve: u16,
}

impl SsrAuthData {
    pub fn encrypt(&self, user_key: &[u8], salt_name: &str) -> Result<[u8; 16]> {
        let aes_key = derive_ssr_auth_aes128_key(user_key, salt_name);
        let cipher =
            Aes128::new_from_slice(&aes_key).map_err(|_| anyhow!("invalid SSR AES-128 key"))?;
        let mut block_bytes = [0u8; 16];
        block_bytes[0..4].copy_from_slice(&self.utc_time.to_le_bytes());
        block_bytes[4..8].copy_from_slice(&self.client_id.to_le_bytes());
        block_bytes[8..12].copy_from_slice(&self.connection_id.to_le_bytes());
        block_bytes[12..14].copy_from_slice(&self.pack_or_overhead.to_le_bytes());
        block_bytes[14..16].copy_from_slice(&self.rand_or_reserve.to_le_bytes());

        // Single 16-byte block AES-128-CBC with zero IV is identical to AES-128-ECB block encryption
        let mut block = aes::Block::clone_from_slice(&block_bytes);
        cipher.encrypt_block(&mut block);
        block_bytes.copy_from_slice(block.as_slice());
        Ok(block_bytes)
    }

    pub fn decrypt_and_verify(
        enc16: &[u8; 16],
        user_key: &[u8],
        salt_name: &str,
        now_secs: u64,
    ) -> Result<Self> {
        let aes_key = derive_ssr_auth_aes128_key(user_key, salt_name);
        let cipher =
            Aes128::new_from_slice(&aes_key).map_err(|_| anyhow!("invalid SSR AES-128 key"))?;
        let mut block = aes::Block::clone_from_slice(enc16);
        cipher.decrypt_block(&mut block);
        let b = block.as_slice();

        let utc_time = u32::from_le_bytes(b[0..4].try_into().unwrap());
        let diff = u64::from(utc_time).abs_diff(now_secs);
        if diff > SSR_AUTH_MAX_TIME_SKEW_SECS {
            bail!("ssr auth time out of range");
        }

        Ok(Self {
            utc_time,
            client_id: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            connection_id: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            pack_or_overhead: u16::from_le_bytes(b[12..14].try_into().unwrap()),
            rand_or_reserve: u16::from_le_bytes(b[14..16].try_into().unwrap()),
        })
    }
}
