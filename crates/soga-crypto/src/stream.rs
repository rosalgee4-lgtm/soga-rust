use std::fmt;
use std::str::FromStr;

use anyhow::{Result, anyhow, bail};
use cipher::{
    InnerIvInit, KeyInit, KeyIvInit, StreamCipher as RustCryptoStreamCipher, StreamCipherSeek,
};
use md5::{Digest as Md5Digest, Md5};
use rc4::{Rc4, consts::U16 as Rc4U16};

const STREAM_KEY_LENS: [usize; 25] = [
    16, 24, 32, // aes-{128,192,256}-ctr
    16, 24, 32, // aes-{128,192,256}-cfb
    16, 24, 32, // aes-{128,192,256}-ofb
    8,  // des-cfb
    16, // bf-cfb
    16, // cast5-cfb
    16, 24, 32, // camellia-{128,192,256}-cfb
    16, // idea-cfb
    16, // rc2-cfb
    32, // salsa20
    32, // chacha20 (DJB 8B nonce)
    32, // chacha20-ietf (12B nonce)
    32, // xchacha20 (24B nonce)
    16, // rc4
    16, // rc4-md5
    16, // rc4-md5-6
    0,  // none / plain
];

const STREAM_IV_LENS: [usize; 25] = [
    16, 24 - 8, 32 - 16, // aes-{128,192,256}-ctr -> all 16B
    16, 16, 16, // aes-{128,192,256}-cfb
    16, 16, 16, // aes-{128,192,256}-ofb
    8,  // des-cfb
    8,  // bf-cfb
    8,  // cast5-cfb
    16, 16, 16, // camellia-{128,192,256}-cfb
    8,  // idea-cfb
    8,  // rc2-cfb
    8,  // salsa20
    8,  // chacha20 (DJB 8B nonce)
    12, // chacha20-ietf (12B nonce)
    24, // xchacha20 (24B nonce)
    0,  // rc4
    16, // rc4-md5
    6,  // rc4-md5-6
    0,  // none / plain
];

/// plus `None` (`"none"` / `"plain"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum StreamCipherKind {
    Aes128Ctr = 0,
    Aes192Ctr = 1,
    Aes256Ctr = 2,
    Aes128Cfb = 3,
    Aes192Cfb = 4,
    Aes256Cfb = 5,
    Aes128Ofb = 6,
    Aes192Ofb = 7,
    Aes256Ofb = 8,
    DesCfb = 9,
    BlowfishCfb = 10,
    Cast5Cfb = 11,
    Camellia128Cfb = 12,
    Camellia192Cfb = 13,
    Camellia256Cfb = 14,
    IdeaCfb = 15,
    Rc2Cfb = 16,
    Salsa20 = 17,
    ChaCha20 = 18,
    ChaCha20Ietf = 19,
    XChaCha20 = 20,
    Rc4 = 21,
    Rc4Md5 = 22,
    Rc4Md5_6 = 23,
    None = 24,
}

#[allow(non_upper_case_globals)]
impl StreamCipherKind {
    /// Alias matching `bf-cfb` naming.
    pub const BfCfb: Self = Self::BlowfishCfb;

    pub const ALL_ENCRYPTED: [Self; 24] = [
        Self::Aes128Ctr,
        Self::Aes192Ctr,
        Self::Aes256Ctr,
        Self::Aes128Cfb,
        Self::Aes192Cfb,
        Self::Aes256Cfb,
        Self::Aes128Ofb,
        Self::Aes192Ofb,
        Self::Aes256Ofb,
        Self::DesCfb,
        Self::BlowfishCfb,
        Self::Cast5Cfb,
        Self::Camellia128Cfb,
        Self::Camellia192Cfb,
        Self::Camellia256Cfb,
        Self::IdeaCfb,
        Self::Rc2Cfb,
        Self::Salsa20,
        Self::ChaCha20,
        Self::ChaCha20Ietf,
        Self::XChaCha20,
        Self::Rc4,
        Self::Rc4Md5,
        Self::Rc4Md5_6,
    ];

    /// All 25 variants including `StreamCipherKind::None`.
    pub const ALL: [Self; 25] = [
        Self::Aes128Ctr,
        Self::Aes192Ctr,
        Self::Aes256Ctr,
        Self::Aes128Cfb,
        Self::Aes192Cfb,
        Self::Aes256Cfb,
        Self::Aes128Ofb,
        Self::Aes192Ofb,
        Self::Aes256Ofb,
        Self::DesCfb,
        Self::BlowfishCfb,
        Self::Cast5Cfb,
        Self::Camellia128Cfb,
        Self::Camellia192Cfb,
        Self::Camellia256Cfb,
        Self::IdeaCfb,
        Self::Rc2Cfb,
        Self::Salsa20,
        Self::ChaCha20,
        Self::ChaCha20Ietf,
        Self::XChaCha20,
        Self::Rc4,
        Self::Rc4Md5,
        Self::Rc4Md5_6,
        Self::None,
    ];

    #[inline]
    pub const fn key_len(self) -> usize {
        STREAM_KEY_LENS[self as usize]
    }

    #[inline]
    pub const fn iv_len(self) -> usize {
        STREAM_IV_LENS[self as usize]
    }

    #[inline]
    pub const fn is_none(self) -> bool {
        matches!(self, Self::None)
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Ctr => "aes-128-ctr",
            Self::Aes192Ctr => "aes-192-ctr",
            Self::Aes256Ctr => "aes-256-ctr",
            Self::Aes128Cfb => "aes-128-cfb",
            Self::Aes192Cfb => "aes-192-cfb",
            Self::Aes256Cfb => "aes-256-cfb",
            Self::Aes128Ofb => "aes-128-ofb",
            Self::Aes192Ofb => "aes-192-ofb",
            Self::Aes256Ofb => "aes-256-ofb",
            Self::DesCfb => "des-cfb",
            Self::BlowfishCfb => "bf-cfb",
            Self::Cast5Cfb => "cast5-cfb",
            Self::Camellia128Cfb => "camellia-128-cfb",
            Self::Camellia192Cfb => "camellia-192-cfb",
            Self::Camellia256Cfb => "camellia-256-cfb",
            Self::IdeaCfb => "idea-cfb",
            Self::Rc2Cfb => "rc2-cfb",
            Self::Salsa20 => "salsa20",
            Self::ChaCha20 => "chacha20",
            Self::ChaCha20Ietf => "chacha20-ietf",
            Self::XChaCha20 => "xchacha20",
            Self::Rc4 => "rc4",
            Self::Rc4Md5 => "rc4-md5",
            Self::Rc4Md5_6 => "rc4-md5-6",
            Self::None => "none",
        }
    }

    /// Parses any SS/SSR stream cipher string case-insensitively.
    pub fn from_name(name: &str) -> Option<Self> {
        let s = name.trim();
        if s.eq_ignore_ascii_case("aes-128-ctr") {
            Some(Self::Aes128Ctr)
        } else if s.eq_ignore_ascii_case("aes-192-ctr") {
            Some(Self::Aes192Ctr)
        } else if s.eq_ignore_ascii_case("aes-256-ctr") {
            Some(Self::Aes256Ctr)
        } else if s.eq_ignore_ascii_case("aes-128-cfb") {
            Some(Self::Aes128Cfb)
        } else if s.eq_ignore_ascii_case("aes-192-cfb") {
            Some(Self::Aes192Cfb)
        } else if s.eq_ignore_ascii_case("aes-256-cfb") {
            Some(Self::Aes256Cfb)
        } else if s.eq_ignore_ascii_case("aes-128-ofb") {
            Some(Self::Aes128Ofb)
        } else if s.eq_ignore_ascii_case("aes-192-ofb") {
            Some(Self::Aes192Ofb)
        } else if s.eq_ignore_ascii_case("aes-256-ofb") {
            Some(Self::Aes256Ofb)
        } else if s.eq_ignore_ascii_case("des-cfb") {
            Some(Self::DesCfb)
        } else if s.eq_ignore_ascii_case("bf-cfb") || s.eq_ignore_ascii_case("blowfish-cfb") {
            Some(Self::BlowfishCfb)
        } else if s.eq_ignore_ascii_case("cast5-cfb") {
            Some(Self::Cast5Cfb)
        } else if s.eq_ignore_ascii_case("camellia-128-cfb") {
            Some(Self::Camellia128Cfb)
        } else if s.eq_ignore_ascii_case("camellia-192-cfb") {
            Some(Self::Camellia192Cfb)
        } else if s.eq_ignore_ascii_case("camellia-256-cfb") {
            Some(Self::Camellia256Cfb)
        } else if s.eq_ignore_ascii_case("idea-cfb") {
            Some(Self::IdeaCfb)
        } else if s.eq_ignore_ascii_case("rc2-cfb") {
            Some(Self::Rc2Cfb)
        } else if s.eq_ignore_ascii_case("salsa20") {
            Some(Self::Salsa20)
        } else if s.eq_ignore_ascii_case("chacha20") {
            Some(Self::ChaCha20)
        } else if s.eq_ignore_ascii_case("chacha20-ietf") {
            Some(Self::ChaCha20Ietf)
        } else if s.eq_ignore_ascii_case("xchacha20") {
            Some(Self::XChaCha20)
        } else if s.eq_ignore_ascii_case("rc4") {
            Some(Self::Rc4)
        } else if s.eq_ignore_ascii_case("rc4-md5") {
            Some(Self::Rc4Md5)
        } else if s.eq_ignore_ascii_case("rc4-md5-6") {
            Some(Self::Rc4Md5_6)
        } else if s.eq_ignore_ascii_case("none") || s.eq_ignore_ascii_case("plain") {
            Some(Self::None)
        } else {
            Option::None
        }
    }
}

impl fmt::Display for StreamCipherKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for StreamCipherKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_name(s).ok_or_else(|| anyhow!("unsupported stream cipher: {s}"))
    }
}

const CHACHA_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline]
const fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

#[inline]
fn chacha20_rounds(state: &mut [u32; 16]) {
    for _ in 0..10 {
        // Column rounds
        quarter_round(state, 0, 4, 8, 12);
        quarter_round(state, 1, 5, 9, 13);
        quarter_round(state, 2, 6, 10, 14);
        quarter_round(state, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(state, 0, 5, 10, 15);
        quarter_round(state, 1, 6, 11, 12);
        quarter_round(state, 2, 7, 8, 13);
        quarter_round(state, 3, 4, 9, 14);
    }
}

/// 20-round HChaCha20 subkey derivation compressing a 32B key and 16B nonce into a 32B subkey.
pub fn hchacha20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    let mut state = [0u32; 16];
    state[..4].copy_from_slice(&CHACHA_CONSTANTS);
    for (i, chunk) in key.chunks_exact(4).enumerate() {
        state[4 + i] = u32::from_le_bytes(chunk.try_into().unwrap());
    }
    for (i, chunk) in nonce16.chunks_exact(4).enumerate() {
        state[12 + i] = u32::from_le_bytes(chunk.try_into().unwrap());
    }

    chacha20_rounds(&mut state);

    let mut out = [0u8; 32];
    for (i, word) in state[0..4].iter().chain(state[12..16].iter()).enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Exact Daniel J. Bernstein legacy ChaCha20 stream cipher (32-byte key, **8-byte nonce + 64-bit block counter**).
struct DjbChaCha20 {
    key_words: [u32; 8],
    nonce_words: [u32; 2],
    counter: u64,
    keystream: [u8; 64],
    pos: usize,
}

impl DjbChaCha20 {
    fn new(key: &[u8; 32], nonce8: &[u8; 8]) -> Self {
        let mut key_words = [0u32; 8];
        for (i, chunk) in key.chunks_exact(4).enumerate() {
            key_words[i] = u32::from_le_bytes(chunk.try_into().unwrap());
        }
        let nonce_words = [
            u32::from_le_bytes(nonce8[0..4].try_into().unwrap()),
            u32::from_le_bytes(nonce8[4..8].try_into().unwrap()),
        ];
        Self {
            key_words,
            nonce_words,
            counter: 0,
            keystream: [0u8; 64],
            pos: 64,
        }
    }

    fn from_xchacha20(key: &[u8; 32], iv24: &[u8; 24]) -> Self {
        let nonce16: &[u8; 16] = iv24[0..16].try_into().unwrap();
        let nonce8: &[u8; 8] = iv24[16..24].try_into().unwrap();
        let subkey = hchacha20(key, nonce16);
        Self::new(&subkey, nonce8)
    }

    #[inline]
    fn refill_block(&mut self) {
        let mut initial = [0u32; 16];
        initial[..4].copy_from_slice(&CHACHA_CONSTANTS);
        initial[4..12].copy_from_slice(&self.key_words);
        initial[12] = self.counter as u32;
        initial[13] = (self.counter >> 32) as u32;
        initial[14] = self.nonce_words[0];
        initial[15] = self.nonce_words[1];

        let mut working = initial;
        chacha20_rounds(&mut working);

        for i in 0..16 {
            let word = working[i].wrapping_add(initial[i]);
            self.keystream[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        self.counter = self.counter.wrapping_add(1);
        self.pos = 0;
    }

    fn apply_keystream(&mut self, mut data: &mut [u8]) {
        if self.pos < 64 {
            let avail = (64 - self.pos).min(data.len());
            for i in 0..avail {
                data[i] ^= self.keystream[self.pos + i];
            }
            self.pos += avail;
            data = &mut data[avail..];
        }

        while data.len() >= 64 {
            self.refill_block();
            for i in 0..64 {
                data[i] ^= self.keystream[i];
            }
            self.pos = 64;
            data = &mut data[64..];
        }

        if !data.is_empty() {
            self.refill_block();
            for (i, byte) in data.iter_mut().enumerate() {
                *byte ^= self.keystream[i];
            }
            self.pos = data.len();
        }
    }
}

/// Helper using RustCrypto `rc4::Rc4` for arbitrary 1..=256 byte keys when needed outside 16B SS presets.
pub fn rc4_apply_arbitrary_key(key: &[u8], data: &mut [u8]) -> Result<()> {
    if key.is_empty() || key.len() > 256 {
        bail!("invalid rc4 key length: {} (must be 1..=256)", key.len());
    }
    let mut s = [0u8; 256];
    for (idx, slot) in s.iter_mut().enumerate() {
        *slot = idx as u8;
    }
    let mut j = 0u8;
    for i in 0..256usize {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, usize::from(j));
    }
    let mut i = 0u8;
    j = 0u8;
    for byte in data.iter_mut() {
        i = i.wrapping_add(1);
        let si = s[usize::from(i)];
        j = j.wrapping_add(si);
        let sj = s[usize::from(j)];
        s[usize::from(i)] = sj;
        s[usize::from(j)] = si;
        *byte ^= s[usize::from(si.wrapping_add(sj))];
    }
    Ok(())
}

trait DynStreamBackend: Send + Sync {
    fn apply(&mut self, buf: &mut [u8]);
}

struct CfbEncBackend<C: cipher::BlockCipher + cipher::BlockEncryptMut>(cfb_mode::BufEncryptor<C>);

impl<C> DynStreamBackend for CfbEncBackend<C>
where
    C: cipher::BlockCipher + cipher::BlockEncryptMut + Send + Sync,
{
    #[inline]
    fn apply(&mut self, buf: &mut [u8]) {
        self.0.encrypt(buf);
    }
}

struct CfbDecBackend<C: cipher::BlockCipher + cipher::BlockEncryptMut>(cfb_mode::BufDecryptor<C>);

impl<C> DynStreamBackend for CfbDecBackend<C>
where
    C: cipher::BlockCipher + cipher::BlockEncryptMut + Send + Sync,
{
    #[inline]
    fn apply(&mut self, buf: &mut [u8]) {
        self.0.decrypt(buf);
    }
}

enum StreamInner {
    None,
    Aes128Ctr(ctr::Ctr128BE<aes::Aes128>),
    Aes192Ctr(ctr::Ctr128BE<aes::Aes192>),
    Aes256Ctr(ctr::Ctr128BE<aes::Aes256>),
    Aes128CfbEnc(cfb_mode::BufEncryptor<aes::Aes128>),
    Aes128CfbDec(cfb_mode::BufDecryptor<aes::Aes128>),
    Aes192CfbEnc(cfb_mode::BufEncryptor<aes::Aes192>),
    Aes192CfbDec(cfb_mode::BufDecryptor<aes::Aes192>),
    Aes256CfbEnc(cfb_mode::BufEncryptor<aes::Aes256>),
    Aes256CfbDec(cfb_mode::BufDecryptor<aes::Aes256>),
    Aes128Ofb(ofb::Ofb<aes::Aes128>),
    Aes192Ofb(ofb::Ofb<aes::Aes192>),
    Aes256Ofb(ofb::Ofb<aes::Aes256>),
    Boxed(Box<dyn DynStreamBackend>),
    Salsa20(salsa20::Salsa20),
    ChaCha20(DjbChaCha20),
    ChaCha20Ietf(chacha20::ChaCha20),
    XChaCha20(DjbChaCha20),
    Rc4(Box<Rc4<Rc4U16>>),
}

/// Stateful stream cipher supporting all 24 Shadowsocks & ShadowsocksR stream ciphers plus `None`.
pub struct StreamCipher {
    kind: StreamCipherKind,
    inner: StreamInner,
}

impl fmt::Debug for StreamCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamCipher")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl StreamCipher {
    /// Creates a new stateful encryptor for `kind` with exact `(key_len, iv_len)` verification.
    pub fn new_encryptor(kind: StreamCipherKind, key: &[u8], iv: &[u8]) -> Result<Self> {
        Self::init(kind, key, iv, false)
    }

    /// Creates a new stateful decryptor for `kind` with exact `(key_len, iv_len)` verification.
    pub fn new_decryptor(kind: StreamCipherKind, key: &[u8], iv: &[u8]) -> Result<Self> {
        Self::init(kind, key, iv, true)
    }

    fn init(kind: StreamCipherKind, key: &[u8], iv: &[u8], is_decrypt: bool) -> Result<Self> {
        if kind == StreamCipherKind::None {
            if !iv.is_empty() {
                bail!("invalid stream iv length for none: expected 0, got {}", iv.len());
            }
            return Ok(Self {
                kind,
                inner: StreamInner::None,
            });
        }

        let expected_key = kind.key_len();
        if key.len() != expected_key {
            bail!(
                "invalid stream key length for {}: expected {}, got {}",
                kind,
                expected_key,
                key.len()
            );
        }
        let expected_iv = kind.iv_len();
        if iv.len() != expected_iv {
            bail!(
                "invalid stream iv length for {}: expected {}, got {}",
                kind,
                expected_iv,
                iv.len()
            );
        }

        let inner = match kind {
            StreamCipherKind::None => StreamInner::None,

            StreamCipherKind::Aes128Ctr => StreamInner::Aes128Ctr(
                ctr::Ctr128BE::<aes::Aes128>::new_from_slices(key, iv)
                    .map_err(|_| anyhow!("invalid aes-128-ctr key/iv"))?,
            ),
            StreamCipherKind::Aes192Ctr => StreamInner::Aes192Ctr(
                ctr::Ctr128BE::<aes::Aes192>::new_from_slices(key, iv)
                    .map_err(|_| anyhow!("invalid aes-192-ctr key/iv"))?,
            ),
            StreamCipherKind::Aes256Ctr => StreamInner::Aes256Ctr(
                ctr::Ctr128BE::<aes::Aes256>::new_from_slices(key, iv)
                    .map_err(|_| anyhow!("invalid aes-256-ctr key/iv"))?,
            ),

            StreamCipherKind::Aes128Cfb => {
                let block = aes::Aes128::new_from_slice(key)
                    .map_err(|_| anyhow!("invalid aes-128-cfb key"))?;
                if is_decrypt {
                    StreamInner::Aes128CfbDec(
                        cfb_mode::BufDecryptor::inner_iv_slice_init(block, iv)
                            .map_err(|_| anyhow!("invalid aes-128-cfb iv"))?,
                    )
                } else {
                    StreamInner::Aes128CfbEnc(
                        cfb_mode::BufEncryptor::inner_iv_slice_init(block, iv)
                            .map_err(|_| anyhow!("invalid aes-128-cfb iv"))?,
                    )
                }
            }
            StreamCipherKind::Aes192Cfb => {
                let block = aes::Aes192::new_from_slice(key)
                    .map_err(|_| anyhow!("invalid aes-192-cfb key"))?;
                if is_decrypt {
                    StreamInner::Aes192CfbDec(
                        cfb_mode::BufDecryptor::inner_iv_slice_init(block, iv)
                            .map_err(|_| anyhow!("invalid aes-192-cfb iv"))?,
                    )
                } else {
                    StreamInner::Aes192CfbEnc(
                        cfb_mode::BufEncryptor::inner_iv_slice_init(block, iv)
                            .map_err(|_| anyhow!("invalid aes-192-cfb iv"))?,
                    )
                }
            }
            StreamCipherKind::Aes256Cfb => {
                let block = aes::Aes256::new_from_slice(key)
                    .map_err(|_| anyhow!("invalid aes-256-cfb key"))?;
                if is_decrypt {
                    StreamInner::Aes256CfbDec(
                        cfb_mode::BufDecryptor::inner_iv_slice_init(block, iv)
                            .map_err(|_| anyhow!("invalid aes-256-cfb iv"))?,
                    )
                } else {
                    StreamInner::Aes256CfbEnc(
                        cfb_mode::BufEncryptor::inner_iv_slice_init(block, iv)
                            .map_err(|_| anyhow!("invalid aes-256-cfb iv"))?,
                    )
                }
            }

            StreamCipherKind::Aes128Ofb => StreamInner::Aes128Ofb(
                ofb::Ofb::<aes::Aes128>::new_from_slices(key, iv)
                    .map_err(|_| anyhow!("invalid aes-128-ofb key/iv"))?,
            ),
            StreamCipherKind::Aes192Ofb => StreamInner::Aes192Ofb(
                ofb::Ofb::<aes::Aes192>::new_from_slices(key, iv)
                    .map_err(|_| anyhow!("invalid aes-192-ofb key/iv"))?,
            ),
            StreamCipherKind::Aes256Ofb => StreamInner::Aes256Ofb(
                ofb::Ofb::<aes::Aes256>::new_from_slices(key, iv)
                    .map_err(|_| anyhow!("invalid aes-256-ofb key/iv"))?,
            ),

            StreamCipherKind::DesCfb => {
                let block =
                    des::Des::new_from_slice(key).map_err(|_| anyhow!("invalid des-cfb key"))?;
                Self::box_cfb(block, iv, is_decrypt)?
            }
            StreamCipherKind::BlowfishCfb => {
                let block = <blowfish::Blowfish as KeyInit>::new_from_slice(key)
                    .map_err(|_| anyhow!("invalid bf-cfb key"))?;
                Self::box_cfb(block, iv, is_decrypt)?
            }
            StreamCipherKind::Cast5Cfb => {
                let block = <cast5::Cast5 as KeyInit>::new_from_slice(key)
                    .map_err(|_| anyhow!("invalid cast5-cfb key"))?;
                Self::box_cfb(block, iv, is_decrypt)?
            }
            StreamCipherKind::Camellia128Cfb => {
                let block = camellia::Camellia128::new_from_slice(key)
                    .map_err(|_| anyhow!("invalid camellia-128-cfb key"))?;
                Self::box_cfb(block, iv, is_decrypt)?
            }
            StreamCipherKind::Camellia192Cfb => {
                let block = camellia::Camellia192::new_from_slice(key)
                    .map_err(|_| anyhow!("invalid camellia-192-cfb key"))?;
                Self::box_cfb(block, iv, is_decrypt)?
            }
            StreamCipherKind::Camellia256Cfb => {
                let block = camellia::Camellia256::new_from_slice(key)
                    .map_err(|_| anyhow!("invalid camellia-256-cfb key"))?;
                Self::box_cfb(block, iv, is_decrypt)?
            }
            StreamCipherKind::IdeaCfb => {
                let block =
                    idea::Idea::new_from_slice(key).map_err(|_| anyhow!("invalid idea-cfb key"))?;
                Self::box_cfb(block, iv, is_decrypt)?
            }
            StreamCipherKind::Rc2Cfb => {
                // RFC 2268 effective key length T1 = 128 bits
                let block = rc2::Rc2::new_with_eff_key_len(key, 128);
                Self::box_cfb(block, iv, is_decrypt)?
            }

            StreamCipherKind::Salsa20 => StreamInner::Salsa20(
                salsa20::Salsa20::new_from_slices(key, iv)
                    .map_err(|_| anyhow!("invalid salsa20 key/iv"))?,
            ),
            StreamCipherKind::ChaCha20 => {
                let k: &[u8; 32] = key.try_into().unwrap();
                let n: &[u8; 8] = iv.try_into().unwrap();
                StreamInner::ChaCha20(DjbChaCha20::new(k, n))
            }
            StreamCipherKind::ChaCha20Ietf => StreamInner::ChaCha20Ietf(
                chacha20::ChaCha20::new_from_slices(key, iv)
                    .map_err(|_| anyhow!("invalid chacha20-ietf key/iv"))?,
            ),
            StreamCipherKind::XChaCha20 => {
                let k: &[u8; 32] = key.try_into().unwrap();
                let n: &[u8; 24] = iv.try_into().unwrap();
                StreamInner::XChaCha20(DjbChaCha20::from_xchacha20(k, n))
            }

            StreamCipherKind::Rc4 => StreamInner::Rc4(Box::new(
                Rc4::<Rc4U16>::new_from_slice(key).map_err(|_| anyhow!("invalid rc4 key"))?,
            )),
            StreamCipherKind::Rc4Md5 | StreamCipherKind::Rc4Md5_6 => {
                let mut md5 = Md5::new();
                Md5Digest::update(&mut md5, key);
                Md5Digest::update(&mut md5, iv);
                let subkey = md5.finalize();
                StreamInner::Rc4(Box::new(
                    Rc4::<Rc4U16>::new_from_slice(&subkey)
                        .map_err(|_| anyhow!("invalid rc4-md5 derived key"))?,
                ))
            }
        };

        Ok(Self { kind, inner })
    }

    fn box_cfb<C>(block: C, iv: &[u8], is_decrypt: bool) -> Result<StreamInner>
    where
        C: cipher::BlockCipher + cipher::BlockEncryptMut + Send + Sync + 'static,
    {
        if is_decrypt {
            let dec = cfb_mode::BufDecryptor::inner_iv_slice_init(block, iv)
                .map_err(|_| anyhow!("invalid cfb iv length"))?;
            Ok(StreamInner::Boxed(Box::new(CfbDecBackend(dec))))
        } else {
            let enc = cfb_mode::BufEncryptor::inner_iv_slice_init(block, iv)
                .map_err(|_| anyhow!("invalid cfb iv length"))?;
            Ok(StreamInner::Boxed(Box::new(CfbEncBackend(enc))))
        }
    }

    #[inline]
    pub const fn kind(&self) -> StreamCipherKind {
        self.kind
    }

    /// Fallible stream-cipher keystream application returning `Err` instead of panicking
    /// if a finite block counter (e.g. 32-bit `chacha20-ietf` after 256 GiB) reaches exhaustion.
    pub fn try_apply(&mut self, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let res = match &mut self.inner {
            StreamInner::None => Ok(()),
            StreamInner::Aes128Ctr(c) => c.try_apply_keystream(buf),
            StreamInner::Aes192Ctr(c) => c.try_apply_keystream(buf),
            StreamInner::Aes256Ctr(c) => c.try_apply_keystream(buf),
            StreamInner::Aes128CfbEnc(c) => {
                c.encrypt(buf);
                Ok(())
            }
            StreamInner::Aes128CfbDec(c) => {
                c.decrypt(buf);
                Ok(())
            }
            StreamInner::Aes192CfbEnc(c) => {
                c.encrypt(buf);
                Ok(())
            }
            StreamInner::Aes192CfbDec(c) => {
                c.decrypt(buf);
                Ok(())
            }
            StreamInner::Aes256CfbEnc(c) => {
                c.encrypt(buf);
                Ok(())
            }
            StreamInner::Aes256CfbDec(c) => {
                c.decrypt(buf);
                Ok(())
            }
            StreamInner::Aes128Ofb(c) => c.try_apply_keystream(buf),
            StreamInner::Aes192Ofb(c) => c.try_apply_keystream(buf),
            StreamInner::Aes256Ofb(c) => c.try_apply_keystream(buf),
            StreamInner::Boxed(c) => {
                c.apply(buf);
                Ok(())
            }
            StreamInner::Salsa20(c) => c.try_apply_keystream(buf),
            StreamInner::ChaCha20(c) => {
                c.apply_keystream(buf);
                Ok(())
            }
            StreamInner::ChaCha20Ietf(c) => c.try_apply_keystream(buf),
            StreamInner::XChaCha20(c) => {
                c.apply_keystream(buf);
                Ok(())
            }
            StreamInner::Rc4(c) => c.try_apply_keystream(buf),
        };
        res.map_err(|_| anyhow!("stream cipher keystream counter exhausted ({})", self.kind))
    }

    /// Applies the stateful stream cipher (encryption or decryption) in place on `buf`.
    /// Never panics even if a 32-bit block counter (`chacha20-ietf`) wraps across 256 GiB.
    pub fn apply(&mut self, buf: &mut [u8]) {
        if buf.is_empty() {
            return;
        }
        if self.try_apply(buf).is_ok() {
            return;
        }
        // Handle 32-bit counter wraparound cleanly without `panic = abort` (`ChaCha20Ietf`).
        if let StreamInner::ChaCha20Ietf(c) = &mut self.inner {
            let cur_pos: u64 = c.current_pos();
            let max_pos: u64 = (u32::MAX as u64 + 1) * 64;
            let rem = (max_pos.saturating_sub(cur_pos) as usize).min(buf.len());
            if rem > 0 {
                let _ = c.try_apply_keystream(&mut buf[..rem]);
            }
            let _ = c.try_seek(0u64);
            if rem < buf.len() {
                let _ = c.try_apply_keystream(&mut buf[rem..]);
            }
        }
    }

    /// Alias matching `WORKSPACE_CONTRACT.md` (`apply_keystream(&mut self, data: &mut [u8])`).
    #[inline]
    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        self.apply(data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_24_stream_cipher_names_and_key_iv_table() {
        let expected_specs: [(&str, StreamCipherKind, usize, usize); 24] = [
            ("aes-128-ctr", StreamCipherKind::Aes128Ctr, 16, 16),
            ("aes-192-ctr", StreamCipherKind::Aes192Ctr, 24, 16),
            ("aes-256-ctr", StreamCipherKind::Aes256Ctr, 32, 16),
            ("aes-128-cfb", StreamCipherKind::Aes128Cfb, 16, 16),
            ("aes-192-cfb", StreamCipherKind::Aes192Cfb, 24, 16),
            ("aes-256-cfb", StreamCipherKind::Aes256Cfb, 32, 16),
            ("aes-128-ofb", StreamCipherKind::Aes128Ofb, 16, 16),
            ("aes-192-ofb", StreamCipherKind::Aes192Ofb, 24, 16),
            ("aes-256-ofb", StreamCipherKind::Aes256Ofb, 32, 16),
            ("des-cfb", StreamCipherKind::DesCfb, 8, 8),
            ("bf-cfb", StreamCipherKind::BlowfishCfb, 16, 8),
            ("cast5-cfb", StreamCipherKind::Cast5Cfb, 16, 8),
            ("camellia-128-cfb", StreamCipherKind::Camellia128Cfb, 16, 16),
            ("camellia-192-cfb", StreamCipherKind::Camellia192Cfb, 24, 16),
            ("camellia-256-cfb", StreamCipherKind::Camellia256Cfb, 32, 16),
            ("idea-cfb", StreamCipherKind::IdeaCfb, 16, 8),
            ("rc2-cfb", StreamCipherKind::Rc2Cfb, 16, 8),
            ("salsa20", StreamCipherKind::Salsa20, 32, 8),
            ("chacha20", StreamCipherKind::ChaCha20, 32, 8),
            ("chacha20-ietf", StreamCipherKind::ChaCha20Ietf, 32, 12),
            ("xchacha20", StreamCipherKind::XChaCha20, 32, 24),
            ("rc4", StreamCipherKind::Rc4, 16, 0),
            ("rc4-md5", StreamCipherKind::Rc4Md5, 16, 16),
            ("rc4-md5-6", StreamCipherKind::Rc4Md5_6, 16, 6),
        ];

        for (idx, (name, kind, klen, ivlen)) in expected_specs.into_iter().enumerate() {
            assert_eq!(StreamCipherKind::ALL_ENCRYPTED[idx], kind);
            assert_eq!(StreamCipherKind::from_name(name), Some(kind));
            assert_eq!(kind.as_str(), name);
            assert_eq!(kind.key_len(), klen);
            assert_eq!(kind.iv_len(), ivlen);
        }

        assert_eq!(StreamCipherKind::from_name("none"), Some(StreamCipherKind::None));
        assert_eq!(StreamCipherKind::from_name("plain"), Some(StreamCipherKind::None));
    }

    #[test]
    fn test_all_24_stream_ciphers_unaligned_chunked_roundtrip() {
        let original: Vec<u8> = (0..317usize)
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 2)) & 0xFF) as u8)
            .collect();

        // Encrypt using irregular non-block-aligned chunks, then decrypt using different irregular chunks!
        let enc_chunks = [1usize, 2, 5, 7, 13, 31, 64, 127, 67];
        let dec_chunks = [3usize, 11, 19, 50, 89, 145];
        assert_eq!(enc_chunks.iter().sum::<usize>(), original.len());
        assert_eq!(dec_chunks.iter().sum::<usize>(), original.len());

        for kind in StreamCipherKind::ALL_ENCRYPTED {
            let key: Vec<u8> = (0..kind.key_len())
                .map(|i| (i as u8).wrapping_mul(19).wrapping_add(0x3D))
                .collect();
            let iv: Vec<u8> = (0..kind.iv_len())
                .map(|i| (i as u8).wrapping_mul(29).wrapping_add(0x71))
                .collect();

            let mut enc = StreamCipher::new_encryptor(kind, &key, &iv).unwrap();
            let mut dec = StreamCipher::new_decryptor(kind, &key, &iv).unwrap();

            let mut wire = original.clone();
            let mut offset = 0;
            for &clen in &enc_chunks {
                enc.apply(&mut wire[offset..offset + clen]);
                offset += clen;
            }
            assert_ne!(wire, original, "cipher {kind} must transform plaintext");

            // Also verify single-shot encryptor produces identical ciphertext to multi-chunk encryptor
            let mut oneshot_enc = StreamCipher::new_encryptor(kind, &key, &iv).unwrap();
            let mut oneshot_wire = original.clone();
            oneshot_enc.apply_keystream(&mut oneshot_wire);
            assert_eq!(
                wire, oneshot_wire,
                "multi-chunk encryption diverged from single-shot for {kind}"
            );

            offset = 0;
            for &clen in &dec_chunks {
                dec.apply_keystream(&mut wire[offset..offset + clen]);
                offset += clen;
            }
            assert_eq!(wire, original, "round-trip failed for {kind}");

            // Wrong key/iv lengths must be rejected
            assert!(StreamCipher::new_encryptor(kind, &[0u8; 3], &iv).is_err());
            assert!(StreamCipher::new_decryptor(kind, &key, &[0u8; 5]).is_err());
        }

        // Also test `None` / `plain` pass-through
        let mut plain_enc = StreamCipher::new_encryptor(StreamCipherKind::None, b"ignored", &[]).unwrap();
        let mut buf = original.clone();
        plain_enc.apply(&mut buf);
        assert_eq!(buf, original);
    }

    #[test]
    fn test_djb_chacha20_and_rc4_md5_kat_vectors() {
        // DJB ChaCha20 test vector (key = all zero, 8B nonce = all zero, block 0 first 16 keystream bytes):
        // RFC / DJB test vector for ChaCha20(key=0^256, nonce=0^64, counter=0):
        // 76 b8 e0 ad a0 f1 3d 90 40 5d 6a e5 53 86 bd 28
        let key = [0u8; 32];
        let iv8 = [0u8; 8];
        let mut djb = StreamCipher::new_encryptor(StreamCipherKind::ChaCha20, &key, &iv8).unwrap();
        let mut ks = [0u8; 16];
        djb.apply(&mut ks);
        assert_eq!(
            ks,
            [
                0x76, 0xb8, 0xe0, 0xad, 0xa0, 0xf1, 0x3d, 0x90, 0x40, 0x5d, 0x6a, 0xe5, 0x53, 0x86,
                0xbd, 0x28
            ]
        );

        // ChaCha20-IETF with all-zero 32B key and all-zero 12B nonce at counter=0 produces same block 0
        let iv12 = [0u8; 12];
        let mut ietf =
            StreamCipher::new_encryptor(StreamCipherKind::ChaCha20Ietf, &key, &iv12).unwrap();
        let mut ks_ietf = [0u8; 16];
        ietf.apply(&mut ks_ietf);
        assert_eq!(ks_ietf, ks);

        // With non-zero nonce, DJB 8B nonce occupies words [14, 15] while IETF 12B nonce occupies [13, 14, 15]
        let nz_iv8 = [1, 2, 3, 4, 5, 6, 7, 8];
        let nz_iv12 = [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        let mut djb_nz =
            StreamCipher::new_encryptor(StreamCipherKind::ChaCha20, &key, &nz_iv8).unwrap();
        let mut ietf_nz =
            StreamCipher::new_encryptor(StreamCipherKind::ChaCha20Ietf, &key, &nz_iv12).unwrap();
        let mut out_djb = [0u8; 64];
        let mut out_ietf = [0u8; 64];
        djb_nz.apply(&mut out_djb);
        ietf_nz.apply(&mut out_ietf);
        assert_eq!(out_djb, out_ietf);

        // Verify rc4-md5-6 equals raw rc4 initialized with MD5(key || iv[..6])
        let rc4_key = *b"0123456789abcdef";
        let rc4_iv6 = *b"abcdef";
        let mut md5 = Md5::new();
        md5.update(rc4_key);
        md5.update(rc4_iv6);
        let derived: [u8; 16] = md5.finalize().into();

        let mut c_md5_6 =
            StreamCipher::new_encryptor(StreamCipherKind::Rc4Md5_6, &rc4_key, &rc4_iv6).unwrap();
        let mut c_raw = StreamCipher::new_encryptor(StreamCipherKind::Rc4, &derived, &[]).unwrap();
        let mut b1 = *b"ShadowsocksR rc4-md5-6 stream equivalence test";
        let mut b2 = b1;
        c_md5_6.apply(&mut b1);
        c_raw.apply(&mut b2);
        assert_eq!(b1, b2);
    }

    #[test]
    fn test_openssl_wire_interoperability_vectors() {
        fn unhex(s: &str) -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        }

        let pt = b"Shadowsocks & SSR wire interoperability KAT payload 0123456789!";
        let cases: [(StreamCipherKind, &str); 8] = [
            (
                StreamCipherKind::Aes128Ctr,
                "4ee05945e088adb51baee1be8bcf6dc83b26fa75ff214e3a",
            ),
            (
                StreamCipherKind::Aes128Cfb,
                "4ee05945e088adb51baee1be8bcf6dc8f0880a1efc384378",
            ),
            (
                StreamCipherKind::Aes128Ofb,
                "4ee05945e088adb51baee1be8bcf6dc85d7963450046c221",
            ),
            (
                StreamCipherKind::Camellia128Cfb,
                "d010de25dcb6c3a3a07337bccf626c8d9623c3229128f205",
            ),
            (
                StreamCipherKind::BlowfishCfb,
                "851dee54018e32a65ecdde49c2fa88fdaae114351d5e7eac",
            ),
            (
                StreamCipherKind::Cast5Cfb,
                "d42fc538e6d94f08c8af5ab927dc8c93d9997fa9fb4f2d32",
            ),
            (
                StreamCipherKind::DesCfb,
                "691dcf1c56192eebd2f5e3fe996c38080aa0bb78be055a16",
            ),
            (
                StreamCipherKind::IdeaCfb,
                "ac949d9806fc422a26e880bb35aede087d602d4b48ac1f02",
            ),
        ];

        for (kind, expected_prefix24_hex) in cases {
            let key: Vec<u8> = (0..kind.key_len())
                .map(|i| ((i * 17 + 3) & 0xFF) as u8)
                .collect();
            let iv: Vec<u8> = (0..kind.iv_len())
                .map(|i| ((i * 31 + 9) & 0xFF) as u8)
                .collect();

            let mut enc = StreamCipher::new_encryptor(kind, &key, &iv).unwrap();
            let mut buf = pt.to_vec();
            enc.apply(&mut buf);
            assert_eq!(
                &buf[..24],
                &unhex(expected_prefix24_hex)[..],
                "OpenSSL KAT mismatch for {kind}"
            );
        }
    }

    #[test]
    fn test_chacha20_ietf_counter_exhaustion_try_apply_err_and_apply_no_panic() {
        let key = [0x42u8; 32];
        let iv = [0x24u8; 12];
        let mut cipher = StreamCipher::new_encryptor(StreamCipherKind::ChaCha20Ietf, &key, &iv).unwrap();
        if let StreamInner::ChaCha20Ietf(ref mut inner) = cipher.inner {
            // Seek to the start of final block `u32::MAX` (`u32::MAX * 64`, 64 bytes left before 256 GiB ceiling)
            let last_block_start = (u32::MAX as u64) * 64;
            inner.try_seek(last_block_start).unwrap();
        }
        let mut overshoot = [0xAAu8; 128];
        assert!(
            cipher.try_apply(&mut overshoot).is_err(),
            "try_apply must return Err on 32-bit counter exhaustion instead of panicking"
        );

        // `apply` must never panic even across the 256 GiB boundary
        let mut cipher2 = StreamCipher::new_encryptor(StreamCipherKind::ChaCha20Ietf, &key, &iv).unwrap();
        if let StreamInner::ChaCha20Ietf(ref mut inner) = cipher2.inner {
            let last_block_start = (u32::MAX as u64) * 64;
            inner.try_seek(last_block_start).unwrap();
        }
        let mut buf = [0x55u8; 128];
        cipher2.apply(&mut buf);
        assert_ne!(buf, [0x55u8; 128]);
    }
}
