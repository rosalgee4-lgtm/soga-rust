use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use soga_crypto::kex::{
    CT_LEN, EK_LEN, HybridKeyPair, X25519_LEN, validate_mlkem768_encapsulation_key,
    x25519_diffie_hellman, x25519_public_key,
};

use super::padding::PaddingPolicy;

pub const VLESS_PQ_METHOD_PREFIX: &str = "mlkem768x25519plus";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum VlessXorMode {
    #[default]
    Native = 0,
    XorPub = 1,
    Random = 2,
}

impl VlessXorMode {
    pub fn from_token(s: &str) -> Result<Self> {
        match s {
            "native" => Ok(Self::Native),
            "xorpub" => Ok(Self::XorPub),
            "random" => Ok(Self::Random),
            _ => bail!("invalid vless encryption mode"),
        }
    }

    #[inline]
    pub const fn obfuscates_handshake_pubkeys(self) -> bool {
        matches!(self, Self::XorPub | Self::Random)
    }

    #[inline]
    pub const fn obfuscates_record_headers(self) -> bool {
        matches!(self, Self::Random)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VlessRttMode {
    ZeroRtt { ticket_ttl: Duration },
    OneRtt,
}

impl VlessRttMode {
    pub fn from_token(s: &str) -> Result<Self> {
        let (min_s, max_s) = parse_server_ticket_ttl_range(s)?;
        let effective = min_s.max(max_s);
        if effective == 0 {
            Ok(Self::OneRtt)
        } else {
            Ok(Self::ZeroRtt {
                ticket_ttl: Duration::from_secs(u64::from(effective)),
            })
        }
    }

    #[inline]
    pub const fn ticket_ttl_secs(self) -> u16 {
        match self {
            Self::OneRtt => 0,
            Self::ZeroRtt { ticket_ttl } => {
                let s = ticket_ttl.as_secs();
                if s > u16::MAX as u64 {
                    u16::MAX
                } else {
                    s as u16
                }
            }
        }
    }

    #[inline]
    pub const fn allows_zero_rtt(self) -> bool {
        matches!(self, Self::ZeroRtt { .. })
    }
}

/// plus `"0rtt"` (600, 0) / `"1rtt"` (0, 0) convenience tokens.
fn parse_server_ticket_ttl_range(s: &str) -> Result<(u32, u32)> {
    let trimmed = s.trim();
    if trimmed == "0rtt" {
        return Ok((600, 0));
    }
    if trimmed == "1rtt" || trimmed == "0s" || trimmed == "0" {
        return Ok((0, 0));
    }
    let body = trimmed.strip_suffix('s').unwrap_or(trimmed);
    if let Some((min_str, max_str)) = body.split_once('-') {
        let min_s: u32 = min_str
            .parse()
            .map_err(|_| anyhow!("invalid vless encryption ticket"))?;
        let max_s: u32 = max_str
            .parse()
            .map_err(|_| anyhow!("invalid vless encryption ticket"))?;
        Ok((min_s, max_s))
    } else {
        let min_s: u32 = body
            .parse()
            .map_err(|_| anyhow!("invalid vless encryption ticket"))?;
        Ok((min_s, 0))
    }
}

/// Server static key entry matching: either a 32-byte X25519 private key
/// or a 64-byte ML-KEM-768 `(d, z)` seed.
#[derive(Clone, Debug)]
pub enum VlessServerKey {
    X25519 {
        secret: [u8; X25519_LEN],
        public: [u8; X25519_LEN],
    },
    MlKem768 {
        seed: [u8; 64],
        ek: [u8; EK_LEN],
        /// Reuses `soga_crypto::kex::HybridKeyPair` to decapsulate standalone 1088B ML-KEM-768
        /// ciphertexts without modifying `soga-crypto`.
        helper: HybridKeyPair,
    },
}

impl VlessServerKey {
    pub fn from_raw(raw: &[u8]) -> Result<Self> {
        match raw.len() {
            32 => {
                let mut secret = [0u8; X25519_LEN];
                secret.copy_from_slice(raw);
                let public = x25519_public_key(&secret);
                Ok(Self::X25519 { secret, public })
            }
            64 => {
                let mut seed = [0u8; 64];
                seed.copy_from_slice(raw);
                let helper = HybridKeyPair::from_seeds(&seed, &[0x42u8; X25519_LEN]);
                let ek = helper.mlkem_public_key_bytes();
                Ok(Self::MlKem768 { seed, ek, helper })
            }
            _ => bail!("invalid vless encryption key"),
        }
    }

    pub fn is_mlkem(&self) -> bool {
        matches!(self, Self::MlKem768 { .. })
    }

    pub fn keyshare_len(&self) -> usize {
        if self.is_mlkem() { CT_LEN } else { X25519_LEN }
    }

    pub fn pubkey(&self) -> &[u8] {
        match self {
            Self::X25519 { public, .. } => public,
            Self::MlKem768 { ek, .. } => ek,
        }
    }

    pub fn decapsulate_or_dh(&self, wire_keyshare: &[u8]) -> Result<[u8; 32]> {
        match self {
            Self::X25519 { secret, .. } => {
                if wire_keyshare.len() != X25519_LEN {
                    bail!("invalid vless encryption public key");
                }
                // : reject X25519 public key with MSB set (`share[31] & 0x80 != 0`).
                if wire_keyshare[31] & 0x80 != 0 {
                    bail!("invalid vless encryption public key");
                }
                let peer: [u8; X25519_LEN] = wire_keyshare.try_into().unwrap();
                x25519_diffie_hellman(secret, &peer)
            }
            Self::MlKem768 { helper, .. } => {
                if wire_keyshare.len() != CT_LEN {
                    bail!("invalid ml-kem ciphertext length");
                }
                let mut hybrid_ct = [0u8; CT_LEN + X25519_LEN];
                hybrid_ct[..CT_LEN].copy_from_slice(wire_keyshare);
                // Trailing 32B must be a non-low-order X25519 point so `HybridKeyPair::decapsulate`
                // succeeds; only the ML-KEM-768 shared secret half (`[..32]`) is used.
                hybrid_ct[CT_LEN..].copy_from_slice(&helper.x25519_public_key_bytes());
                let ss64 = helper.decapsulate(&hybrid_ct)?;
                let mut ss_pq = [0u8; 32];
                ss_pq.copy_from_slice(&ss64[..32]);
                Ok(ss_pq)
            }
        }
    }
}

/// Client static peer public key entry matching: either a 32-byte X25519 public key
/// or an 1184-byte ML-KEM-768 encapsulation key.
#[derive(Clone, Debug)]
pub enum VlessClientKey {
    X25519([u8; X25519_LEN]),
    MlKem768([u8; EK_LEN]),
}

impl VlessClientKey {
    pub fn from_raw(raw: &[u8]) -> Result<Self> {
        match raw.len() {
            32 => {
                let mut pk = [0u8; X25519_LEN];
                pk.copy_from_slice(raw);
                Ok(Self::X25519(pk))
            }
            EK_LEN => {
                let mut ek = [0u8; EK_LEN];
                ek.copy_from_slice(raw);
                validate_mlkem768_encapsulation_key(&ek)?;
                Ok(Self::MlKem768(ek))
            }
            _ => bail!("invalid vless encryption key"),
        }
    }

    pub fn pubkey(&self) -> &[u8] {
        match self {
            Self::X25519(pk) => pk,
            Self::MlKem768(ek) => ek,
        }
    }
}

#[derive(Clone, Debug)]
pub struct VlessServerDecryptionConfig {
    pub xor_mode: VlessXorMode,
    pub rtt_mode: VlessRttMode,
    pub ticket_ttl_min: Duration,
    pub ticket_ttl_max: Duration,
    pub padding: PaddingPolicy,
    pub keys: Vec<VlessServerKey>,
}

#[derive(Clone, Debug)]
pub struct VlessClientEncryptionConfig {
    pub xor_mode: VlessXorMode,
    pub rtt_mode: VlessRttMode,
    pub padding: PaddingPolicy,
    pub peer_pubkeys: Vec<VlessClientKey>,
}

/// Decodes base64 key tokens. The the implementation uses standard base64 with `=`;
/// URL-safe / unpadded variants are also accepted for compatibility with Xray configs.
pub fn decode_flexible_base64(token: &str) -> Result<Vec<u8>> {
    let t = token.trim();
    STANDARD
        .decode(t)
        .or_else(|_| STANDARD_NO_PAD.decode(t.trim_end_matches('=')))
        .or_else(|_| URL_SAFE_NO_PAD.decode(t.trim_end_matches('=')))
        .or_else(|_| URL_SAFE.decode(t))
        .map_err(|_| anyhow!("invalid vless encryption key"))
}

/// Splits trailing `.`-separated tokens into `(padding_tokens, key_tokens)` matching:
/// tokens with `len <= 19` (`< 0x14`) are padding rules; tokens with `len >= 20` are base64 keys.
fn split_all_padding_and_key_tokens<'a>(rest: &'a [&'a str]) -> Result<(PaddingPolicy, Vec<&'a str>)> {
    let mut pad_tokens = Vec::new();
    let mut key_tokens = Vec::new();
    for &tok in rest {
        if tok.len() <= 19 {
            pad_tokens.push(tok);
        } else {
            key_tokens.push(tok);
        }
    }
    if key_tokens.is_empty() {
        bail!("invalid vless encryption key");
    }
    let padding = if pad_tokens.is_empty() {
        PaddingPolicy::default_policy()
    } else {
        PaddingPolicy::parse_segments(&pad_tokens)?
    };
    Ok((padding, key_tokens))
}

impl VlessServerDecryptionConfig {
    /// Parses `mlkem768x25519plus.{native|xorpub|random}.{<min>s|<min>-<max>s|0rtt|1rtt}.{padding...}.{key...}`
    pub fn parse(spec: &str) -> Result<Option<Self>> {
        let trimmed = spec.trim();
        if trimmed.is_empty() || trimmed == "none" {
            return Ok(None);
        }
        let tokens: Vec<&str> = trimmed.split('.').collect();
        if tokens.len() < 4 {
            bail!("invalid vless encryption method");
        }
        if tokens[0] != VLESS_PQ_METHOD_PREFIX {
            bail!("invalid vless encryption method");
        }
        let xor_mode = VlessXorMode::from_token(tokens[1])?;
        let (min_s, max_s) = parse_server_ticket_ttl_range(tokens[2])?;
        let effective = min_s.max(max_s);
        let rtt_mode = if effective == 0 {
            VlessRttMode::OneRtt
        } else {
            VlessRttMode::ZeroRtt {
                ticket_ttl: Duration::from_secs(u64::from(effective)),
            }
        };
        let (padding, key_tokens) = split_all_padding_and_key_tokens(&tokens[3..])?;

        let mut keys = Vec::with_capacity(key_tokens.len());
        for kt in key_tokens {
            let raw = decode_flexible_base64(kt)?;
            keys.push(VlessServerKey::from_raw(&raw)?);
        }

        Ok(Some(Self {
            xor_mode,
            rtt_mode,
            ticket_ttl_min: Duration::from_secs(u64::from(min_s)),
            ticket_ttl_max: Duration::from_secs(u64::from(max_s)),
            padding,
            keys,
        }))
    }
}

impl VlessClientEncryptionConfig {
    /// Parses `mlkem768x25519plus.{native|xorpub|random}.{0rtt|1rtt}.{padding...}.{pubkey...}`
    /// ( + +). Returns `Ok(None)` when `spec` is `""` or `"none"`.
    pub fn parse(spec: &str) -> Result<Option<Self>> {
        let trimmed = spec.trim();
        if trimmed.is_empty() || trimmed == "none" {
            return Ok(None);
        }
        let tokens: Vec<&str> = trimmed.split('.').collect();
        if tokens.len() < 4 {
            bail!("invalid vless encryption method");
        }
        if tokens[0] != VLESS_PQ_METHOD_PREFIX {
            bail!("invalid vless encryption method");
        }
        let xor_mode = VlessXorMode::from_token(tokens[1])?;
        let rtt_mode = match tokens[2] {
            "0rtt" => VlessRttMode::ZeroRtt {
                ticket_ttl: Duration::from_secs(600),
            },
            "1rtt" => VlessRttMode::OneRtt,
            _ => bail!("invalid vless encryption rtt"),
        };
        let (padding, key_tokens) = split_all_padding_and_key_tokens(&tokens[3..])?;

        let mut peer_pubkeys = Vec::with_capacity(key_tokens.len());
        for kt in key_tokens {
            let raw = decode_flexible_base64(kt)?;
            peer_pubkeys.push(VlessClientKey::from_raw(&raw)?);
        }

        Ok(Some(Self {
            xor_mode,
            rtt_mode,
            padding,
            peer_pubkeys,
        }))
    }
}
