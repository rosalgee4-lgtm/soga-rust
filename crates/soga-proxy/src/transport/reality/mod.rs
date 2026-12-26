pub mod auth;
pub mod fingerprint;
pub mod hello;
pub mod inbound;
pub mod outbound;
pub mod stream;
pub mod tls13;

use anyhow::{Result, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};

pub use auth::{
    RealitySessionPayload, compute_temp_cert_hmac, decrypt_reality_session_id,
    derive_reality_auth_key, encrypt_reality_session_id, generate_reality_hmac_ed25519_cert,
    verify_reality_hmac_ed25519_cert,
};
pub use fingerprint::{BrowserFingerprint, BuiltRealityClientHello, build_reality_client_hello};
pub use inbound::{RealityAcceptOutcome, RealityInbound, RealityInboundConfig};
pub use outbound::{RealityOutbound, RealityOutboundConfig};
pub use stream::RealityStream;

/// TLS 1.3 NamedGroup for classical `X25519` (`32B` public key / `32B` ciphertext).
pub const TLS_GROUP_X25519: u16 = 0x001D;

/// TLS 1.3 NamedGroup for post-quantum hybrid `X25519MLKEM768` (`0x11EC`, Chrome 131+/140 default:
/// `1216B` ClientHello KeyShare `ek || x25519_pk`, `1120B` ServerHello KeyShare `ct || x25519_pk`).
pub const TLS_GROUP_X25519_MLKEM768: u16 = 0x11EC;

/// Default REALITY client version tuple `[1, 8, 4]` embedded in the encrypted 16-byte SessionID payload.
pub const DEFAULT_REALITY_VERSION: [u8; 3] = [1, 8, 4];

/// Default maximum allowed clock skew (`120s`) for REALITY SessionID timestamps.
pub const DEFAULT_REALITY_MAX_TIME_DIFF_SECS: u64 = 120;

/// Decodes a Base64URL (unpadded/padded) or standard Base64 32-byte X25519 REALITY key.
pub fn parse_reality_key_base64(s: &str) -> Result<[u8; 32]> {
    let trimmed = s.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(|e| anyhow::anyhow!("invalid REALITY base64 key '{trimmed}': {e}"))?;
    if bytes.len() != 32 {
        bail!(
            "invalid REALITY X25519 key length: expected 32 bytes, got {}",
            bytes.len()
        );
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// Parses a 0..=16 hex-character REALITY `short_id` into a right-zero-padded 8-byte array (Xray convention).
pub fn parse_short_id_hex(hex_str: &str) -> Result<[u8; 8]> {
    let s = hex_str.trim();
    if s.len() > 16 {
        bail!("REALITY short_id hex exceeds 16 hex chars: '{s}'");
    }
    let padded = if s.len() % 2 == 1 {
        format!("{s}0")
    } else {
        s.to_string()
    };
    let mut out = [0u8; 8];
    for (idx, pair) in padded.as_bytes().chunks_exact(2).enumerate() {
        let hex_pair = std::str::from_utf8(pair)?;
        out[idx] = u8::from_str_radix(hex_pair, 16)
            .map_err(|_| anyhow::anyhow!("invalid hex in REALITY short_id '{s}'"))?;
    }
    Ok(out)
}
