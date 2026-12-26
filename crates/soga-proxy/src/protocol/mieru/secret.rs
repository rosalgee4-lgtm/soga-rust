use std::sync::Arc;

use anyhow::Result;
use arc_swap::ArcSwap;
use hmac::Hmac;
use rand::RngCore;
use sha2::{Digest, Sha256};
use soga_crypto::{AeadCipher, AeadCipherKind};

use crate::protocol::mieru::entropy::TrafficPattern;
use crate::user::{PanelCredential, ProxyUser};

/// Mieru XChaCha20-Poly1305 nonce length (`24` bytes).
pub const MIERU_NONCE_LEN: usize = 24;

/// 4-byte SHA-256 user hint tag offset inside the 24-byte nonce (`nonce[20..24]`).
pub const MIERU_TAG_OFFSET: usize = 20;

/// PBKDF2-HMAC-SHA256 iteration count used by Mieru key derivation (`64` iterations).
pub const MIERU_PBKDF2_ROUNDS: u32 = 64;

/// Extracts `(username, password)` from a [`PanelCredential`] for Mieru authentication.
pub fn extract_mieru_user_pass(cred: &PanelCredential, uid: u32) -> (String, String) {
    match cred {
        PanelCredential::UserPass { username, password } => (username.clone(), password.clone()),
        PanelCredential::Password(s) | PanelCredential::Uuid(s) => {
            if let Some((u, p)) = s.split_once(':') {
                if !u.is_empty() && !p.is_empty() {
                    return (u.to_string(), p.to_string());
                }
            }
            // Default panel convention when single password/UUID string is issued:
            // username = uid or secret string; support both seamlessly.
            let _ = uid;
            (s.clone(), s.clone())
        }
    }
}

/// Derives the 32-byte Mieru master secret: `SHA256(password || 0x00 || username)`.
pub fn derive_master_secret(username: &str, password: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    hasher.update([0x00]);
    hasher.update(username.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Rounds `unix_secs` to the nearest 2-minute (120s) Mieru time bucket.
/// Format: `if now_secs >= 0 { 120 * ((now_secs + 60) / 120) } else { 0 }`.
#[inline]
pub const fn round_two_minute_slot(unix_secs: i64) -> i64 {
    if unix_secs < 0 {
        0
    } else {
        120 * ((unix_secs + 60) / 120)
    }
}

/// Returns the four active 2-minute Unix time buckets `[max(B-120, 0), B, B+120, B+240]`.
#[inline]
pub const fn time_bucket_slots(unix_secs: i64) -> [i64; 4] {
    let center = round_two_minute_slot(unix_secs);
    let prev = if center >= 120 { center - 120 } else { 0 };
    [prev, center, center + 120, center + 240]
}

/// Standard RFC 2898 PBKDF2-HMAC-SHA256 producing a 32-byte key (`dkLen = 32`, single block `i = 1`).
pub fn pbkdf2_hmac_sha256_32(password: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
    use hmac::Mac;
    type HmacSha256 = Hmac<Sha256>;

    let mut mac = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC key");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u = mac.finalize().into_bytes();

    let mut acc = [0u8; 32];
    acc.copy_from_slice(&u);

    for _ in 1..rounds {
        let mut step = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC key");
        step.update(&u);
        u = step.finalize().into_bytes();
        for (a, &b) in acc.iter_mut().zip(u.iter()) {
            *a ^= b;
        }
    }
    acc
}

/// Derives the 32-byte `XChaCha20-Poly1305` key and [`AeadCipher`] for a specific 2-minute `slot_secs`.
pub fn derive_time_bucket_cipher(master_secret: &[u8; 32], slot_secs: i64) -> Result<AeadCipher> {
    let salt_hash = Sha256::digest((slot_secs as u64).to_be_bytes());
    let key = pbkdf2_hmac_sha256_32(master_secret, &salt_hash, MIERU_PBKDF2_ROUNDS);
    AeadCipher::new(AeadCipherKind::XChaCha20Poly1305, &key)
}

/// Computes the 4-byte SHA-256 user hint tag `SHA256(sub_secret || nonce[0..16])[0..4]`.
#[inline]
pub fn compute_nonce_user_tag(tag_identity: &[u8], nonce_prefix16: &[u8]) -> [u8; 4] {
    assert!(nonce_prefix16.len() >= 16, "mieru nonce prefix < 16 bytes");
    let mut hasher = Sha256::new();
    hasher.update(tag_identity);
    hasher.update(&nonce_prefix16[..16]);
    let digest = hasher.finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

/// Verifies whether `nonce[20..24]` matches `SHA256(tag_identity || nonce[0..16])[0..4]`,
/// eliminating `99.99999998%` of non-matching user candidates before `XChaCha20-Poly1305`.
#[inline]
pub fn verify_nonce_user_tag(tag_identity: &[u8], nonce: &[u8]) -> bool {
    if nonce.len() < MIERU_NONCE_LEN {
        return false;
    }
    let expected = compute_nonce_user_tag(tag_identity, &nonce[..16]);
    expected == nonce[MIERU_TAG_OFFSET..MIERU_NONCE_LEN]
}

/// Generates a fresh 24-byte Mieru nonce, applying optional [`TrafficPattern`] prefix shaping
/// and embedding the 4-byte SHA-256 user pre-filter tag in `nonce[20..24]`.
pub fn generate_tagged_nonce(
    tag_identity: Option<&[u8]>,
    pattern: Option<&TrafficPattern>,
) -> [u8; MIERU_NONCE_LEN] {
    let mut nonce = [0u8; MIERU_NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    if let Some(pat) = pattern {
        pat.apply_to_nonce(&mut nonce);
    }
    if let Some(id) = tag_identity.filter(|s| !s.is_empty()) {
        let tag = compute_nonce_user_tag(id, &nonce[..16]);
        nonce[MIERU_TAG_OFFSET..MIERU_NONCE_LEN].copy_from_slice(&tag);
    }
    nonce
}

#[derive(Clone)]
struct CachedBucketSnapshot {
    center_slot: i64,
    /// `[max(B-120, 0), B, B+120, B+240](slot_secs, Arc<AeadCipher>)`.
    slots: [(i64, Arc<AeadCipher>); 4],
}

/// Precomputed per-user Mieru authentication state with lock-free `ArcSwap` 2-minute key caching.
pub struct MieruUserEntry {
    pub user: Arc<ProxyUser>,
    pub username: String,
    pub password: String,
    pub master_secret: [u8; 32],
    cached_buckets: ArcSwap<Option<CachedBucketSnapshot>>,
}

impl MieruUserEntry {
    pub fn from_proxy_user(user: Arc<ProxyUser>) -> Self {
        let (username, password) = extract_mieru_user_pass(&user.credential, user.id);
        let master_secret = derive_master_secret(&username, &password);
        Self {
            user,
            username,
            password,
            master_secret,
            cached_buckets: ArcSwap::from_pointee(None),
        }
    }

    #[inline]
    pub fn matches_nonce_tag(&self, nonce: &[u8]) -> bool {
        verify_nonce_user_tag(self.username.as_bytes(), nonce)
    }

    /// Returns the 3 active `[current, prev, next]XChaCha20-Poly1305` ciphers for `now_secs`,
    /// reusing cached keys lock-freely within the same 2-minute bucket ().
    /// Internally precomputes all 4 boundaries `[max(B-120, 0), B, B+120, B+240]`.
    pub fn ciphers_for_time(&self, now_secs: i64) -> Result<[Arc<AeadCipher>; 3]> {
        let center = round_two_minute_slot(now_secs);
        if let Some(ref snap) = *self.cached_buckets.load().as_ref() {
            if snap.center_slot == center {
                return Ok([
                    Arc::clone(&snap.slots[1].1),
                    Arc::clone(&snap.slots[0].1),
                    Arc::clone(&snap.slots[2].1),
                ]);
            }
        }

        let prev_guard = self.cached_buckets.load_full();
        let build_slot = |slot: i64| -> Result<(i64, Arc<AeadCipher>)> {
            if let Some(ref old) = *prev_guard {
                for (old_slot, old_cipher) in &old.slots {
                    if *old_slot == slot {
                        return Ok((slot, Arc::clone(old_cipher)));
                    }
                }
            }
            let cipher = derive_time_bucket_cipher(&self.master_secret, slot)?;
            Ok((slot, Arc::new(cipher)))
        };

        let [b_prev, b_curr, b_next, b_next2] = time_bucket_slots(now_secs);
        let s_prev = build_slot(b_prev)?;
        let s_curr = build_slot(b_curr)?;
        let s_next = build_slot(b_next)?;
        let s_next2 = build_slot(b_next2)?;

        let out = [
            Arc::clone(&s_curr.1),
            Arc::clone(&s_prev.1),
            Arc::clone(&s_next.1),
        ];

        self.cached_buckets.store(Arc::new(Some(CachedBucketSnapshot {
            center_slot: center,
            slots: [s_prev, s_curr, s_next, s_next2],
        })));

        Ok(out)
    }
}
