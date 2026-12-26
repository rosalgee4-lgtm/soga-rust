use anyhow::{Result, anyhow, bail};
use hkdf::Hkdf;
use sha2::Sha256;
use soga_crypto::aead::{AeadCipher, AeadCipherKind};
use soga_crypto::kex::{X25519KeyPair, x25519_diffie_hellman, x25519_public_key};

/// RFC 9180 DHKEM(X25519, HKDF-SHA256) identifier (`0x0020`).
pub const HPKE_KEM_X25519_HKDF_SHA256: u16 = 0x0020;
/// RFC 9180 HKDF-SHA256 identifier (`0x0001`).
pub const HPKE_KDF_HKDF_SHA256: u16 = 0x0001;

/// RFC 9180 AEAD identifiers supported by `soga v3.1.0`.
pub const HPKE_AEAD_AES_128_GCM: u16 = 0x0001;
pub const HPKE_AEAD_AES_256_GCM: u16 = 0x0002;
pub const HPKE_AEAD_CHACHA20_POLY1305: u16 = 0x0003;

const HPKE_VERSION_LABEL: &[u8] = b"HPKE-v1";
const KEM_SUITE_ID_X25519: &[u8; 5] = b"KEM\x00\x20";

/// Maps an RFC 9180 `aead_id` (`0x0001`, `0x0002`, `0x0003`) to [`AeadCipherKind`].
pub fn hpke_aead_kind(aead_id: u16) -> Result<AeadCipherKind> {
    match aead_id {
        HPKE_AEAD_AES_128_GCM => Ok(AeadCipherKind::Aes128Gcm),
        HPKE_AEAD_AES_256_GCM => Ok(AeadCipherKind::Aes256Gcm),
        HPKE_AEAD_CHACHA20_POLY1305 => Ok(AeadCipherKind::ChaCha20Poly1305),
        other => bail!("unsupported HPKE AEAD suite 0x{other:04x}"),
    }
}

/// RFC 9180 §4 `LabeledExtract(salt, suite_id, label, ikm)` with `HKDF-SHA256`.
fn labeled_extract(salt: &[u8], suite_id: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut labeled_ikm =
        Vec::with_capacity(HPKE_VERSION_LABEL.len() + suite_id.len() + label.len() + ikm.len());
    labeled_ikm.extend_from_slice(HPKE_VERSION_LABEL);
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);

    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &labeled_ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    out
}

/// RFC 9180 §4 `LabeledExpand(prk, suite_id, label, info, L)` with `HKDF-SHA256`.
fn labeled_expand(
    prk: &[u8; 32],
    suite_id: &[u8],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let len_u16 = u16::try_from(out.len()).map_err(|_| anyhow!("HPKE LabeledExpand length overflow"))?;
    let mut labeled_info = Vec::with_capacity(
        2 + HPKE_VERSION_LABEL.len() + suite_id.len() + label.len() + info.len(),
    );
    labeled_info.extend_from_slice(&len_u16.to_be_bytes());
    labeled_info.extend_from_slice(HPKE_VERSION_LABEL);
    labeled_info.extend_from_slice(suite_id);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);

    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| anyhow!("invalid HPKE PRK"))?;
    hk.expand(&labeled_info, out)
        .map_err(|_| anyhow!("HPKE LabeledExpand failed"))
}

fn derive_kem_shared_secret(dh: &[u8; 32], enc: &[u8; 32], pk_rm: &[u8; 32]) -> Result<[u8; 32]> {
    let mut kem_context = [0u8; 64];
    kem_context[..32].copy_from_slice(enc);
    kem_context[32..].copy_from_slice(pk_rm);

    let eae_prk = labeled_extract(b"", KEM_SUITE_ID_X25519, b"eae_prk", dh);
    let mut shared_secret = [0u8; 32];
    labeled_expand(
        &eae_prk,
        KEM_SUITE_ID_X25519,
        b"shared_secret",
        &kem_context,
        &mut shared_secret,
    )?;
    Ok(shared_secret)
}

/// RFC 9180 §4.1 `DHKEM(X25519, HKDF-SHA256)::Decap(enc, skR)`.
pub fn dhkem_x25519_decap(enc: &[u8; 32], sk_r: &[u8; 32]) -> Result<[u8; 32]> {
    let dh = x25519_diffie_hellman(sk_r, enc)?;
    let pk_rm = x25519_public_key(sk_r);
    derive_kem_shared_secret(&dh, enc, &pk_rm)
}

/// RFC 9180 §4.1 `DHKEM(X25519, HKDF-SHA256)::Encap(pkR)` returning `(enc_32, shared_secret_32)`.
pub fn dhkem_x25519_encap(pk_r: &[u8; 32]) -> Result<([u8; 32], [u8; 32])> {
    let eph = X25519KeyPair::generate();
    let enc = eph.public_bytes();
    let dh = eph.diffie_hellman(pk_r)?;
    let ss = derive_kem_shared_secret(&dh, &enc, pk_r)?;
    Ok((enc, ss))
}

/// Stateful RFC 9180 HPKE Base-mode (`mode = 0x00`) AEAD context.
pub struct HpkeAeadContext {
    cipher: AeadCipher,
    base_nonce: [u8; 12],
    seq: u64,
}

impl HpkeAeadContext {
    /// Runs RFC 9180 §5.1 `KeySchedule(mode_base = 0x00, shared_secret, info)`.
    pub fn key_schedule_base(
        kdf_id: u16,
        aead_id: u16,
        shared_secret: &[u8; 32],
        info: &[u8],
    ) -> Result<Self> {
        if kdf_id != HPKE_KDF_HKDF_SHA256 {
            bail!("unsupported HPKE KDF 0x{kdf_id:04x}");
        }
        let kind = hpke_aead_kind(aead_id)?;

        // suite_id = "HPKE" || u16_be(kem_id=0x0020) || u16_be(kdf_id=0x0001) || u16_be(aead_id)
        let mut suite_id = [0u8; 10];
        suite_id[0..4].copy_from_slice(b"HPKE");
        suite_id[4..6].copy_from_slice(&HPKE_KEM_X25519_HKDF_SHA256.to_be_bytes());
        suite_id[6..8].copy_from_slice(&kdf_id.to_be_bytes());
        suite_id[8..10].copy_from_slice(&aead_id.to_be_bytes());

        let psk_id_hash = labeled_extract(b"", &suite_id, b"psk_id_hash", b"");
        let info_hash = labeled_extract(b"", &suite_id, b"info_hash", info);

        let mut ks_context = [0u8; 65];
        ks_context[0] = 0x00; // mode_base
        ks_context[1..33].copy_from_slice(&psk_id_hash);
        ks_context[33..65].copy_from_slice(&info_hash);

        let secret = labeled_extract(shared_secret, &suite_id, b"secret", b"");

        let mut key = vec![0u8; kind.key_len()];
        labeled_expand(&secret, &suite_id, b"key", &ks_context, &mut key)?;

        let mut base_nonce = [0u8; 12];
        labeled_expand(&secret, &suite_id, b"base_nonce", &ks_context, &mut base_nonce)?;

        let cipher = AeadCipher::new(kind, &key)?;
        Ok(Self {
            cipher,
            base_nonce,
            seq: 0,
        })
    }

    #[inline]
    fn compute_nonce(&self) -> [u8; 12] {
        let mut nonce = self.base_nonce;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        nonce
    }

    /// Decrypts `ciphertext_with_tag` using `aad` and increments the sequence counter.
    pub fn open(&mut self, aad: &[u8], ciphertext_with_tag: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.compute_nonce();
        let plain = self.cipher.open(&nonce, aad, ciphertext_with_tag)?;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("HPKE sequence overflow"))?;
        Ok(plain)
    }

    /// Encrypts `plaintext` using `aad` and increments the sequence counter.
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.compute_nonce();
        let ct = self.cipher.seal(&nonce, aad, plaintext)?;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("HPKE sequence overflow"))?;
        Ok(ct)
    }
}

/// Single-shot RFC 9180 `OpenBase(enc, skR, info, aad, ct)`.
pub fn hpke_open_base(
    kdf_id: u16,
    aead_id: u16,
    enc: &[u8; 32],
    sk_r: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    ciphertext_with_tag: &[u8],
) -> Result<Vec<u8>> {
    let shared_secret = dhkem_x25519_decap(enc, sk_r)?;
    let mut ctx = HpkeAeadContext::key_schedule_base(kdf_id, aead_id, &shared_secret, info)?;
    ctx.open(aad, ciphertext_with_tag)
}

/// Single-shot RFC 9180 `SealBase(pkR, info, aad, pt)` returning `(enc_32, ciphertext_with_tag)`.
pub fn hpke_seal_base(
    kdf_id: u16,
    aead_id: u16,
    pk_r: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; 32], Vec<u8>)> {
    let (enc, shared_secret) = dhkem_x25519_encap(pk_r)?;
    let mut ctx = HpkeAeadContext::key_schedule_base(kdf_id, aead_id, &shared_secret, info)?;
    let ct = ctx.seal(aad, plaintext)?;
    Ok((enc, ct))
}
