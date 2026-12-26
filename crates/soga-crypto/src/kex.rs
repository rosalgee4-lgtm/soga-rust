use std::fmt;

use anyhow::{Result, anyhow, bail};
use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, Verifier, VerifyingKey};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768};
use rand::rngs::OsRng;
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::aead::hkdf_sha256;

/// FIPS 203 ML-KEM-768 prime modulus $q = 3329$.
const ML_KEM_Q: u16 = 3329;

/// ML-KEM-768 encapsulation (public) key byte length.
pub const EK_LEN: usize = 1184;

/// ML-KEM-768 decapsulation (private) key byte length.
pub const DK_LEN: usize = 2400;

/// ML-KEM-768 ciphertext byte length.
pub const CT_LEN: usize = 1088;

/// X25519 key / shared secret byte length.
pub const X25519_LEN: usize = 32;

/// Hybrid `ML-KEM-768 + X25519` public key length: `1184B ek || 32B x25519_pk`.
pub const HYBRID_PUBKEY_LEN: usize = EK_LEN + X25519_LEN;

/// Hybrid `ML-KEM-768 + X25519` ciphertext / key-share length: `1088B ct || 32B eph_pk`.
pub const HYBRID_CIPHERTEXT_LEN: usize = CT_LEN + X25519_LEN;

/// Hybrid `ML-KEM-768 + X25519` shared secret length: `32B ss_pq || 32B ss_ecdh`.
pub const HYBRID_SHARED_SECRET_LEN: usize = 64;

type MlKem768Dk = <MlKem768 as KemCore>::DecapsulationKey;
type MlKem768Ek = <MlKem768 as KemCore>::EncapsulationKey;

/// Constant-time non-zero check over a 32-byte array.
#[inline]
fn is_non_zero_32(bytes: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc != 0
}

/// FIPS 203 Section 7.2 encapsulation key modulus check:
/// verifies that all 768 12-bit polynomial coefficients in `ek[..1152]` satisfy $c < 3329$.
pub fn validate_mlkem768_encapsulation_key(ek_bytes: &[u8; EK_LEN]) -> Result<()> {
    for chunk in ek_bytes[..1152].chunks_exact(3) {
        let b0 = u16::from(chunk[0]);
        let b1 = u16::from(chunk[1]);
        let b2 = u16::from(chunk[2]);
        let c0 = b0 | ((b1 & 0x0F) << 8);
        let c1 = (b1 >> 4) | (b2 << 4);
        if c0 >= ML_KEM_Q || c1 >= ML_KEM_Q {
            bail!("invalid ml-kem public key");
        }
    }
    Ok(())
}

/// Computes the 32-byte X25519 public key from a 32-byte private scalar.
#[inline]
pub fn x25519_public_key(secret: &[u8; X25519_LEN]) -> [u8; X25519_LEN] {
    let sk = X25519StaticSecret::from(*secret);
    X25519PublicKey::from(&sk).to_bytes()
}

/// Executes X25519 Diffie-Hellman and rejects all-zero shared secrets produced by low-order points ( +).
pub fn x25519_diffie_hellman(
    secret: &[u8; X25519_LEN],
    peer_public: &[u8; X25519_LEN],
) -> Result<[u8; X25519_LEN]> {
    let point = MontgomeryPoint(*peer_public);
    let sk = X25519StaticSecret::from(*secret);
    let pk = X25519PublicKey::from(point.to_bytes());
    let shared = sk.diffie_hellman(&pk).to_bytes();
    if !is_non_zero_32(&shared) {
        bail!("invalid x25519 public key");
    }
    Ok(shared)
}

/// Ed25519 signature helper wrapping `ed25519-dalek` for certificate/token authentication.
pub fn ed25519_sign(secret_seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    let signing_key = SigningKey::from_bytes(secret_seed);
    signing_key.sign(message).to_bytes()
}

/// Ed25519 verification helper wrapping `ed25519-dalek`.
pub fn ed25519_verify(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<()> {
    let verifying_key = VerifyingKey::from_bytes(public_key)
        .map_err(|_| anyhow!("invalid ed25519 public key"))?;
    let sig = Ed25519Signature::from_bytes(signature);
    verifying_key
        .verify(message, &sig)
        .map_err(|_| anyhow!("ed25519 signature verification failed"))
}

/// Deterministic 64-byte `(d || z)` seed adapter feeding exact FIPS 203 `ML-KEM.KeyGen_internal(d, z)`
/// into `MlKem768::generate` (`ml-kem 0.2` reads two 32-byte arrays `d` and `z` sequentially via `fill_bytes`).
struct DeterministicMlKemSeedRng {
    seed: [u8; 64],
    offset: usize,
}

impl DeterministicMlKemSeedRng {
    #[inline]
    const fn new(seed: [u8; 64]) -> Self {
        Self { seed, offset: 0 }
    }
}

impl RngCore for DeterministicMlKemSeedRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let end = self
            .offset
            .checked_add(dest.len())
            .expect("deterministic ML-KEM seed cursor overflow");
        assert!(
            end <= self.seed.len(),
            "MlKem768::generate requested more than 64 bytes of (d, z) seed"
        );
        dest.copy_from_slice(&self.seed[self.offset..end]);
        self.offset = end;
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for DeterministicMlKemSeedRng {}

/// Derives the 32-byte REALITY authentication key via X25519 ECDH + HKDF-SHA256 (`info = b"REALITY"`).
pub fn reality_derive_auth_key(
    secret: &[u8; X25519_LEN],
    peer_public: &[u8; X25519_LEN],
    salt: &[u8],
) -> Result<[u8; 32]> {
    let shared = x25519_diffie_hellman(secret, peer_public)?;
    let mut out = [0u8; 32];
    hkdf_sha256(&shared, salt, b"REALITY", &mut out);
    Ok(out)
}

/// Classical X25519 key pair wrapper.
#[derive(Clone)]
pub struct X25519KeyPair {
    secret: [u8; X25519_LEN],
    public: [u8; X25519_LEN],
}

impl fmt::Debug for X25519KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X25519KeyPair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl X25519KeyPair {
    /// Generates a fresh random X25519 key pair using `OsRng`.
    pub fn generate() -> Self {
        let sk = X25519StaticSecret::random_from_rng(OsRng);
        let pk = X25519PublicKey::from(&sk);
        Self {
            secret: sk.to_bytes(),
            public: pk.to_bytes(),
        }
    }

    /// Constructs an `X25519KeyPair` deterministically from a 32-byte secret key.
    pub fn from_secret_bytes(secret: [u8; X25519_LEN]) -> Self {
        let sk = X25519StaticSecret::from(secret);
        let pk = X25519PublicKey::from(&sk);
        Self {
            secret: sk.to_bytes(),
            public: pk.to_bytes(),
        }
    }

    #[inline]
    pub const fn secret_bytes(&self) -> &[u8; X25519_LEN] {
        &self.secret
    }

    #[inline]
    pub const fn public_bytes(&self) -> [u8; X25519_LEN] {
        self.public
    }

    #[inline]
    pub fn diffie_hellman(&self, peer_public: &[u8; X25519_LEN]) -> Result<[u8; X25519_LEN]> {
        x25519_diffie_hellman(&self.secret, peer_public)
    }
}

/// Namespace / helper marker for Post-Quantum Hybrid `ML-KEM-768 + X25519` key exchange (`0x11EC`).
pub struct MlKem768X25519;

impl MlKem768X25519 {
    pub const EK_LEN: usize = EK_LEN;
    pub const DK_LEN: usize = DK_LEN;
    pub const CT_LEN: usize = CT_LEN;
    pub const X25519_LEN: usize = X25519_LEN;
    pub const HYBRID_PUBKEY_LEN: usize = HYBRID_PUBKEY_LEN;
    pub const HYBRID_CIPHERTEXT_LEN: usize = HYBRID_CIPHERTEXT_LEN;
    pub const HYBRID_SHARED_SECRET_LEN: usize = HYBRID_SHARED_SECRET_LEN;

    #[inline]
    pub fn generate() -> HybridKeyPair {
        HybridKeyPair::generate()
    }

    #[inline]
    pub fn from_seed_64(seed: &[u8; 64]) -> HybridKeyPair {
        HybridKeyPair::from_seed_64(seed)
    }

    #[inline]
    pub fn encapsulate(
        peer_pubkey: &[u8; HYBRID_PUBKEY_LEN],
    ) -> Result<([u8; HYBRID_CIPHERTEXT_LEN], [u8; HYBRID_SHARED_SECRET_LEN])> {
        encapsulate_hybrid(peer_pubkey)
    }
}

/// Server/ephemeral Post-Quantum Hybrid `ML-KEM-768 + X25519` key pair.
#[derive(Clone)]
pub struct HybridKeyPair {
    x25519_secret: [u8; X25519_LEN],
    x25519_public: [u8; X25519_LEN],
    dk: MlKem768Dk,
    ek: MlKem768Ek,
}

impl fmt::Debug for HybridKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKeyPair")
            .field("x25519_public", &self.x25519_public)
            .finish_non_exhaustive()
    }
}

impl HybridKeyPair {
    /// Generates a fresh random hybrid `ML-KEM-768 + X25519` key pair.
    pub fn generate() -> Self {
        let mut rng = OsRng;
        let (dk, ek) = MlKem768::generate(&mut rng);
        let x25519 = X25519KeyPair::generate();
        Self {
            x25519_secret: *x25519.secret_bytes(),
            x25519_public: x25519.public_bytes(),
            dk,
            ek,
        }
    }

    /// Deterministically generates a hybrid key pair from a 64-byte ML-KEM `(d, z)` seed
    /// and an explicit 32-byte X25519 private scalar.
    pub fn from_seeds(mlkem_seed_64: &[u8; 64], x25519_secret: &[u8; X25519_LEN]) -> Self {
        let mut seed_rng = DeterministicMlKemSeedRng::new(*mlkem_seed_64);
        let (dk, ek) = MlKem768::generate(&mut seed_rng);
        debug_assert_eq!(seed_rng.offset, 64);
        let x25519 = X25519KeyPair::from_secret_bytes(*x25519_secret);
        Self {
            x25519_secret: *x25519.secret_bytes(),
            x25519_public: x25519.public_bytes(),
            dk,
            ek,
        }
    }

    /// Deterministically generates a hybrid key pair from a 96-byte combined seed (`d || z || x25519_sk`).
    pub fn from_seed_96(seed: &[u8; 96]) -> Self {
        let mut mlkem_seed = [0u8; 64];
        mlkem_seed.copy_from_slice(&seed[..64]);
        let mut x25519_sk = [0u8; 32];
        x25519_sk.copy_from_slice(&seed[64..96]);
        Self::from_seeds(&mlkem_seed, &x25519_sk)
    }

    /// Deterministically generates a hybrid key pair from a 64-byte seed:
    /// uses `(seed[..32], seed[32..64])` as ML-KEM-768 `(d, z)` and derives the X25519 scalar via SHA-256.
    pub fn from_seed_64(seed: &[u8; 64]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"soga-hybrid-x25519-v1");
        hasher.update(seed);
        let digest = hasher.finalize();
        let mut x25519_sk = [0u8; 32];
        x25519_sk.copy_from_slice(&digest);
        Self::from_seeds(seed, &x25519_sk)
    }

    /// Flexible constructor accepting a 64-byte seed, 96-byte `(d || z || x25519_sk)` seed,
    /// or 2432-byte encoded `(dk_2400 || x25519_sk_32)` representation.
    pub fn from_seed_or_bytes(bytes: &[u8]) -> Result<Self> {
        match bytes.len() {
            64 => {
                let mut seed = [0u8; 64];
                seed.copy_from_slice(bytes);
                Ok(Self::from_seed_64(&seed))
            }
            96 => {
                let mut seed = [0u8; 96];
                seed.copy_from_slice(bytes);
                Ok(Self::from_seed_96(&seed))
            }
            len if len == DK_LEN + X25519_LEN => {
                let encoded_dk = Encoded::<MlKem768Dk>::try_from(&bytes[..DK_LEN])
                    .map_err(|_| anyhow!("invalid ml-kem decapsulation key length"))?;
                let dk = MlKem768Dk::from_bytes(&encoded_dk);
                let ek = dk.encapsulation_key().clone();
                let mut x25519_sk = [0u8; X25519_LEN];
                x25519_sk.copy_from_slice(&bytes[DK_LEN..]);
                let x25519 = X25519KeyPair::from_secret_bytes(x25519_sk);
                Ok(Self {
                    x25519_secret: *x25519.secret_bytes(),
                    x25519_public: x25519.public_bytes(),
                    dk,
                    ek,
                })
            }
            other => bail!(
                "invalid hybrid key material length: expected 64, 96, or {}, got {}",
                DK_LEN + X25519_LEN,
                other
            ),
        }
    }

    /// Encodes the 1216-byte wire public key: `1184B ek || 32B x25519_pk`.
    pub fn public_key_bytes(&self) -> [u8; HYBRID_PUBKEY_LEN] {
        let mut out = [0u8; HYBRID_PUBKEY_LEN];
        let ek_encoded = self.ek.as_bytes();
        out[..EK_LEN].copy_from_slice(ek_encoded.as_slice());
        out[EK_LEN..].copy_from_slice(&self.x25519_public);
        out
    }

    /// Encodes the 1184-byte ML-KEM-768 encapsulation key alone.
    pub fn mlkem_public_key_bytes(&self) -> [u8; EK_LEN] {
        let mut out = [0u8; EK_LEN];
        out.copy_from_slice(self.ek.as_bytes().as_slice());
        out
    }

    /// Returns the 32-byte X25519 public key component.
    #[inline]
    pub const fn x25519_public_key_bytes(&self) -> [u8; X25519_LEN] {
        self.x25519_public
    }

    /// Encodes the 2432-byte private key representation (`2400B dk || 32B x25519_sk`).
    pub fn private_key_bytes(&self) -> [u8; DK_LEN + X25519_LEN] {
        let mut out = [0u8; DK_LEN + X25519_LEN];
        out[..DK_LEN].copy_from_slice(self.dk.as_bytes().as_slice());
        out[DK_LEN..].copy_from_slice(&self.x25519_secret);
        out
    }

    /// Decapsulates a 1120-byte client hybrid ciphertext (`1088B ct || 32B eph_pk`)
    /// into a 64-byte hybrid shared secret (`32B ss_pq || 32B ss_ecdh`).
    pub fn decapsulate(
        &self,
        ciphertext: &[u8; HYBRID_CIPHERTEXT_LEN],
    ) -> Result<[u8; HYBRID_SHARED_SECRET_LEN]> {
        let ct_pq = ml_kem::Ciphertext::<MlKem768>::try_from(&ciphertext[..CT_LEN])
            .map_err(|_| anyhow!("invalid ml-kem ciphertext length"))?;
        let ss_pq = self
            .dk
            .decapsulate(&ct_pq)
            .map_err(|_| anyhow!("ml-kem decapsulation failed"))?;

        let mut peer_eph_pk = [0u8; X25519_LEN];
        peer_eph_pk.copy_from_slice(&ciphertext[CT_LEN..]);
        let ss_ecdh = x25519_diffie_hellman(&self.x25519_secret, &peer_eph_pk)?;

        let mut shared = [0u8; HYBRID_SHARED_SECRET_LEN];
        shared[..32].copy_from_slice(ss_pq.as_slice());
        shared[32..].copy_from_slice(&ss_ecdh);
        Ok(shared)
    }

    /// Slice convenience wrapper around [`Self::decapsulate`].
    pub fn decapsulate_slice(&self, ciphertext: &[u8]) -> Result<[u8; HYBRID_SHARED_SECRET_LEN]> {
        let ct: &[u8; HYBRID_CIPHERTEXT_LEN] = ciphertext
            .try_into()
            .map_err(|_| anyhow!("invalid hybrid ciphertext length: {}", ciphertext.len()))?;
        self.decapsulate(ct)
    }
}

/// Standalone ML-KEM-768 encapsulation with strict FIPS 203 encapsulation-key modulus validation.
pub fn encapsulate_mlkem768(ek_bytes: &[u8; EK_LEN]) -> Result<([u8; CT_LEN], [u8; 32])> {
    validate_mlkem768_encapsulation_key(ek_bytes)?;
    let encoded_ek = Encoded::<MlKem768Ek>::try_from(&ek_bytes[..])
        .map_err(|_| anyhow!("invalid ml-kem public key"))?;
    let ek = MlKem768Ek::from_bytes(&encoded_ek);
    if ek.as_bytes().as_slice() != &ek_bytes[..] {
        bail!("invalid ml-kem public key");
    }

    let mut rng = OsRng;
    let (ct, ss) = ek
        .encapsulate(&mut rng)
        .map_err(|_| anyhow!("ml-kem encapsulation failed"))?;

    let mut ct_out = [0u8; CT_LEN];
    ct_out.copy_from_slice(ct.as_slice());
    let mut ss_out = [0u8; 32];
    ss_out.copy_from_slice(ss.as_slice());
    Ok((ct_out, ss_out))
}

/// Client hybrid encapsulation:
/// validates the 1184-byte ML-KEM-768 encapsulation key modulus and 32-byte X25519 peer public key,
/// returning `(1120B ct_pq || eph_pk, 64B ss_pq || ss_ecdh)`.
pub fn encapsulate_hybrid(
    peer_pubkey: &[u8; HYBRID_PUBKEY_LEN],
) -> Result<([u8; HYBRID_CIPHERTEXT_LEN], [u8; HYBRID_SHARED_SECRET_LEN])> {
    let mut ek_bytes = [0u8; EK_LEN];
    ek_bytes.copy_from_slice(&peer_pubkey[..EK_LEN]);
    let (ct_pq, ss_pq) = encapsulate_mlkem768(&ek_bytes)?;

    let mut peer_x25519_pk = [0u8; X25519_LEN];
    peer_x25519_pk.copy_from_slice(&peer_pubkey[EK_LEN..]);

    let eph = X25519KeyPair::generate();
    let ss_ecdh = eph.diffie_hellman(&peer_x25519_pk)?;

    let mut ciphertext = [0u8; HYBRID_CIPHERTEXT_LEN];
    ciphertext[..CT_LEN].copy_from_slice(&ct_pq);
    ciphertext[CT_LEN..].copy_from_slice(&eph.public_bytes());

    let mut shared_secret = [0u8; HYBRID_SHARED_SECRET_LEN];
    shared_secret[..32].copy_from_slice(&ss_pq);
    shared_secret[32..].copy_from_slice(&ss_ecdh);

    Ok((ciphertext, shared_secret))
}

/// Slice convenience wrapper around [`encapsulate_hybrid`].
pub fn encapsulate_hybrid_slice(
    peer_pubkey: &[u8],
) -> Result<([u8; HYBRID_CIPHERTEXT_LEN], [u8; HYBRID_SHARED_SECRET_LEN])> {
    let pk: &[u8; HYBRID_PUBKEY_LEN] = peer_pubkey
        .try_into()
        .map_err(|_| anyhow!("invalid hybrid public key length: {}", peer_pubkey.len()))?;
    encapsulate_hybrid(pk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_x25519_roundtrip_and_low_order_point_rejection() {
        let alice = X25519KeyPair::generate();
        let bob = X25519KeyPair::generate();

        let ss_a = alice.diffie_hellman(&bob.public_bytes()).unwrap();
        let ss_b = bob.diffie_hellman(&alice.public_bytes()).unwrap();
        assert_eq!(ss_a, ss_b);
        assert_ne!(ss_a, [0u8; 32]);

        // Known small-order Curve25519 points that yield an all-zero shared secret
        let low_order_points: [[u8; 32]; 3] = [
            [0u8; 32],
            {
                let mut p = [0u8; 32];
                p[0] = 1;
                p
            },
            [
                0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
                0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
                0x5f, 0x49, 0xb8, 0x00,
            ],
        ];

        for bad_pk in &low_order_points {
            assert!(alice.diffie_hellman(bad_pk).is_err());
        }

        // Ed25519 sign & verify check
        let seed = [0x33u8; 32];
        let vk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let sig = ed25519_sign(&seed, b"soga-ed25519-test");
        ed25519_verify(&vk, b"soga-ed25519-test", &sig).unwrap();
        assert!(ed25519_verify(&vk, b"tampered", &sig).is_err());
    }

    #[test]
    fn test_hybrid_mlkem768_x25519_roundtrip_and_deterministic_seeds() {
        let server = HybridKeyPair::generate();
        let pubkey = server.public_key_bytes();
        assert_eq!(pubkey.len(), HYBRID_PUBKEY_LEN);

        let (ct, client_ss) = encapsulate_hybrid(&pubkey).unwrap();
        assert_eq!(ct.len(), HYBRID_CIPHERTEXT_LEN);
        assert_eq!(client_ss.len(), HYBRID_SHARED_SECRET_LEN);

        let server_ss = server.decapsulate(&ct).unwrap();
        assert_eq!(client_ss, server_ss);

        // Deterministic 64-byte seed reproduction + private_key_bytes roundtrip
        let seed64 = [0x5Au8; 64];
        let det_a = HybridKeyPair::from_seed_64(&seed64);
        let det_b = HybridKeyPair::from_seed_or_bytes(&seed64).unwrap();
        assert_eq!(det_a.public_key_bytes(), det_b.public_key_bytes());

        let priv_bytes = det_a.private_key_bytes();
        let det_c = HybridKeyPair::from_seed_or_bytes(&priv_bytes).unwrap();
        assert_eq!(det_a.public_key_bytes(), det_c.public_key_bytes());

        let (ct2, ss_cli2) = MlKem768X25519::encapsulate(&det_a.public_key_bytes()).unwrap();
        let ss_srv2 = det_c.decapsulate(&ct2).unwrap();
        assert_eq!(ss_cli2, ss_srv2);

        // Tampered ML-KEM ciphertext triggers Fujisaki-Okamoto implicit rejection (PQ half differs)
        let mut bad_ct = ct2;
        bad_ct[0] ^= 0xFF;
        let implicit_reject_ss = det_c.decapsulate(&bad_ct).unwrap();
        assert_ne!(&implicit_reject_ss[..32], &ss_cli2[..32]);
        assert_eq!(&implicit_reject_ss[32..], &ss_cli2[32..]);
    }

    #[test]
    fn test_hybrid_rejects_non_canonical_mlkem_modulus_and_low_order_x25519() {
        let server = HybridKeyPair::generate();

        // 1. Corrupt first 3 bytes of ML-KEM ek to set 12-bit coefficients = 0xFFF = 4095 >= 3329
        let mut bad_mlkem_pk = server.public_key_bytes();
        bad_mlkem_pk[0] = 0xFF;
        bad_mlkem_pk[1] = 0xFF;
        bad_mlkem_pk[2] = 0xFF;
        assert!(encapsulate_hybrid(&bad_mlkem_pk).is_err());

        // 2. Corrupt X25519 half of hybrid public key to all-zero low-order point
        let mut bad_x25519_pk = server.public_key_bytes();
        bad_x25519_pk[EK_LEN..].fill(0);
        assert!(encapsulate_hybrid(&bad_x25519_pk).is_err());

        // 3. Corrupt X25519 ephemeral key share in hybrid ciphertext to all-zero point
        let (mut ct, _) = encapsulate_hybrid(&server.public_key_bytes()).unwrap();
        ct[CT_LEN..].fill(0);
        assert!(server.decapsulate(&ct).is_err());
    }
}
