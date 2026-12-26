use anyhow::{Result, anyhow, bail};
use ed25519_dalek::SigningKey;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha512;
use soga_crypto::aead::{AeadCipher, AeadCipherKind};
use soga_crypto::kex::reality_derive_auth_key;

/// 16-byte plaintext authenticated inside the 32-byte TLS `ClientHello.legacy_session_id`:
/// `[version: 3B][pad: 1B][timestamp_unix_secs: u32 BE][short_id: 8B]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RealitySessionPayload {
    pub version: [u8; 3],
    pub timestamp: u32,
    pub short_id: [u8; 8],
}

impl RealitySessionPayload {
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..3].copy_from_slice(&self.version);
        out[3] = 0x00;
        out[4..8].copy_from_slice(&self.timestamp.to_be_bytes());
        out[8..16].copy_from_slice(&self.short_id);
        out
    }

    pub fn from_bytes(b: &[u8; 16]) -> Self {
        let version = [b[0], b[1], b[2]];
        let timestamp = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
        let mut short_id = [0u8; 8];
        short_id.copy_from_slice(&b[8..16]);
        Self {
            version,
            timestamp,
            short_id,
        }
    }
}

/// Derives the 32-byte REALITY `AuthKey` via X25519 ECDH + `HKDF-SHA256(salt = client_random[0..20], info = b"REALITY")`.
#[inline]
pub fn derive_reality_auth_key(
    local_x25519_secret: &[u8; 32],
    peer_x25519_public: &[u8; 32],
    client_random: &[u8; 32],
) -> Result<[u8; 32]> {
    reality_derive_auth_key(local_x25519_secret, peer_x25519_public, &client_random[0..20])
}

/// Encrypts a 16-byte [`RealitySessionPayload`] into the 32-byte `ClientHello.legacy_session_id`
/// using `AES-256-GCM(key = auth_key, nonce = client_random[20..32], aad = zeroed_sid_ch_handshake)`.
pub fn encrypt_reality_session_id(
    auth_key: &[u8; 32],
    client_random: &[u8; 32],
    aad_zeroed_ch_hs: &[u8],
    payload: &RealitySessionPayload,
) -> Result<[u8; 32]> {
    let cipher = AeadCipher::new(AeadCipherKind::Aes256Gcm, auth_key)?;
    let mut buf = payload.to_bytes();
    let tag = cipher.seal_in_place(&client_random[20..32], aad_zeroed_ch_hs, &mut buf)?;
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&buf);
    out[16..].copy_from_slice(&tag);
    Ok(out)
}

/// Authenticates and decrypts a 32-byte `ClientHello.legacy_session_id`.
pub fn decrypt_reality_session_id(
    auth_key: &[u8; 32],
    client_random: &[u8; 32],
    aad_zeroed_ch_hs: &[u8],
    encrypted_session_id: &[u8; 32],
) -> Result<RealitySessionPayload> {
    let cipher = AeadCipher::new(AeadCipherKind::Aes256Gcm, auth_key)?;
    let mut work = *encrypted_session_id;
    let plain = cipher.open_in_place(&client_random[20..32], aad_zeroed_ch_hs, &mut work)?;
    let arr: [u8; 16] = plain
        .try_into()
        .map_err(|_| anyhow!("unexpected REALITY plaintext length"))?;
    Ok(RealitySessionPayload::from_bytes(&arr))
}

/// Computes `HMAC-SHA512(key = auth_key, data = temp_ed25519_pubkey)` (64 bytes),
/// placed into the X.509 `signatureValue` BIT STRING of the ephemeral REALITY server certificate.
pub fn compute_temp_cert_hmac(auth_key: &[u8; 32], temp_ed25519_pub: &[u8; 32]) -> [u8; 64] {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key).expect("HMAC accepts 32B key");
    mac.update(temp_ed25519_pub);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    out
}

/// Generates an ephemeral Ed25519 signing seed (`[u8; 32]`) and a valid X.509 v3 DER certificate
/// whose 64-byte outer `signatureValue` equals `HMAC-SHA512(auth_key, temp_ed25519_pub)`.
pub fn generate_reality_hmac_ed25519_cert(auth_key: &[u8; 32], sni: &str) -> ([u8; 32], Vec<u8>) {
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let pub_bytes = signing_key.verifying_key().to_bytes();
    let hmac_sig = compute_temp_cert_hmac(auth_key, &pub_bytes);

    let cert_der = build_ed25519_x509_der(&pub_bytes, &hmac_sig, sni);
    (seed, cert_der)
}

/// Verifies that `cert_der` is an authentic REALITY temporary Ed25519 certificate signed with
/// `HMAC-SHA512(auth_key, spki_ed25519_pub)`, returning the 32-byte
/// ephemeral Ed25519 public key used to verify TLS 1.3 `CertificateVerify`.
///
/// If the server fell back to a live mirror target (returning a real Let's Encrypt / DigiCert certificate),
/// verification fails immediately with `"tls handshake is not verified"`.
pub fn verify_reality_hmac_ed25519_cert(auth_key: &[u8; 32], cert_der: &[u8]) -> Result<[u8; 32]> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|_| anyhow!("tls handshake is not verified: invalid X.509 DER"))?;

    // Ed25519 OID = 1.3.101.112
    let spki_oid = cert.public_key().algorithm.algorithm.to_id_string();
    if spki_oid != "1.3.101.112" {
        bail!("tls handshake is not verified: server returned non-Ed25519 fallback certificate");
    }

    let pub_slice = cert.public_key().subject_public_key.data.as_ref();
    if pub_slice.len() != 32 {
        bail!("tls handshake is not verified: invalid Ed25519 SPKI length");
    }
    let mut ed_pub = [0u8; 32];
    ed_pub.copy_from_slice(pub_slice);

    let sig_slice = cert.signature_value.data.as_ref();
    if sig_slice.len() != 64 {
        bail!("tls handshake is not verified: invalid REALITY HMAC signature length");
    }

    let expected_hmac = compute_temp_cert_hmac(auth_key, &ed_pub);
    let mut diff = 0u8;
    for i in 0..64 {
        diff |= sig_slice[i] ^ expected_hmac[i];
    }
    if diff != 0 {
        bail!("tls handshake is not verified: REALITY certificate HMAC mismatch");
    }

    Ok(ed_pub)
}

/// Minimal DER ASN.1 helpers constructing a valid RFC 5280 + RFC 8410 Ed25519 X.509 v3 certificate.
fn der_encode_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + content.len());
    out.push(tag);
    der_encode_len(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

fn build_ed25519_x509_der(ed25519_pub: &[u8; 32], signature_64: &[u8; 64], sni: &str) -> Vec<u8> {
    // AlgorithmIdentifier for Ed25519 (OID 1.3.101.112 = `06 03 2B 65 70`, no NULL parameters per RFC 8410)
    let alg_ed25519 = der_tlv(0x30, &[0x06, 0x03, 0x2B, 0x65, 0x70]);

    // Version: v3 (`[0] EXPLICIT INTEGER 2` = `A0 03 02 01 02`)
    let version = vec![0xA0, 0x03, 0x02, 0x01, 0x02];

    // SerialNumber: random positive 16-byte integer
    let mut serial_raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut serial_raw);
    serial_raw[0] &= 0x7F;
    if serial_raw[0] == 0 {
        serial_raw[0] = 0x01;
    }
    let serial = der_tlv(0x02, &serial_raw);

    // Empty RDNSequence (`30 00`) for Issuer & Subject (standard compact Xray REALITY temporary cert layout)
    let empty_name = vec![0x30, 0x00];

    // Validity: UtcTime 240101000000Z.. GeneralizedTime 20991231235959Z
    let not_before = der_tlv(0x17, b"240101000000Z");
    let not_after = der_tlv(0x18, b"20991231235959Z");
    let mut validity_body = Vec::with_capacity(not_before.len() + not_after.len());
    validity_body.extend_from_slice(&not_before);
    validity_body.extend_from_slice(&not_after);
    let validity = der_tlv(0x30, &validity_body);

    // SubjectPublicKeyInfo: SEQUENCE { alg_ed25519, BIT STRING (0x00 || ed25519_pub) }
    let mut spki_bitstr_payload = Vec::with_capacity(33);
    spki_bitstr_payload.push(0x00); // 0 unused bits
    spki_bitstr_payload.extend_from_slice(ed25519_pub);
    let spki_bitstr = der_tlv(0x03, &spki_bitstr_payload);
    let mut spki_body = Vec::with_capacity(alg_ed25519.len() + spki_bitstr.len());
    spki_body.extend_from_slice(&alg_ed25519);
    spki_body.extend_from_slice(&spki_bitstr);
    let spki = der_tlv(0x30, &spki_body);

    // Optional SAN extension (`2.5.29.17` = `55 1D 11`) if `sni` is non-empty
    let extensions = if !sni.is_empty() {
        let dns_name = der_tlv(0x82, sni.as_bytes()); // [2] dNSName
        let general_names = der_tlv(0x30, &dns_name);
        let extn_value = der_tlv(0x04, &general_names);
        let mut san_ext_body = vec![0x06, 0x03, 0x55, 0x1D, 0x11];
        san_ext_body.extend_from_slice(&extn_value);
        let san_ext = der_tlv(0x30, &san_ext_body);
        let ext_seq = der_tlv(0x30, &san_ext);
        der_tlv(0xA3, &ext_seq)
    } else {
        Vec::new()
    };

    let mut tbs_body = Vec::with_capacity(256);
    tbs_body.extend_from_slice(&version);
    tbs_body.extend_from_slice(&serial);
    tbs_body.extend_from_slice(&alg_ed25519);
    tbs_body.extend_from_slice(&empty_name);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&empty_name);
    tbs_body.extend_from_slice(&spki);
    tbs_body.extend_from_slice(&extensions);
    let tbs_cert = der_tlv(0x30, &tbs_body);

    let mut sig_bitstr_payload = Vec::with_capacity(65);
    sig_bitstr_payload.push(0x00);
    sig_bitstr_payload.extend_from_slice(signature_64);
    let sig_bitstr = der_tlv(0x03, &sig_bitstr_payload);

    let mut cert_body =
        Vec::with_capacity(tbs_cert.len() + alg_ed25519.len() + sig_bitstr.len());
    cert_body.extend_from_slice(&tbs_cert);
    cert_body.extend_from_slice(&alg_ed25519);
    cert_body.extend_from_slice(&sig_bitstr);
    der_tlv(0x30, &cert_body)
}
