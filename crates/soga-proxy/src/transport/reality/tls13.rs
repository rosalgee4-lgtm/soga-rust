use anyhow::{Result, anyhow, bail};
use bytes::{BufMut, BytesMut};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384};
use soga_crypto::aead::{AEAD_TAG_LEN, AeadCipher, AeadCipherKind};
use soga_crypto::kex::{ed25519_sign, ed25519_verify};

pub const TLS13_AES_128_GCM_SHA256: u16 = 0x1301;
pub const TLS13_AES_256_GCM_SHA384: u16 = 0x1302;
pub const TLS13_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

/// Maps a TLS 1.3 cipher suite (`0x1301`, `0x1302`, or `0x1303`) to [`AeadCipherKind`].
pub fn tls13_cipher_kind(suite: u16) -> Result<AeadCipherKind> {
    match suite {
        TLS13_AES_128_GCM_SHA256 => Ok(AeadCipherKind::Aes128Gcm),
        TLS13_AES_256_GCM_SHA384 => Ok(AeadCipherKind::Aes256Gcm),
        TLS13_CHACHA20_POLY1305_SHA256 => Ok(AeadCipherKind::ChaCha20Poly1305),
        other => bail!("unsupported TLS 1.3 cipher suite 0x{other:04x}"),
    }
}

/// Returns the hash digest length (`32` for SHA-256 suites, `48` for `0x1302` SHA-384).
#[inline]
pub fn tls13_hash_len(suite: u16) -> Result<usize> {
    match suite {
        TLS13_AES_128_GCM_SHA256 | TLS13_CHACHA20_POLY1305_SHA256 => Ok(32),
        TLS13_AES_256_GCM_SHA384 => Ok(48),
        other => bail!("unsupported TLS 1.3 cipher suite 0x{other:04x}"),
    }
}

/// Computes the TLS 1.3 `Transcript-Hash` (`SHA-256` 32B or `SHA-384` 48B) for `suite`.
pub fn tls13_transcript_hash(suite: u16, data: &[u8]) -> Result<Vec<u8>> {
    match suite {
        TLS13_AES_128_GCM_SHA256 | TLS13_CHACHA20_POLY1305_SHA256 => {
            Ok(Sha256::digest(data).to_vec())
        }
        TLS13_AES_256_GCM_SHA384 => Ok(Sha384::digest(data).to_vec()),
        other => bail!("unsupported TLS 1.3 cipher suite 0x{other:04x}"),
    }
}

fn build_tls13_hkdf_label(label: &str, context: &[u8], out_len: usize) -> Vec<u8> {
    let full_label_len = 6 + label.len();
    let mut hkdf_label = Vec::with_capacity(4 + full_label_len + context.len());
    hkdf_label.extend_from_slice(&(out_len as u16).to_be_bytes());
    hkdf_label.push(full_label_len as u8);
    hkdf_label.extend_from_slice(b"tls13 ");
    hkdf_label.extend_from_slice(label.as_bytes());
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);
    hkdf_label
}

/// RFC 8446 §7.1 `HKDF-Expand-Label` supporting both SHA-256 (`0x1301`/`0x1303`) and SHA-384 (`0x1302`).
pub fn hkdf_expand_label_for_suite(
    suite: u16,
    secret: &[u8],
    label: &str,
    context: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let hkdf_label = build_tls13_hkdf_label(label, context, out.len());
    if suite == TLS13_AES_256_GCM_SHA384 {
        let hk = Hkdf::<Sha384>::from_prk(secret)
            .map_err(|_| anyhow!("invalid TLS 1.3 SHA-384 PRK"))?;
        hk.expand(&hkdf_label, out)
            .map_err(|_| anyhow!("TLS 1.3 HKDF-SHA384-Expand-Label failed"))
    } else {
        let _ = tls13_cipher_kind(suite)?;
        let hk = Hkdf::<Sha256>::from_prk(secret)
            .map_err(|_| anyhow!("invalid TLS 1.3 SHA-256 PRK"))?;
        hk.expand(&hkdf_label, out)
            .map_err(|_| anyhow!("TLS 1.3 HKDF-SHA256-Expand-Label failed"))
    }
}

/// RFC 8446 §7.1 `Derive-Secret(Secret, Label, MessagesHash)` for `suite` (`32B` or `48B`).
pub fn derive_secret_for_suite(
    suite: u16,
    secret: &[u8],
    label: &str,
    transcript_hash: &[u8],
) -> Result<Vec<u8>> {
    let mut out = vec![0u8; tls13_hash_len(suite)?];
    hkdf_expand_label_for_suite(suite, secret, label, transcript_hash, &mut out)?;
    Ok(out)
}

/// RFC 8446 §7.1 `HKDF-Expand-Label(Secret, Label, Context, Length)` using SHA-256.
pub fn hkdf_expand_label(
    secret: &[u8; 32],
    label: &str,
    context: &[u8],
    out: &mut [u8],
) -> Result<()> {
    hkdf_expand_label_for_suite(TLS13_AES_128_GCM_SHA256, secret, label, context, out)
}

/// RFC 8446 §7.1 `Derive-Secret(Secret, Label, MessagesHash)` using SHA-256.
pub fn derive_secret_with_hash(
    secret: &[u8; 32],
    label: &str,
    transcript_hash: &[u8; 32],
) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    hkdf_expand_label(secret, label, transcript_hash, &mut out)?;
    Ok(out)
}

#[inline]
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let d = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Stateful directional TLS 1.3 record AEAD cipher (`iv ^ seq_u64_be`, `AAD = [0x17, 0x03, 0x03, len_be]`).
pub struct Tls13RecordCipher {
    cipher: AeadCipher,
    iv: [u8; 12],
    seq: u64,
}

impl Tls13RecordCipher {
    pub fn from_traffic_secret(suite: u16, traffic_secret: &[u8]) -> Result<Self> {
        let kind = tls13_cipher_kind(suite)?;
        let mut key = vec![0u8; kind.key_len()];
        hkdf_expand_label_for_suite(suite, traffic_secret, "key", &[], &mut key)?;
        let mut iv = [0u8; 12];
        hkdf_expand_label_for_suite(suite, traffic_secret, "iv", &[], &mut iv)?;
        let cipher = AeadCipher::new(kind, &key)?;
        Ok(Self { cipher, iv, seq: 0 })
    }

    #[inline]
    fn current_nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        let seq_be = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_be[i];
        }
        nonce
    }

    /// Encrypts `inner_content` with `inner_content_type` (`0x16` Handshake, `0x17` ApplicationData, `0x15` Alert)
    /// into a complete TLS 1.3 outer `0x17 0x03 0x03` record appended to `out`.
    pub fn encrypt_record(
        &mut self,
        inner_content_type: u8,
        inner_content: &[u8],
        padding_zeros: usize,
        out: &mut BytesMut,
    ) -> Result<()> {
        let inner_len = inner_content.len() + 1 + padding_zeros;
        let wire_len = inner_len + AEAD_TAG_LEN;
        if wire_len > u16::MAX as usize {
            bail!("TLS 1.3 record does not fit in u16 length");
        }

        let aad: [u8; 5] = [
            0x17,
            0x03,
            0x03,
            ((wire_len >> 8) & 0xFF) as u8,
            (wire_len & 0xFF) as u8,
        ];

        out.reserve(5 + wire_len);
        out.put_slice(&aad);
        let ct_start = out.len();
        out.put_slice(inner_content);
        out.put_u8(inner_content_type);
        if padding_zeros > 0 {
            out.put_bytes(0, padding_zeros);
        }

        let nonce = self.current_nonce();
        let tag = self
            .cipher
            .seal_in_place(&nonce, &aad, &mut out[ct_start..ct_start + inner_len])?;
        out.put_slice(&tag);
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("TLS 1.3 record sequence overflow"))?;
        Ok(())
    }

    /// Decrypts a TLS 1.3 `0x17 0x03 0x03` record payload in-place inside `ciphertext_with_tag`,
    /// stripping trailing zero padding and returning `(inner_content_type, plaintext_len)` with zero heap allocation.
    pub fn decrypt_record_in_place(
        &mut self,
        record_header_5: &[u8; 5],
        ciphertext_with_tag: &mut [u8],
    ) -> Result<(u8, usize)> {
        let nonce = self.current_nonce();
        let plain = self
            .cipher
            .open_in_place(&nonce, record_header_5, ciphertext_with_tag)?;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("TLS 1.3 record sequence overflow"))?;

        // Strip trailing zero padding to locate the final non-zero `ContentType` byte (RFC 8446 §5.2).
        let type_pos = plain
            .iter()
            .rposition(|&b| b != 0)
            .ok_or_else(|| anyhow!("tls record without content type"))?;
        let inner_type = plain[type_pos];
        Ok((inner_type, type_pos))
    }

    /// Decrypts a TLS 1.3 `0x17 0x03 0x03` record payload (`record_header_5` + `ciphertext_with_tag`),
    /// stripping trailing zeros and returning `(inner_content_type, plaintext)`.
    pub fn decrypt_record(
        &mut self,
        record_header_5: &[u8; 5],
        ciphertext_with_tag: &mut [u8],
    ) -> Result<(u8, Vec<u8>)> {
        let (inner_type, plain_len) =
            self.decrypt_record_in_place(record_header_5, ciphertext_with_tag)?;
        Ok((inner_type, ciphertext_with_tag[..plain_len].to_vec()))
    }
}

/// Complete RFC 8446 TLS 1.3 Handshake & Application Key Schedule supporting
/// `0x1301` (`TLS_AES_128_GCM_SHA256`), `0x1302` (`TLS_AES_256_GCM_SHA384`), and
/// `0x1303` (`TLS_CHACHA20_POLY1305_SHA256`).
pub struct Tls13HandshakeSchedule {
    pub suite: u16,
    handshake_secret: Vec<u8>,
    pub client_hs_traffic: Vec<u8>,
    pub server_hs_traffic: Vec<u8>,
}

impl Tls13HandshakeSchedule {
    /// Initializes the TLS 1.3 Handshake Secret from `shared_secret` (`32B` X25519, `32B`/`48B` ECDHE,
    /// or `64B` X25519MLKEM768) and `transcript_ch_sh = ClientHello_hs || ServerHello_hs`.
    pub fn new(suite: u16, shared_secret: &[u8], transcript_ch_sh: &[u8]) -> Result<Self> {
        let _ = tls13_cipher_kind(suite)?;
        if suite == TLS13_AES_256_GCM_SHA384 {
            let zero_48 = [0u8; 48];
            let empty_hash = Sha384::digest([]);
            let (early_prk, _) = Hkdf::<Sha384>::extract(Some(&zero_48), &zero_48);
            let derived_early =
                derive_secret_for_suite(suite, &early_prk, "derived", &empty_hash)?;
            let (hs_prk, _) = Hkdf::<Sha384>::extract(Some(&derived_early), shared_secret);
            let handshake_secret = hs_prk.to_vec();

            let ch_sh_hash = Sha384::digest(transcript_ch_sh);
            let client_hs_traffic =
                derive_secret_for_suite(suite, &handshake_secret, "c hs traffic", &ch_sh_hash)?;
            let server_hs_traffic =
                derive_secret_for_suite(suite, &handshake_secret, "s hs traffic", &ch_sh_hash)?;

            Ok(Self {
                suite,
                handshake_secret,
                client_hs_traffic,
                server_hs_traffic,
            })
        } else {
            let zero_32 = [0u8; 32];
            let empty_hash = sha256_digest(&[]);

            let (early_prk, _) = Hkdf::<Sha256>::extract(Some(&zero_32), &zero_32);
            let mut early_secret = [0u8; 32];
            early_secret.copy_from_slice(&early_prk);

            let derived_early = derive_secret_with_hash(&early_secret, "derived", &empty_hash)?;
            let (hs_prk, _) = Hkdf::<Sha256>::extract(Some(&derived_early), shared_secret);
            let handshake_secret = hs_prk.to_vec();

            let ch_sh_hash = sha256_digest(transcript_ch_sh);
            let client_hs_traffic =
                derive_secret_for_suite(suite, &handshake_secret, "c hs traffic", &ch_sh_hash)?;
            let server_hs_traffic =
                derive_secret_for_suite(suite, &handshake_secret, "s hs traffic", &ch_sh_hash)?;

            Ok(Self {
                suite,
                handshake_secret,
                client_hs_traffic,
                server_hs_traffic,
            })
        }
    }

    /// Computes RFC 8446 §4.4.4 `Finished.verify_data` (`32B` for SHA-256 suites, `48B` for `0x1302` SHA-384).
    pub fn compute_finished_verify_data_for_suite(
        suite: u16,
        base_traffic_secret: &[u8],
        transcript_hash: &[u8],
    ) -> Result<Vec<u8>> {
        let hlen = tls13_hash_len(suite)?;
        let mut finished_key = vec![0u8; hlen];
        hkdf_expand_label_for_suite(suite, base_traffic_secret, "finished", &[], &mut finished_key)?;

        if suite == TLS13_AES_256_GCM_SHA384 {
            let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(&finished_key)
                .map_err(|_| anyhow!("invalid HMAC-SHA384 finished key"))?;
            mac.update(transcript_hash);
            Ok(mac.finalize().into_bytes().to_vec())
        } else {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&finished_key)
                .map_err(|_| anyhow!("invalid HMAC-SHA256 finished key"))?;
            mac.update(transcript_hash);
            Ok(mac.finalize().into_bytes().to_vec())
        }
    }

    /// Computes RFC 8446 §4.4.4 `Finished.verify_data` (`32B`) for SHA-256 suites.
    pub fn compute_finished_verify_data(
        base_traffic_secret: &[u8; 32],
        transcript_hash: &[u8; 32],
    ) -> Result<[u8; 32]> {
        let v = Self::compute_finished_verify_data_for_suite(
            TLS13_AES_128_GCM_SHA256,
            base_traffic_secret,
            transcript_hash,
        )?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        Ok(out)
    }

    /// Derives `(client_app_cipher, server_app_cipher)` using the transcript hash up through Server `Finished`!
    pub fn derive_application_ciphers(
        &self,
        transcript_through_server_finished_hash: &[u8],
    ) -> Result<(Tls13RecordCipher, Tls13RecordCipher)> {
        let master_secret: Vec<u8> = if self.suite == TLS13_AES_256_GCM_SHA384 {
            let empty_hash = Sha384::digest([]);
            let zero_48 = [0u8; 48];
            let derived_hs =
                derive_secret_for_suite(self.suite, &self.handshake_secret, "derived", &empty_hash)?;
            let (master_prk, _) = Hkdf::<Sha384>::extract(Some(&derived_hs), &zero_48);
            master_prk.to_vec()
        } else {
            let empty_hash = sha256_digest(&[]);
            let zero_32 = [0u8; 32];
            let derived_hs =
                derive_secret_for_suite(self.suite, &self.handshake_secret, "derived", &empty_hash)?;
            let (master_prk, _) = Hkdf::<Sha256>::extract(Some(&derived_hs), &zero_32);
            master_prk.to_vec()
        };

        let c_ap = derive_secret_for_suite(
            self.suite,
            &master_secret,
            "c ap traffic",
            transcript_through_server_finished_hash,
        )?;
        let s_ap = derive_secret_for_suite(
            self.suite,
            &master_secret,
            "s ap traffic",
            transcript_through_server_finished_hash,
        )?;

        Ok((
            Tls13RecordCipher::from_traffic_secret(self.suite, &c_ap)?,
            Tls13RecordCipher::from_traffic_secret(self.suite, &s_ap)?,
        ))
    }
}

/// Builds a TLS 1.3 `ServerHello` handshake message (`0x02`, without 5-byte outer record header).
pub fn build_tls13_server_hello_hs(
    server_random: &[u8; 32],
    echoed_session_id: &[u8],
    cipher_suite: u16,
    selected_group: u16,
    server_keyshare: &[u8],
) -> Vec<u8> {
    let mut exts = BytesMut::with_capacity(16 + server_keyshare.len());
    // supported_versions (0x002B -> 0x0304)
    exts.put_u16(0x002B);
    exts.put_u16(2);
    exts.put_u16(0x0304);
    // key_share (0x0033)
    exts.put_u16(0x0033);
    exts.put_u16((4 + server_keyshare.len()) as u16);
    exts.put_u16(selected_group);
    exts.put_u16(server_keyshare.len() as u16);
    exts.put_slice(server_keyshare);

    let body_len = 2 + 32 + 1 + echoed_session_id.len() + 2 + 1 + 2 + exts.len();
    let mut hs = BytesMut::with_capacity(4 + body_len);
    hs.put_u8(0x02);
    hs.put_u8(((body_len >> 16) & 0xFF) as u8);
    hs.put_u16((body_len & 0xFFFF) as u16);
    hs.put_u16(0x0303);
    hs.put_slice(server_random);
    hs.put_u8(echoed_session_id.len() as u8);
    hs.put_slice(echoed_session_id);
    hs.put_u16(cipher_suite);
    hs.put_u8(0x00);
    hs.put_u16(exts.len() as u16);
    hs.put_slice(&exts);
    hs.to_vec()
}

/// Builds TLS 1.3 `EncryptedExtensions` (`0x08`) with optional negotiated ALPN protocol.
pub fn build_encrypted_extensions_hs(alpn: Option<&str>) -> Vec<u8> {
    let mut exts = BytesMut::new();
    if let Some(proto) = alpn
        && !proto.is_empty()
    {
        let pb = proto.as_bytes();
        let list_len = 1 + pb.len();
        exts.put_u16(0x0010);
        exts.put_u16((2 + list_len) as u16);
        exts.put_u16(list_len as u16);
        exts.put_u8(pb.len() as u8);
        exts.put_slice(pb);
    }
    let body_len = 2 + exts.len();
    let mut hs = Vec::with_capacity(4 + body_len);
    hs.push(0x08);
    hs.push(((body_len >> 16) & 0xFF) as u8);
    hs.extend_from_slice(&((body_len & 0xFFFF) as u16).to_be_bytes());
    hs.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    hs.extend_from_slice(&exts);
    hs
}

/// Builds TLS 1.3 `Certificate` (`0x0B`) wrapping one or more X.509 DER certificates in chain order.
pub fn build_certificate_chain_hs<C: AsRef<[u8]>>(cert_chain: &[C]) -> Vec<u8> {
    let list_len: usize = cert_chain
        .iter()
        .map(|c| 3 + c.as_ref().len() + 2)
        .sum();
    let body_len = 1 + 3 + list_len;
    let mut hs = Vec::with_capacity(4 + body_len);
    hs.push(0x0B);
    hs.push(((body_len >> 16) & 0xFF) as u8);
    hs.extend_from_slice(&((body_len & 0xFFFF) as u16).to_be_bytes());
    hs.push(0x00); // empty certificate_request_context
    hs.push(((list_len >> 16) & 0xFF) as u8);
    hs.extend_from_slice(&((list_len & 0xFFFF) as u16).to_be_bytes());
    for cert in cert_chain {
        let der = cert.as_ref();
        hs.push(((der.len() >> 16) & 0xFF) as u8);
        hs.extend_from_slice(&((der.len() & 0xFFFF) as u16).to_be_bytes());
        hs.extend_from_slice(der);
        hs.extend_from_slice(&0u16.to_be_bytes()); // empty CertificateEntry extensions
    }
    hs
}

/// Builds TLS 1.3 `Certificate` (`0x0B`) wrapping a single leaf DER certificate.
pub fn build_certificate_hs(cert_der: &[u8]) -> Vec<u8> {
    build_certificate_chain_hs(&[cert_der])
}

const SERVER_CERT_VERIFY_CTX: &[u8] = b"TLS 1.3, server CertificateVerify\0";

/// Constructs the RFC 8446 §4.4.3 message signed by server `CertificateVerify`:
/// `64 * 0x20 || "TLS 1.3, server CertificateVerify\0" || Transcript-Hash(Handshake Context, Certificate)`.
pub fn build_server_cert_verify_input(transcript_hash: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(64 + SERVER_CERT_VERIFY_CTX.len() + transcript_hash.len());
    msg.resize(64, 0x20);
    msg.extend_from_slice(SERVER_CERT_VERIFY_CTX);
    msg.extend_from_slice(transcript_hash);
    msg
}

/// Builds TLS 1.3 `CertificateVerify` (`0x0F`) for any signature `scheme` (`0x0403`, `0x0503`, `0x0807`, `0x0804`...).
pub fn build_certificate_verify_with_scheme_hs(scheme: u16, signature: &[u8]) -> Vec<u8> {
    let body_len = 2 + 2 + signature.len();
    let mut hs = Vec::with_capacity(4 + body_len);
    hs.push(0x0F);
    hs.push(((body_len >> 16) & 0xFF) as u8);
    hs.extend_from_slice(&((body_len & 0xFFFF) as u16).to_be_bytes());
    hs.extend_from_slice(&scheme.to_be_bytes());
    hs.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    hs.extend_from_slice(signature);
    hs
}

/// Builds TLS 1.3 `CertificateVerify` (`0x0F`) signed with Ed25519 (`0x0807`).
pub fn build_server_certificate_verify_hs(
    ed25519_seed: &[u8; 32],
    transcript_hash: &[u8],
) -> Vec<u8> {
    let to_sign = build_server_cert_verify_input(transcript_hash);
    let sig = ed25519_sign(ed25519_seed, &to_sign);
    build_certificate_verify_with_scheme_hs(0x0807, &sig)
}

/// Verifies TLS 1.3 `CertificateVerify` (`0x0F`, `0x0807` Ed25519) against `ed25519_pub` and `transcript_hash`.
pub fn verify_server_certificate_verify_hs(
    cert_verify_body: &[u8],
    ed25519_pub: &[u8; 32],
    transcript_hash: &[u8],
) -> Result<()> {
    if cert_verify_body.len() != 68 {
        bail!("unexpected Ed25519 CertificateVerify body length");
    }
    let scheme = u16::from_be_bytes([cert_verify_body[0], cert_verify_body[1]]);
    let sig_len = u16::from_be_bytes([cert_verify_body[2], cert_verify_body[3]]) as usize;
    if scheme != 0x0807 || sig_len != 64 {
        bail!("unexpected REALITY CertificateVerify signature scheme 0x{scheme:04x}");
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&cert_verify_body[4..68]);
    let to_verify = build_server_cert_verify_input(transcript_hash);
    ed25519_verify(ed25519_pub, &to_verify, &sig)
}

/// Builds TLS 1.3 `Finished` (`0x14`) carrying `32B` (SHA-256) or `48B` (SHA-384) `verify_data`.
pub fn build_finished_hs(verify_data: &[u8]) -> Vec<u8> {
    let vlen = verify_data.len();
    let mut hs = Vec::with_capacity(4 + vlen);
    hs.push(0x14);
    hs.push(((vlen >> 16) & 0xFF) as u8);
    hs.extend_from_slice(&((vlen & 0xFFFF) as u16).to_be_bytes());
    hs.extend_from_slice(verify_data);
    hs
}
