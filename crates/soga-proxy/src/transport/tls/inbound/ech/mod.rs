pub mod confirm;
pub mod hpke;

use anyhow::{Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{BufMut, Bytes, BytesMut};
use hkdf::Hkdf;
use rand::RngCore;
use rustls::{NamedGroup, SignatureScheme};
use sha2::{Digest, Sha256, Sha384};
use soga_crypto::kex::{HYBRID_PUBKEY_LEN, MlKem768X25519, X25519KeyPair};
use tokio::io::AsyncWriteExt;

use self::confirm::{EchConfirmStream, compute_ech_accept_confirmation};
use self::hpke::{
    HPKE_AEAD_AES_128_GCM, HPKE_AEAD_AES_256_GCM, HPKE_AEAD_CHACHA20_POLY1305,
    HPKE_KDF_HKDF_SHA256, HPKE_KEM_X25519_HKDF_SHA256, hpke_open_base, hpke_seal_base,
};
use crate::BoxStream;
use crate::buffer::SlidingReadBuf;
use crate::prefixed::PrefixedStream;
use crate::transport::reality::TLS_GROUP_X25519_MLKEM768;
use crate::transport::reality::stream::RealityStream;
use crate::transport::reality::tls13::{
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
    Tls13HandshakeSchedule, Tls13RecordCipher, build_certificate_chain_hs,
    build_certificate_verify_with_scheme_hs, build_encrypted_extensions_hs, build_finished_hs,
    build_server_cert_verify_input, build_tls13_server_hello_hs, tls13_transcript_hash,
};
use crate::transport::tls::{
    EchTls13Credentials, VisionDirectControl, lookup_ech_credentials_by_leaf_cert_or_latest,
    lookup_ech_credentials_for_tls_config, lookup_ech_server_credentials,
    registered_ech_candidate_alpns, ring_crypto_provider,
};

/// RFC 9849 `encrypted_client_hello` TLS extension type (`0xFE0D`).
pub const TLS_EXT_ECH: u16 = 0xFE0D;
/// RFC 9849 `ech_outer_extensions` TLS extension type (`0xFD00`).
pub const TLS_EXT_ECH_OUTER_EXTENSIONS: u16 = 0xFD00;

/// Single server ECH private key + serialized `ECHConfig` (`version = 0xFE0D`).
#[derive(Clone, Debug)]
pub struct EchConfigEntry {
    pub config_id: u8,
    pub sk_x25519: [u8; 32],
    pub pk_x25519: [u8; 32],
    pub public_name: String,
    /// Full serialized RFC 9849 `ECHConfig` (`[0xFE, 0x0D, length: u16 BE, contents...]`).
    pub raw_ech_config: Vec<u8>,
}

impl EchConfigEntry {
    /// Returns the RFC 9849 HPKE `info` parameter: `b"tls ech\0" || ECHConfig`.
    pub fn hpke_info(&self) -> Vec<u8> {
        let mut info = Vec::with_capacity(8 + self.raw_ech_config.len());
        info.extend_from_slice(b"tls ech\0");
        info.extend_from_slice(&self.raw_ech_config);
        info
    }
}

/// Generates a fresh X25519 RFC 9849 `ECHConfig` (`0xFE0D`) + server private key entry,
/// also returning the PEM-encoded `-----BEGIN ECH KEYS-----` block compatible with Xray / `soga`.
pub fn generate_ech_keypair(config_id: u8, public_name: &str) -> (EchConfigEntry, String) {
    let kp = X25519KeyPair::generate();
    let sk = *kp.secret_bytes();
    let pk = kp.public_bytes();

    // Serialize ECHConfigContents (`draft-ietf-tls-esni` / RFC 9849 §4)
    let mut contents = BytesMut::with_capacity(64 + public_name.len());
    contents.put_u8(config_id);
    contents.put_u16(HPKE_KEM_X25519_HKDF_SHA256);
    contents.put_u16(32);
    contents.put_slice(&pk);
    // cipher_suites: AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 under HKDF-SHA256
    contents.put_u16(12);
    contents.put_u16(HPKE_KDF_HKDF_SHA256);
    contents.put_u16(HPKE_AEAD_AES_128_GCM);
    contents.put_u16(HPKE_KDF_HKDF_SHA256);
    contents.put_u16(HPKE_AEAD_AES_256_GCM);
    contents.put_u16(HPKE_KDF_HKDF_SHA256);
    contents.put_u16(HPKE_AEAD_CHACHA20_POLY1305);
    contents.put_u8(64); // maximum_name_length
    let pn_bytes = public_name.as_bytes();
    contents.put_u8(pn_bytes.len() as u8);
    contents.put_slice(pn_bytes);
    contents.put_u16(0); // extensions

    let mut raw_ech_config = BytesMut::with_capacity(4 + contents.len());
    raw_ech_config.put_u16(TLS_EXT_ECH);
    raw_ech_config.put_u16(contents.len() as u16);
    raw_ech_config.put_slice(&contents);
    let raw_ech_vec = raw_ech_config.to_vec();

    // Xray / soga ECH server key binary blob: `[sk_len: u16 BE (32)][sk: 32B][cfg_len: u16 BE][ECHConfig]`
    let mut key_blob = BytesMut::with_capacity(4 + 32 + raw_ech_vec.len());
    key_blob.put_u16(32);
    key_blob.put_slice(&sk);
    key_blob.put_u16(raw_ech_vec.len() as u16);
    key_blob.put_slice(&raw_ech_vec);

    let b64 = STANDARD.encode(&key_blob);
    let pem = format!("-----BEGIN ECH KEYS-----\n{b64}\n-----END ECH KEYS-----\n");

    (
        EchConfigEntry {
            config_id,
            sk_x25519: sk,
            pk_x25519: pk,
            public_name: public_name.to_string(),
            raw_ech_config: raw_ech_vec,
        },
        pem,
    )
}

/// Parses one or more [`EchConfigEntry`] items from a PEM `-----BEGIN ECH KEYS-----` block
/// or raw Base64 ECH server key list.
pub fn parse_ech_server_keys(input: &str) -> Result<Vec<EchConfigEntry>> {
    let mut blobs = Vec::new();
    let trimmed = input.trim();
    if trimmed.is_empty() {
        bail!("empty ECH keys configuration");
    }

    if trimmed.contains("-----BEGIN") {
        let mut collecting = false;
        let mut current = String::new();
        for line in trimmed.lines() {
            let l = line.trim();
            if l.starts_with("-----BEGIN") && l.contains("ECH") {
                collecting = true;
                current.clear();
            } else if l.starts_with("-----END") && collecting {
                collecting = false;
                if !current.is_empty() {
                    blobs.push(STANDARD.decode(&current)?);
                }
            } else if collecting {
                current.push_str(l);
            }
        }
    } else {
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        blobs.push(STANDARD.decode(compact)?);
    }

    let mut entries = Vec::new();
    for blob in blobs {
        let mut cursor = 0usize;
        while cursor + 4 <= blob.len() {
            let sk_len = u16::from_be_bytes([blob[cursor], blob[cursor + 1]]) as usize;
            cursor += 2;
            if sk_len != 32 || cursor + 32 + 2 > blob.len() {
                bail!("invalid X25519 ECH private key length {sk_len} (expected 32)");
            }
            let mut sk = [0u8; 32];
            sk.copy_from_slice(&blob[cursor..cursor + 32]);
            cursor += 32;

            let cfg_len = u16::from_be_bytes([blob[cursor], blob[cursor + 1]]) as usize;
            cursor += 2;
            if cursor + cfg_len > blob.len() {
                bail!("truncated ECHConfig inside ECH key blob");
            }
            let cfg_slice = &blob[cursor..cursor + cfg_len];
            cursor += cfg_len;

            entries.push(parse_single_ech_config(sk, cfg_slice)?);
        }
    }

    if entries.is_empty() {
        bail!("no valid ECH server keys found");
    }
    Ok(entries)
}

fn parse_single_ech_config(sk_x25519: [u8; 32], raw_cfg: &[u8]) -> Result<EchConfigEntry> {
    if raw_cfg.len() < 12 {
        bail!("ECHConfig too short");
    }
    let ver = u16::from_be_bytes([raw_cfg[0], raw_cfg[1]]);
    if ver != TLS_EXT_ECH {
        bail!("unsupported ECHConfig version 0x{ver:04x} (expected 0xFE0D)");
    }
    let contents_len = u16::from_be_bytes([raw_cfg[2], raw_cfg[3]]) as usize;
    if raw_cfg.len() < 4 + contents_len {
        bail!("truncated ECHConfig contents");
    }
    let contents = &raw_cfg[4..4 + contents_len];
    let config_id = contents[0];
    let kem_id = u16::from_be_bytes([contents[1], contents[2]]);
    if kem_id != HPKE_KEM_X25519_HKDF_SHA256 {
        bail!("unsupported ECH KEM 0x{kem_id:04x}");
    }
    let pk_len = u16::from_be_bytes([contents[3], contents[4]]) as usize;
    if pk_len != 32 || contents.len() < 5 + 32 + 2 {
        bail!("invalid ECH X25519 public key length");
    }
    let mut pk_x25519 = [0u8; 32];
    pk_x25519.copy_from_slice(&contents[5..37]);

    let cs_len = u16::from_be_bytes([contents[37], contents[38]]) as usize;
    let mut c = 39 + cs_len;
    let mut public_name = String::new();
    if c + 2 <= contents.len() {
        c += 1; // skip maximum_name_length
        let pn_len = contents[c] as usize;
        c += 1;
        if c + pn_len <= contents.len()
            && let Ok(s) = std::str::from_utf8(&contents[c..c + pn_len])
        {
            public_name = s.to_string();
        }
    }

    Ok(EchConfigEntry {
        config_id,
        sk_x25519,
        pk_x25519,
        public_name,
        raw_ech_config: raw_cfg[..4 + contents_len].to_vec(),
    })
}

/// Result of inspecting the client's initial TLS flight for RFC 9849 Encrypted Client Hello.
pub enum EchInterceptOutcome {
    /// Client did not offer a matching outer ECH extension (or sent GREASE ECH);
    /// replays all pre-read wire bytes unmodified into `rustls::ServerConnection`.
    Passthrough(BoxStream),
    /// Successfully HPKE-decapsulated `ClientHelloInner` for native RFC 9849 TLS 1.3 negotiation.
    Accepted {
        stream: BoxStream,
        reconstructed_record: Vec<u8>,
        ch_inner_hs: Vec<u8>,
        trailing_wire: Bytes,
    },
}

/// Server-side RFC 9849 Encrypted Client Hello (`0xFE0D`) interceptor.
///
/// Decapsulates `ClientHelloOuter` via HPKE (`DHKEM(X25519, HKDF-SHA256)`) and expands
/// `ech_outer_extensions` (`0xFD00`) into `ClientHelloInner` so [`crate::transport::tls::TlsInbound`]
/// can execute a full native RFC 9849 TLS 1.3 server handshake with `accept_confirmation` stamped
/// into `ServerHello.random[24..32]` prior to `HandshakeTrafficSecret` derivation.
#[derive(Clone, Debug)]
pub struct EchServerInterceptor {
    keys: Vec<EchConfigEntry>,
}

impl EchServerInterceptor {
    pub fn new(keys: Vec<EchConfigEntry>) -> Self {
        Self { keys }
    }

    pub fn from_pem_or_base64(keys_str: &str) -> Result<Self> {
        Ok(Self::new(parse_ech_server_keys(keys_str)?))
    }

    #[inline]
    pub fn keys(&self) -> &[EchConfigEntry] {
        &self.keys
    }

    /// Inspects the initial TLS record(s) on `stream` and decapsulates `ClientHelloOuter` if an
    /// outer `0xFE0D` ECH extension matches one of `self.keys`.
    pub async fn intercept_outcome(&self, mut stream: BoxStream) -> Result<EchInterceptOutcome> {
        let mut rbuf = SlidingReadBuf::with_capacity(4096);
        let hdr = match rbuf.fill_exact(&mut stream, 5).await {
            Ok(h) => h,
            Err(_) => {
                let raw = Bytes::copy_from_slice(rbuf.as_slice());
                return Ok(EchInterceptOutcome::Passthrough(PrefixedStream::boxed(
                    raw, stream,
                )));
            }
        };
        if hdr[0] != 0x16 || hdr[1] != 0x03 {
            let raw = Bytes::copy_from_slice(rbuf.as_slice());
            return Ok(EchInterceptOutcome::Passthrough(PrefixedStream::boxed(
                raw, stream,
            )));
        }

        // Support both single-record and multi-record fragmented `ClientHelloOuter` up to 17,408 B.
        let mut assembled_hs = Vec::with_capacity(2048);
        let mut wire_cursor = 0usize;
        let outer_rec_ver = [hdr[1], hdr[2]];
        let needed_hs_len = loop {
            if assembled_hs.len() >= 4 {
                if assembled_hs[0] != 0x01 {
                    let raw = Bytes::copy_from_slice(rbuf.as_slice());
                    return Ok(EchInterceptOutcome::Passthrough(PrefixedStream::boxed(
                        raw, stream,
                    )));
                }
                let hs_len = ((assembled_hs[1] as usize) << 16)
                    | ((assembled_hs[2] as usize) << 8)
                    | (assembled_hs[3] as usize);
                if 4 + hs_len > 0x4400 {
                    let raw = Bytes::copy_from_slice(rbuf.as_slice());
                    return Ok(EchInterceptOutcome::Passthrough(PrefixedStream::boxed(
                        raw, stream,
                    )));
                }
                if assembled_hs.len() >= 4 + hs_len {
                    break 4 + hs_len;
                }
            }
            if wire_cursor + 5 > 0x4400 || rbuf.fill_exact(&mut stream, wire_cursor + 5).await.is_err() {
                let raw = Bytes::copy_from_slice(rbuf.as_slice());
                return Ok(EchInterceptOutcome::Passthrough(PrefixedStream::boxed(
                    raw, stream,
                )));
            }
            let (rt, rvm, rlen) = {
                let s = &rbuf.as_slice()[wire_cursor..wire_cursor + 5];
                (s[0], s[1], u16::from_be_bytes([s[3], s[4]]) as usize)
            };
            if rt != 0x16 || rvm != 0x03 || rlen == 0 || wire_cursor + 5 + rlen > 0x4400 {
                let raw = Bytes::copy_from_slice(rbuf.as_slice());
                return Ok(EchInterceptOutcome::Passthrough(PrefixedStream::boxed(
                    raw, stream,
                )));
            }
            if rbuf
                .fill_exact(&mut stream, wire_cursor + 5 + rlen)
                .await
                .is_err()
            {
                let raw = Bytes::copy_from_slice(rbuf.as_slice());
                return Ok(EchInterceptOutcome::Passthrough(PrefixedStream::boxed(
                    raw, stream,
                )));
            }
            assembled_hs
                .extend_from_slice(&rbuf.as_slice()[wire_cursor + 5..wire_cursor + 5 + rlen]);
            wire_cursor += 5 + rlen;
        };

        let mut synthetic_outer_rec = Vec::with_capacity(5 + needed_hs_len);
        synthetic_outer_rec.push(0x16);
        synthetic_outer_rec.extend_from_slice(&outer_rec_ver);
        synthetic_outer_rec.extend_from_slice(&(needed_hs_len as u16).to_be_bytes());
        synthetic_outer_rec.extend_from_slice(&assembled_hs[..needed_hs_len]);

        let Some((reconstructed_record, ch_inner_hs)) =
            self.try_decrypt_client_hello_outer(&synthetic_outer_rec)?
        else {
            let raw = Bytes::copy_from_slice(rbuf.as_slice());
            return Ok(EchInterceptOutcome::Passthrough(PrefixedStream::boxed(
                raw, stream,
            )));
        };

        rbuf.consume(wire_cursor);
        let mut trailing = BytesMut::new();
        if assembled_hs.len() > needed_hs_len {
            let extra_hs = &assembled_hs[needed_hs_len..];
            trailing.put_u8(0x16);
            trailing.put_slice(&outer_rec_ver);
            trailing.put_u16(extra_hs.len() as u16);
            trailing.put_slice(extra_hs);
        }
        trailing.extend_from_slice(rbuf.as_slice());

        Ok(EchInterceptOutcome::Accepted {
            stream,
            reconstructed_record,
            ch_inner_hs,
            trailing_wire: trailing.freeze(),
        })
    }

    /// Legacy stream-wrapping helper retained for low-level unit tests.
    pub async fn intercept(&self, stream: BoxStream) -> Result<(BoxStream, bool)> {
        match self.intercept_outcome(stream).await? {
            EchInterceptOutcome::Passthrough(s) => Ok((s, false)),
            EchInterceptOutcome::Accepted {
                stream,
                reconstructed_record,
                ch_inner_hs,
                trailing_wire,
            } => {
                let mut replay =
                    BytesMut::with_capacity(reconstructed_record.len() + trailing_wire.len());
                replay.extend_from_slice(&reconstructed_record);
                replay.extend_from_slice(&trailing_wire);
                let confirm_wrapped = EchConfirmStream::new(stream, ch_inner_hs);
                Ok((PrefixedStream::boxed(replay.freeze(), confirm_wrapped), true))
            }
        }
    }

    /// Pure RFC 9849 `ClientHelloOuter` -> `(ClientHelloInner_TLS_Record, ClientHelloInner_HandshakeMsg)` decapsulator.
    pub fn try_decrypt_client_hello_outer(
        &self,
        outer_tls_record: &[u8],
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        if outer_tls_record.len() < 47 || outer_tls_record[0] != 0x16 {
            return Ok(None);
        }
        let hs = &outer_tls_record[5..];
        if hs[0] != 0x01 {
            return Ok(None);
        }
        let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
        if hs.len() < 4 + hs_len {
            bail!("truncated TLS ClientHello handshake body");
        }

        // `ch_outer_body` is the `ClientHello` structure (starting at `legacy_version`, right after 4B Handshake header),
        // which RFC 9849 §5.1 uses as the basis for `ClientHelloOuterAAD`!
        let ch_outer_body = &hs[4..4 + hs_len];
        let parsed_outer = parse_client_hello_body(ch_outer_body)?;

        // Find extension `0xFE0D` (`ECHClientHello`)
        let Some(ech_ext) = parsed_outer
            .extensions
            .iter()
            .find(|e| e.ext_type == TLS_EXT_ECH)
        else {
            return Ok(None);
        };

        // `ECHClientHelloType::inner == 1` -> already inner; `outer == 0` -> decapsulate!
        if ech_ext.data.is_empty() || ech_ext.data[0] != 0x00 {
            return Ok(None);
        }
        if ech_ext.data.len() < 10 {
            bail!("malformed outer ECHClientHello extension");
        }

        let kdf_id = u16::from_be_bytes([ech_ext.data[1], ech_ext.data[2]]);
        let aead_id = u16::from_be_bytes([ech_ext.data[3], ech_ext.data[4]]);
        let config_id = ech_ext.data[5];
        let enc_len = u16::from_be_bytes([ech_ext.data[6], ech_ext.data[7]]) as usize;
        if enc_len != 32 || ech_ext.data.len() < 8 + 32 + 2 {
            bail!("invalid ECH HPKE enc length {enc_len}");
        }
        let mut enc = [0u8; 32];
        enc.copy_from_slice(&ech_ext.data[8..40]);

        let payload_len = u16::from_be_bytes([ech_ext.data[40], ech_ext.data[41]]) as usize;
        if ech_ext.data.len() != 42 + payload_len {
            bail!("ECH payload length mismatch");
        }
        let encrypted_payload = &ech_ext.data[42..42 + payload_len];

        // Construct `ClientHelloOuterAAD`: copy `ch_outer_body` with `payload` bytes zeroed out (`RFC 9849 §5.1`).
        let payload_offset_in_body = ech_ext.data_offset_in_body + 42;
        let mut aad = ch_outer_body.to_vec();
        aad[payload_offset_in_body..payload_offset_in_body + payload_len].fill(0);

        // Try matching `config_id` first, then fallback to remaining keys (handles `config_id` trial/grease).
        let mut encoded_inner_opt = None;
        for entry in self
            .keys
            .iter()
            .filter(|k| k.config_id == config_id)
            .chain(self.keys.iter().filter(|k| k.config_id != config_id))
        {
            let info = entry.hpke_info();
            if let Ok(pt) = hpke_open_base(
                kdf_id,
                aead_id,
                &enc,
                &entry.sk_x25519,
                &info,
                &aad,
                encrypted_payload,
            ) {
                encoded_inner_opt = Some(pt);
                break;
            }
        }

        let Some(encoded_inner) = encoded_inner_opt else {
            // Per RFC 9849 §7.1, if no ECH config matches (e.g. GREASE ECH!), proceed with ClientHelloOuter!
            return Ok(None);
        };

        // Reconstruct `ClientHelloInner` from `EncodedClientHelloInner` + `ClientHelloOuter` (`RFC 9849 §5.1`)!
        let ch_inner_body =
            reconstruct_client_hello_inner_body(&encoded_inner, &parsed_outer)?;

        let inner_hs_len = ch_inner_body.len();
        let mut ch_inner_hs = Vec::with_capacity(4 + inner_hs_len);
        ch_inner_hs.push(0x01);
        ch_inner_hs.push(((inner_hs_len >> 16) & 0xFF) as u8);
        ch_inner_hs.push(((inner_hs_len >> 8) & 0xFF) as u8);
        ch_inner_hs.push((inner_hs_len & 0xFF) as u8);
        ch_inner_hs.extend_from_slice(&ch_inner_body);

        let mut tls_rec = Vec::with_capacity(5 + ch_inner_hs.len());
        tls_rec.push(0x16);
        tls_rec.push(outer_tls_record[1]);
        tls_rec.push(outer_tls_record[2]);
        tls_rec.extend_from_slice(&(ch_inner_hs.len() as u16).to_be_bytes());
        tls_rec.extend_from_slice(&ch_inner_hs);

        Ok(Some((tls_rec, ch_inner_hs)))
    }

    /// Raw TLS 1.3 handshake (`[0x01, len_u24,...]`, without a 5-byte TCP TLS record header)
    /// `ClientHelloOuter -> ClientHelloInner` decapsulator used by QUIC `CRYPTO` frames (`).
    pub fn try_decrypt_client_hello_handshake(&self, hs: &[u8]) -> Result<Option<Vec<u8>>> {
        if hs.len() < 42 || hs[0] != 0x01 {
            return Ok(None);
        }
        let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
        if hs.len() < 4 + hs_len {
            return Ok(None);
        }
        let mut fake_rec = Vec::with_capacity(5 + 4 + hs_len);
        fake_rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        fake_rec.extend_from_slice(&((4 + hs_len) as u16).to_be_bytes());
        fake_rec.extend_from_slice(&hs[..4 + hs_len]);

        let Some((_, mut ch_inner_hs)) = self.try_decrypt_client_hello_outer(&fake_rec)? else {
            return Ok(None);
        };
        if hs.len() > 4 + hs_len {
            ch_inner_hs.extend_from_slice(&hs[4 + hs_len..]);
        }
        Ok(Some(ch_inner_hs))
    }
}

/// QUIC v2 version identifier (RFC 9369) for `"quicv2 ..."` HKDF label selection.
const QUIC_VERSION_V2: u32 = 0x6b33_43cf;
/// RFC 9001 `quic_transport_parameters` TLS 1.3 extension identifier.
const TLS_EXT_QUIC_TRANSPORT_PARAMETERS: u16 = 0x0039;

struct QuicHeaderProtector {
    key: ring::aead::quic::HeaderProtectionKey,
}

impl quinn::crypto::HeaderKey for QuicHeaderProtector {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let sample_offset = pn_offset + 4;
        let sample_len = self.sample_size();
        let Some(sample) = packet.get(sample_offset..sample_offset + sample_len) else {
            return;
        };
        let Ok(mask) = self.key.new_mask(sample) else {
            return;
        };
        if (packet[0] & 0x80) != 0 {
            packet[0] ^= mask[0] & 0x0f;
        } else {
            packet[0] ^= mask[0] & 0x1f;
        }
        let pn_len = ((packet[0] & 0x03) as usize) + 1;
        if let Some(pn_bytes) = packet.get_mut(pn_offset..pn_offset + pn_len) {
            for (b, m) in pn_bytes.iter_mut().zip(&mask[1..1 + pn_len]) {
                *b ^= *m;
            }
        }
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let sample_offset = pn_offset + 4;
        let sample_len = self.sample_size();
        let Some(sample) = packet.get(sample_offset..sample_offset + sample_len) else {
            return;
        };
        let Ok(mask) = self.key.new_mask(sample) else {
            return;
        };
        let pn_len = ((packet[0] & 0x03) as usize) + 1;
        if (packet[0] & 0x80) != 0 {
            packet[0] ^= mask[0] & 0x0f;
        } else {
            packet[0] ^= mask[0] & 0x1f;
        }
        if let Some(pn_bytes) = packet.get_mut(pn_offset..pn_offset + pn_len) {
            for (b, m) in pn_bytes.iter_mut().zip(&mask[1..1 + pn_len]) {
                *b ^= *m;
            }
        }
    }

    fn sample_size(&self) -> usize {
        self.key.algorithm().sample_len()
    }
}

struct QuicPacketProtector {
    key: ring::aead::LessSafeKey,
    aead_alg: &'static ring::aead::Algorithm,
    iv: [u8; 12],
    confidentiality_limit: u64,
    integrity_limit: u64,
}

impl QuicPacketProtector {
    #[inline]
    fn build_nonce(&self, packet: u64) -> ring::aead::Nonce {
        let mut nonce = self.iv;
        let pn_be = packet.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_be[i];
        }
        ring::aead::Nonce::assume_unique_for_key(nonce)
    }
}

impl quinn::crypto::PacketKey for QuicPacketProtector {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, payload_and_tag) = buf.split_at_mut(header_len);
        let tag_len = self.aead_alg.tag_len();
        let (payload, tag_out) = payload_and_tag.split_at_mut(payload_and_tag.len() - tag_len);
        let nonce = self.build_nonce(packet);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, ring::aead::Aad::from(header), payload)
            .expect("QUIC AEAD packet seal failed");
        tag_out.copy_from_slice(tag.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> std::result::Result<(), quinn_proto::crypto::CryptoError> {
        if payload.len() < self.aead_alg.tag_len() {
            return Err(quinn_proto::crypto::CryptoError);
        }
        let nonce = self.build_nonce(packet);
        let plain_len = self
            .key
            .open_in_place(nonce, ring::aead::Aad::from(header), payload.as_mut())
            .map_err(|_| quinn_proto::crypto::CryptoError)?
            .len();
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.aead_alg.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.confidentiality_limit
    }

    fn integrity_limit(&self) -> u64 {
        self.integrity_limit
    }
}

fn tls13_hkdf_expand_label(
    suite: u16,
    prk_secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<()> {
    const PREFIX: &[u8] = b"tls13 ";
    let full_label_len = PREFIX.len() + label.len();
    if full_label_len > 255 || context.len() > 255 || out.len() > u16::MAX as usize {
        bail!("TLS 1.3 HKDF-Expand-Label parameter length overflow");
    }
    let mut hkdf_label = Vec::with_capacity(4 + full_label_len + context.len());
    hkdf_label.extend_from_slice(&(out.len() as u16).to_be_bytes());
    hkdf_label.push(full_label_len as u8);
    hkdf_label.extend_from_slice(PREFIX);
    hkdf_label.extend_from_slice(label);
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);

    if suite == TLS13_AES_256_GCM_SHA384 {
        let hk = Hkdf::<Sha384>::from_prk(prk_secret)
            .map_err(|_| anyhow!("invalid HKDF-SHA384 PRK length"))?;
        hk.expand(&hkdf_label, out)
            .map_err(|_| anyhow!("HKDF-SHA384 expand failed"))?;
    } else {
        let hk = Hkdf::<Sha256>::from_prk(prk_secret)
            .map_err(|_| anyhow!("invalid HKDF-SHA256 PRK length"))?;
        hk.expand(&hkdf_label, out)
            .map_err(|_| anyhow!("HKDF-SHA256 expand failed"))?;
    }
    Ok(())
}

struct QuicTls13Secrets {
    client_hs_traffic: Vec<u8>,
    server_hs_traffic: Vec<u8>,
    master_secret: Vec<u8>,
}

impl QuicTls13Secrets {
    fn derive_handshake(suite: u16, shared_secret: &[u8], ch_sh_thash: &[u8]) -> Result<Self> {
        if suite == TLS13_AES_256_GCM_SHA384 {
            let zeros = [0u8; 48];
            let empty_hash = Sha384::digest(b"");
            let (early_prk, _) = Hkdf::<Sha384>::extract(Some(&zeros), &zeros);
            let mut derived_0 = [0u8; 48];
            tls13_hkdf_expand_label(suite, &early_prk, b"derived", &empty_hash, &mut derived_0)?;
            let (hs_prk, _) = Hkdf::<Sha384>::extract(Some(&derived_0), shared_secret);

            let mut client_hs = vec![0u8; 48];
            let mut server_hs = vec![0u8; 48];
            tls13_hkdf_expand_label(suite, &hs_prk, b"c hs traffic", ch_sh_thash, &mut client_hs)?;
            tls13_hkdf_expand_label(suite, &hs_prk, b"s hs traffic", ch_sh_thash, &mut server_hs)?;

            let mut derived_1 = [0u8; 48];
            tls13_hkdf_expand_label(suite, &hs_prk, b"derived", &empty_hash, &mut derived_1)?;
            let (master_prk, _) = Hkdf::<Sha384>::extract(Some(&derived_1), &zeros);
            Ok(Self {
                client_hs_traffic: client_hs,
                server_hs_traffic: server_hs,
                master_secret: master_prk.to_vec(),
            })
        } else {
            let zeros = [0u8; 32];
            let empty_hash = Sha256::digest(b"");
            let (early_prk, _) = Hkdf::<Sha256>::extract(Some(&zeros), &zeros);
            let mut derived_0 = [0u8; 32];
            tls13_hkdf_expand_label(suite, &early_prk, b"derived", &empty_hash, &mut derived_0)?;
            let (hs_prk, _) = Hkdf::<Sha256>::extract(Some(&derived_0), shared_secret);

            let mut client_hs = vec![0u8; 32];
            let mut server_hs = vec![0u8; 32];
            tls13_hkdf_expand_label(suite, &hs_prk, b"c hs traffic", ch_sh_thash, &mut client_hs)?;
            tls13_hkdf_expand_label(suite, &hs_prk, b"s hs traffic", ch_sh_thash, &mut server_hs)?;

            let mut derived_1 = [0u8; 32];
            tls13_hkdf_expand_label(suite, &hs_prk, b"derived", &empty_hash, &mut derived_1)?;
            let (master_prk, _) = Hkdf::<Sha256>::extract(Some(&derived_1), &zeros);
            Ok(Self {
                client_hs_traffic: client_hs,
                server_hs_traffic: server_hs,
                master_secret: master_prk.to_vec(),
            })
        }
    }

    fn derive_application(
        &self,
        suite: u16,
        through_srv_fin_thash: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let hash_len = if suite == TLS13_AES_256_GCM_SHA384 {
            48
        } else {
            32
        };
        let mut cli_app = vec![0u8; hash_len];
        let mut srv_app = vec![0u8; hash_len];
        let mut exp_master = vec![0u8; hash_len];
        tls13_hkdf_expand_label(
            suite,
            &self.master_secret,
            b"c ap traffic",
            through_srv_fin_thash,
            &mut cli_app,
        )?;
        tls13_hkdf_expand_label(
            suite,
            &self.master_secret,
            b"s ap traffic",
            through_srv_fin_thash,
            &mut srv_app,
        )?;
        tls13_hkdf_expand_label(
            suite,
            &self.master_secret,
            b"exp master",
            through_srv_fin_thash,
            &mut exp_master,
        )?;
        Ok((cli_app, srv_app, exp_master))
    }
}

fn quic_suite_params(
    suite: u16,
) -> Result<(
    &'static ring::aead::Algorithm,
    &'static ring::aead::quic::Algorithm,
    u64,
    u64,
)> {
    match suite {
        TLS13_AES_128_GCM_SHA256 => Ok((
            &ring::aead::AES_128_GCM,
            &ring::aead::quic::AES_128,
            1u64 << 23,
            1u64 << 52,
        )),
        TLS13_AES_256_GCM_SHA384 => Ok((
            &ring::aead::AES_256_GCM,
            &ring::aead::quic::AES_256,
            1u64 << 23,
            1u64 << 52,
        )),
        TLS13_CHACHA20_POLY1305_SHA256 => Ok((
            &ring::aead::CHACHA20_POLY1305,
            &ring::aead::quic::CHACHA20,
            u64::MAX,
            1u64 << 36,
        )),
        other => bail!("unsupported QUIC TLS 1.3 cipher suite {other}"),
    }
}

fn derive_quic_packet_protector(
    version: u32,
    suite: u16,
    traffic_secret: &[u8],
) -> Result<QuicPacketProtector> {
    let (aead_alg, _, conf_limit, int_limit) = quic_suite_params(suite)?;
    let (key_label, iv_label): (&[u8], &[u8]) = if version == QUIC_VERSION_V2 {
        (b"quicv2 key", b"quicv2 iv")
    } else {
        (b"quic key", b"quic iv")
    };
    let mut key_bytes = vec![0u8; aead_alg.key_len()];
    tls13_hkdf_expand_label(suite, traffic_secret, key_label, b"", &mut key_bytes)?;
    let mut iv = [0u8; 12];
    tls13_hkdf_expand_label(suite, traffic_secret, iv_label, b"", &mut iv)?;

    let unbound = ring::aead::UnboundKey::new(aead_alg, &key_bytes)
        .map_err(|_| anyhow!("failed to initialize QUIC AEAD UnboundKey"))?;
    Ok(QuicPacketProtector {
        key: ring::aead::LessSafeKey::new(unbound),
        aead_alg,
        iv,
        confidentiality_limit: conf_limit,
        integrity_limit: int_limit,
    })
}

fn derive_quic_header_protector(
    version: u32,
    suite: u16,
    traffic_secret: &[u8],
) -> Result<QuicHeaderProtector> {
    let (_, hp_alg, _, _) = quic_suite_params(suite)?;
    let hp_label: &[u8] = if version == QUIC_VERSION_V2 {
        b"quicv2 hp"
    } else {
        b"quic hp"
    };
    let mut hp_bytes = vec![0u8; hp_alg.key_len()];
    tls13_hkdf_expand_label(suite, traffic_secret, hp_label, b"", &mut hp_bytes)?;
    let key = ring::aead::quic::HeaderProtectionKey::new(hp_alg, &hp_bytes)
        .map_err(|_| anyhow!("failed to initialize QUIC HeaderProtectionKey"))?;
    Ok(QuicHeaderProtector { key })
}

fn derive_quic_key_space(
    version: u32,
    suite: u16,
    local_secret: &[u8],
    remote_secret: &[u8],
) -> Result<quinn::crypto::Keys> {
    Ok(quinn::crypto::Keys {
        header: quinn::crypto::KeyPair {
            local: Box::new(derive_quic_header_protector(version, suite, local_secret)?),
            remote: Box::new(derive_quic_header_protector(
                version,
                suite,
                remote_secret,
            )?),
        },
        packet: quinn::crypto::KeyPair {
            local: Box::new(derive_quic_packet_protector(version, suite, local_secret)?),
            remote: Box::new(derive_quic_packet_protector(
                version,
                suite,
                remote_secret,
            )?),
        },
    })
}

fn advance_quic_1rtt_secret(version: u32, suite: u16, current: &[u8]) -> Result<Vec<u8>> {
    let ku_label: &[u8] = if version == QUIC_VERSION_V2 {
        b"quicv2 ku"
    } else {
        b"quic ku"
    };
    let mut next = vec![0u8; current.len()];
    tls13_hkdf_expand_label(suite, current, ku_label, b"", &mut next)?;
    Ok(next)
}

fn tls13_export_keying_material(
    suite: u16,
    exporter_master_secret: &[u8],
    output: &mut [u8],
    label: &[u8],
    context: &[u8],
) -> std::result::Result<(), quinn::crypto::ExportKeyingMaterialError> {
    if suite == TLS13_AES_256_GCM_SHA384 {
        let empty_hash = Sha384::digest(b"");
        let ctx_hash = Sha384::digest(context);
        let mut derived = [0u8; 48];
        tls13_hkdf_expand_label(suite, exporter_master_secret, label, &empty_hash, &mut derived)
            .map_err(|_| quinn::crypto::ExportKeyingMaterialError)?;
        tls13_hkdf_expand_label(suite, &derived, b"exporter", &ctx_hash, output)
            .map_err(|_| quinn::crypto::ExportKeyingMaterialError)
    } else {
        let empty_hash = Sha256::digest(b"");
        let ctx_hash = Sha256::digest(context);
        let mut derived = [0u8; 32];
        tls13_hkdf_expand_label(suite, exporter_master_secret, label, &empty_hash, &mut derived)
            .map_err(|_| quinn::crypto::ExportKeyingMaterialError)?;
        tls13_hkdf_expand_label(suite, &derived, b"exporter", &ctx_hash, output)
            .map_err(|_| quinn::crypto::ExportKeyingMaterialError)
    }
}

fn build_quic_encrypted_extensions_hs(
    negotiated_alpn: Option<&[u8]>,
    local_tp_bytes: &[u8],
) -> Vec<u8> {
    let mut exts = BytesMut::with_capacity(32 + local_tp_bytes.len());
    if let Some(alpn) = negotiated_alpn {
        exts.put_u16(0x0010);
        exts.put_u16((3 + alpn.len()) as u16);
        exts.put_u16((1 + alpn.len()) as u16);
        exts.put_u8(alpn.len() as u8);
        exts.put_slice(alpn);
    }
    exts.put_u16(TLS_EXT_QUIC_TRANSPORT_PARAMETERS);
    exts.put_u16(local_tp_bytes.len() as u16);
    exts.put_slice(local_tp_bytes);

    let body_len = 2 + exts.len();
    let mut hs = Vec::with_capacity(4 + body_len);
    hs.push(0x08);
    hs.push(((body_len >> 16) & 0xFF) as u8);
    hs.push(((body_len >> 8) & 0xFF) as u8);
    hs.push((body_len & 0xFF) as u8);
    hs.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    hs.extend_from_slice(&exts);
    hs
}

/// Probes a [`quinn::crypto::rustls::QuicServerConfig`] in memory once at config creation to extract
/// its leaf `CertificateDer` bytes and whether `"h3"` ALPN is accepted.
fn probe_quic_server_config_cert_and_h3(
    inner: &std::sync::Arc<quinn::crypto::rustls::QuicServerConfig>,
) -> (Option<Vec<u8>>, bool) {
    fn run_single_probe(
        inner: &std::sync::Arc<quinn::crypto::rustls::QuicServerConfig>,
        alpns: &[&[u8]],
    ) -> Option<Vec<u8>> {
        let default_tp = quinn_proto::transport_parameters::TransportParameters::read(
            quinn_proto::Side::Server,
            &mut std::io::Cursor::new(&[]),
        )
        .ok()?;
        let mut tp_bytes = Vec::with_capacity(64);
        default_tp.write(&mut tp_bytes);

        let kp = X25519KeyPair::generate();
        let pub_x25519 = kp.public_bytes();

        let mut alpn_list = BytesMut::new();
        for p in alpns {
            if !p.is_empty() && p.len() <= 255 {
                alpn_list.put_u8(p.len() as u8);
                alpn_list.put_slice(p);
            }
        }

        let mut exts = BytesMut::with_capacity(192 + alpn_list.len() + tp_bytes.len());
        let host = b"localhost";
        exts.put_u16(0x0000);
        exts.put_u16((5 + host.len()) as u16);
        exts.put_u16((3 + host.len()) as u16);
        exts.put_u8(0x00);
        exts.put_u16(host.len() as u16);
        exts.put_slice(host);

        // supported_versions (TLS 1.3)
        exts.put_slice(&[0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]);
        // supported_groups (X25519, P-256, P-384)
        exts.put_slice(&[0x00, 0x0A, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1D, 0x00, 0x17, 0x00, 0x18]);
        // signature_algorithms
        exts.put_slice(&[
            0x00, 0x0D, 0x00, 0x12, 0x00, 0x10, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x07,
            0x08, 0x08, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06,
        ]);
        // key_share (X25519)
        exts.put_u16(0x0033);
        exts.put_u16(38);
        exts.put_u16(36);
        exts.put_u16(0x001D);
        exts.put_u16(32);
        exts.put_slice(&pub_x25519);
        // ALPN
        if !alpn_list.is_empty() {
            exts.put_u16(0x0010);
            exts.put_u16((2 + alpn_list.len()) as u16);
            exts.put_u16(alpn_list.len() as u16);
            exts.put_slice(&alpn_list);
        }
        // quic_transport_parameters
        exts.put_u16(TLS_EXT_QUIC_TRANSPORT_PARAMETERS);
        exts.put_u16(tp_bytes.len() as u16);
        exts.put_slice(&tp_bytes);

        let mut body = BytesMut::with_capacity(64 + exts.len());
        body.put_u16(0x0303);
        body.put_bytes(0x42, 32);
        body.put_u8(0); // QUIC requires empty legacy_session_id
        body.put_u16(6);
        body.put_u16(TLS13_AES_128_GCM_SHA256);
        body.put_u16(TLS13_AES_256_GCM_SHA384);
        body.put_u16(TLS13_CHACHA20_POLY1305_SHA256);
        body.put_u8(1);
        body.put_u8(0x00);
        body.put_u16(exts.len() as u16);
        body.put_slice(&exts);

        let hs_len = body.len();
        let mut ch = Vec::with_capacity(4 + hs_len);
        ch.push(0x01);
        ch.push(((hs_len >> 16) & 0xFF) as u8);
        ch.push(((hs_len >> 8) & 0xFF) as u8);
        ch.push((hs_len & 0xFF) as u8);
        ch.extend_from_slice(&body);

        let mut sess = quinn::crypto::ServerConfig::start_session(
            std::sync::Arc::clone(inner),
            1,
            &default_tp,
        );
        sess.read_handshake(&ch).ok()?;
        let mut sh_buf = Vec::new();
        let _ = sess.write_handshake(&mut sh_buf)?;
        let mut enc_flight = Vec::new();
        let _ = sess.write_handshake(&mut enc_flight);

        let mut cursor = 0usize;
        while cursor + 4 <= enc_flight.len() {
            let msg_type = enc_flight[cursor];
            let msg_len = ((enc_flight[cursor + 1] as usize) << 16)
                | ((enc_flight[cursor + 2] as usize) << 8)
                | (enc_flight[cursor + 3] as usize);
            cursor += 4;
            if cursor + msg_len > enc_flight.len() {
                break;
            }
            let msg_body = &enc_flight[cursor..cursor + msg_len];
            cursor += msg_len;
            if msg_type == 0x0B && msg_body.len() >= 7 {
                let ctx_len = msg_body[0] as usize;
                let off = 1 + ctx_len + 3;
                if msg_body.len() >= off + 3 {
                    let cert_len = ((msg_body[off] as usize) << 16)
                        | ((msg_body[off + 1] as usize) << 8)
                        | (msg_body[off + 2] as usize);
                    if msg_body.len() >= off + 3 + cert_len && cert_len > 0 {
                        return Some(msg_body[off + 3..off + 3 + cert_len].to_vec());
                    }
                }
            }
        }
        None
    }

    if let Some(cert) = run_single_probe(inner, &[b"h3"]) {
        return (Some(cert), true);
    }
    let candidates = registered_ech_candidate_alpns();
    let refs: Vec<&[u8]> = candidates.iter().map(Vec::as_slice).collect();
    (run_single_probe(inner, &refs), false)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QuicServerWriteStage {
    EmitServerHello,
    EmitEncryptedFlight,
    Done,
}

struct NativeEchQuicEngine {
    version: u32,
    suite: u16,
    inner_sni: Option<String>,
    negotiated_alpn: Option<Vec<u8>>,
    peer_transport_params: quinn_proto::transport_parameters::TransportParameters,
    server_hello_hs: Vec<u8>,
    encrypted_flight_hs: Vec<u8>,
    handshake_keys: Option<quinn::crypto::Keys>,
    initial_1rtt_keys: Option<quinn::crypto::Keys>,
    client_app_secret: Vec<u8>,
    server_app_secret: Vec<u8>,
    exporter_master_secret: Vec<u8>,
    expected_client_finished: Vec<u8>,
    write_stage: QuicServerWriteStage,
    post_ch_buf: Vec<u8>,
    client_finished_verified: bool,
}

impl NativeEchQuicEngine {
    fn from_client_hello_inner(
        version: u32,
        ch_inner_with_trailing: &[u8],
        creds: &EchTls13Credentials,
        server_alpn_protocols: &[Vec<u8>],
        local_tp_bytes: &[u8],
    ) -> std::result::Result<Self, quinn_proto::TransportError> {
        let crypto_err = |alert: u8, reason: &'static str| quinn_proto::TransportError {
            code: quinn::TransportErrorCode::crypto(alert),
            frame: None,
            reason: reason.into(),
        };

        if ch_inner_with_trailing.len() < 42 || ch_inner_with_trailing[0] != 0x01 {
            return Err(crypto_err(0x32, "invalid QUIC ECH ClientHelloInner"));
        }
        let hs_len = ((ch_inner_with_trailing[1] as usize) << 16)
            | ((ch_inner_with_trailing[2] as usize) << 8)
            | (ch_inner_with_trailing[3] as usize);
        if ch_inner_with_trailing.len() < 4 + hs_len {
            return Err(crypto_err(0x32, "truncated QUIC ECH ClientHelloInner"));
        }
        let ch_inner_exact = &ch_inner_with_trailing[..4 + hs_len];
        let trailing = &ch_inner_with_trailing[4 + hs_len..];

        let parsed = parse_client_hello_body(&ch_inner_exact[4..])
            .map_err(|_| crypto_err(0x32, "malformed QUIC ECH ClientHelloInner body"))?;

        // RFC 9001 Section 8.4: QUIC forbids non-empty legacy_session_id compatibility mode.
        if !parsed.session_id.is_empty() {
            return Err(quinn_proto::TransportError {
                code: quinn::TransportErrorCode::PROTOCOL_VIOLATION,
                frame: None,
                reason: "non-empty legacy_session_id in QUIC ClientHelloInner".into(),
            });
        }

        let mut offered_suites = Vec::with_capacity(parsed.cipher_suites.len() / 2);
        for pair in parsed.cipher_suites.chunks_exact(2) {
            offered_suites.push(u16::from_be_bytes([pair[0], pair[1]]));
        }

        let mut inner_sni: Option<String> = None;
        let mut client_alpns: Vec<Vec<u8>> = Vec::new();
        let mut supports_tls13 = false;
        let mut client_sig_schemes: Vec<SignatureScheme> = Vec::new();
        let mut client_keyshares: Vec<(u16, &[u8])> = Vec::new();
        let mut client_tp_ext: Option<&[u8]> = None;

        for ext in &parsed.extensions {
            match ext.ext_type {
                0x0000 if ext.data.len() >= 5 => {
                    let nlen = u16::from_be_bytes([ext.data[3], ext.data[4]]) as usize;
                    if ext.data[2] == 0x00
                        && ext.data.len() >= 5 + nlen
                        && let Ok(host) = std::str::from_utf8(&ext.data[5..5 + nlen])
                    {
                        inner_sni = Some(host.to_string());
                    }
                }
                0x0010 if ext.data.len() >= 2 => {
                    let list_len = u16::from_be_bytes([ext.data[0], ext.data[1]]) as usize;
                    if ext.data.len() >= 2 + list_len {
                        let mut p = &ext.data[2..2 + list_len];
                        while !p.is_empty() {
                            let plen = p[0] as usize;
                            if plen == 0 || p.len() < 1 + plen {
                                break;
                            }
                            client_alpns.push(p[1..1 + plen].to_vec());
                            p = &p[1 + plen..];
                        }
                    }
                }
                0x002B if !ext.data.is_empty() => {
                    let vlen = ext.data[0] as usize;
                    if vlen % 2 == 0 && ext.data.len() >= 1 + vlen {
                        for pair in ext.data[1..1 + vlen].chunks_exact(2) {
                            if u16::from_be_bytes([pair[0], pair[1]]) == 0x0304 {
                                supports_tls13 = true;
                            }
                        }
                    }
                }
                0x000D if ext.data.len() >= 2 => {
                    let slen = u16::from_be_bytes([ext.data[0], ext.data[1]]) as usize;
                    if slen % 2 == 0 && ext.data.len() >= 2 + slen {
                        for pair in ext.data[2..2 + slen].chunks_exact(2) {
                            let code = u16::from_be_bytes([pair[0], pair[1]]);
                            if let Some(sc) = map_tls13_sig_scheme(code) {
                                client_sig_schemes.push(sc);
                            }
                        }
                    }
                }
                0x0033 if ext.data.len() >= 2 => {
                    let kslen = u16::from_be_bytes([ext.data[0], ext.data[1]]) as usize;
                    if ext.data.len() >= 2 + kslen {
                        let mut ks = &ext.data[2..2 + kslen];
                        while ks.len() >= 4 {
                            let grp = u16::from_be_bytes([ks[0], ks[1]]);
                            let kl = u16::from_be_bytes([ks[2], ks[3]]) as usize;
                            if ks.len() < 4 + kl {
                                break;
                            }
                            client_keyshares.push((grp, &ks[4..4 + kl]));
                            ks = &ks[4 + kl..];
                        }
                    }
                }
                TLS_EXT_QUIC_TRANSPORT_PARAMETERS => {
                    client_tp_ext = Some(ext.data);
                }
                _ => {}
            }
        }

        if !supports_tls13 {
            return Err(crypto_err(0x46, "QUIC ECH ClientHelloInner lacks TLS 1.3"));
        }

        let tp_ext_bytes = client_tp_ext
            .ok_or_else(|| crypto_err(0x6d, "missing quic_transport_parameters in ClientHelloInner"))?;
        let peer_transport_params =
            quinn_proto::transport_parameters::TransportParameters::read(
                quinn::Side::Server,
                &mut std::io::Cursor::new(tp_ext_bytes),
            )
            .map_err(quinn_proto::TransportError::from)?;

        let suite = offered_suites
            .iter()
            .copied()
            .find(|&cs| {
                matches!(
                    cs,
                    TLS13_AES_128_GCM_SHA256
                        | TLS13_AES_256_GCM_SHA384
                        | TLS13_CHACHA20_POLY1305_SHA256
                )
            })
            .ok_or_else(|| crypto_err(0x28, "no supported TLS 1.3 cipher suite for QUIC ECH"))?;

        let provider = ring_crypto_provider();
        let mut negotiated_kex: Option<(u16, Vec<u8>, Vec<u8>)> = None;
        for &(group_code, peer_pub) in &client_keyshares {
            if group_code == TLS_GROUP_X25519_MLKEM768 && peer_pub.len() == HYBRID_PUBKEY_LEN {
                let mut pk_arr = [0u8; HYBRID_PUBKEY_LEN];
                pk_arr.copy_from_slice(peer_pub);
                if let Ok((ct, ss)) = MlKem768X25519::encapsulate(&pk_arr) {
                    negotiated_kex = Some((group_code, ct.to_vec(), ss.to_vec()));
                    break;
                }
            } else if let Some(named_grp) = map_wire_named_group(group_code)
                && let Some(kx) = provider.kx_groups.iter().find(|g| g.name() == named_grp)
                && let Ok(active) = kx.start()
            {
                let srv_pub = active.pub_key().to_vec();
                if let Ok(ss) = active.complete(peer_pub) {
                    negotiated_kex = Some((group_code, srv_pub, ss.secret_bytes().to_vec()));
                    break;
                }
            }
        }
        let (selected_group, server_keyshare, shared_secret) = negotiated_kex
            .ok_or_else(|| crypto_err(0x28, "no supported key_share in QUIC ECH ClientHelloInner"))?;

        let default_h3 = [b"h3".to_vec()];
        let effective_alpns = if server_alpn_protocols.is_empty() {
            &default_h3[..]
        } else {
            server_alpn_protocols
        };
        let negotiated_alpn = if !client_alpns.is_empty() {
            let matched = effective_alpns
                .iter()
                .find(|sa| client_alpns.iter().any(|ca| ca.as_slice() == sa.as_slice()))
                .ok_or_else(|| crypto_err(0x78, "QUIC ECH ALPN mismatch"))?;
            Some(matched.clone())
        } else {
            return Err(crypto_err(0x78, "missing ALPN in QUIC ECH ClientHelloInner"));
        };

        if client_sig_schemes.is_empty() {
            client_sig_schemes = vec![
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ED25519,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
            ];
        }
        let signer = creds
            .signing_key
            .choose_scheme(&client_sig_schemes)
            .ok_or_else(|| crypto_err(0x28, "incompatible TLS 1.3 signature algorithms"))?;
        let scheme_u16 = sig_scheme_to_u16(signer.scheme())
            .map_err(|_| crypto_err(0x50, "unsupported server signature scheme"))?;

        // Stamp 8-byte RFC 9849 Section 7.2 `ech accept confirmation` into `ServerHello.random[24..32]`
        // BEFORE deriving QUIC Handshake keys and signing CertificateVerify/Finished!
        let mut server_random = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut server_random[..24]);
        let sh_zeroed = build_tls13_server_hello_hs(
            &server_random,
            parsed.session_id,
            suite,
            selected_group,
            &server_keyshare,
        );
        let accept_confirm = compute_ech_accept_confirmation(ch_inner_exact, &sh_zeroed)
            .map_err(|_| crypto_err(0x50, "ECH accept confirmation computation failed"))?;
        server_random[24..32].copy_from_slice(&accept_confirm);
        let server_hello_hs = build_tls13_server_hello_hs(
            &server_random,
            parsed.session_id,
            suite,
            selected_group,
            &server_keyshare,
        );

        let mut transcript =
            Vec::with_capacity(ch_inner_exact.len() + server_hello_hs.len() + 2048);
        transcript.extend_from_slice(ch_inner_exact);
        transcript.extend_from_slice(&server_hello_hs);

        let ch_sh_thash = tls13_transcript_hash(suite, &transcript)
            .map_err(|_| crypto_err(0x50, "transcript hash failed"))?;
        let secrets = QuicTls13Secrets::derive_handshake(suite, &shared_secret, &ch_sh_thash)
            .map_err(|_| crypto_err(0x50, "QUIC Handshake key schedule failed"))?;
        let handshake_keys = derive_quic_key_space(
            version,
            suite,
            &secrets.server_hs_traffic,
            &secrets.client_hs_traffic,
        )
        .map_err(|_| crypto_err(0x50, "QUIC Handshake key derivation failed"))?;

        let ee_hs =
            build_quic_encrypted_extensions_hs(negotiated_alpn.as_deref(), local_tp_bytes);
        transcript.extend_from_slice(&ee_hs);

        let cert_hs = build_certificate_chain_hs(&creds.cert_chain);
        transcript.extend_from_slice(&cert_hs);

        let cert_thash = tls13_transcript_hash(suite, &transcript)
            .map_err(|_| crypto_err(0x50, "certificate transcript hash failed"))?;
        let cv_input = build_server_cert_verify_input(&cert_thash);
        let signature = signer
            .sign(&cv_input)
            .map_err(|_| crypto_err(0x50, "CertificateVerify signing failed"))?;
        let cv_hs = build_certificate_verify_with_scheme_hs(scheme_u16, &signature);
        transcript.extend_from_slice(&cv_hs);

        let pre_fin_thash = tls13_transcript_hash(suite, &transcript)
            .map_err(|_| crypto_err(0x50, "pre-Finished transcript hash failed"))?;
        let srv_fin_verify = Tls13HandshakeSchedule::compute_finished_verify_data_for_suite(
            suite,
            &secrets.server_hs_traffic,
            &pre_fin_thash,
        )
        .map_err(|_| crypto_err(0x50, "Server Finished HMAC failed"))?;
        let srv_fin_hs = build_finished_hs(&srv_fin_verify);
        transcript.extend_from_slice(&srv_fin_hs);

        let through_srv_fin_thash = tls13_transcript_hash(suite, &transcript)
            .map_err(|_| crypto_err(0x50, "post-Finished transcript hash failed"))?;
        let expected_client_finished =
            Tls13HandshakeSchedule::compute_finished_verify_data_for_suite(
                suite,
                &secrets.client_hs_traffic,
                &through_srv_fin_thash,
            )
            .map_err(|_| crypto_err(0x50, "expected Client Finished HMAC failed"))?;

        let (client_app_secret, server_app_secret, exporter_master_secret) = secrets
            .derive_application(suite, &through_srv_fin_thash)
            .map_err(|_| crypto_err(0x50, "QUIC 1-RTT application key schedule failed"))?;
        let initial_1rtt_keys = derive_quic_key_space(
            version,
            suite,
            &server_app_secret,
            &client_app_secret,
        )
        .map_err(|_| crypto_err(0x50, "QUIC 1-RTT key derivation failed"))?;

        let mut encrypted_flight_hs =
            Vec::with_capacity(ee_hs.len() + cert_hs.len() + cv_hs.len() + srv_fin_hs.len());
        encrypted_flight_hs.extend_from_slice(&ee_hs);
        encrypted_flight_hs.extend_from_slice(&cert_hs);
        encrypted_flight_hs.extend_from_slice(&cv_hs);
        encrypted_flight_hs.extend_from_slice(&srv_fin_hs);

        let mut engine = Self {
            version,
            suite,
            inner_sni,
            negotiated_alpn,
            peer_transport_params,
            server_hello_hs,
            encrypted_flight_hs,
            handshake_keys: Some(handshake_keys),
            initial_1rtt_keys: Some(initial_1rtt_keys),
            client_app_secret,
            server_app_secret,
            exporter_master_secret,
            expected_client_finished,
            write_stage: QuicServerWriteStage::EmitServerHello,
            post_ch_buf: Vec::new(),
            client_finished_verified: false,
        };

        if !trailing.is_empty() {
            engine.read_post_ch_handshake(trailing)?;
        }
        Ok(engine)
    }

    fn read_post_ch_handshake(
        &mut self,
        buf: &[u8],
    ) -> std::result::Result<bool, quinn_proto::TransportError> {
        if buf.is_empty() {
            return Ok(false);
        }
        if self.post_ch_buf.len().saturating_add(buf.len()) > 8192 {
            return Err(quinn_proto::TransportError {
                code: quinn::TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
                frame: None,
                reason: "QUIC ECH post-ClientHello handshake buffer exceeded".into(),
            });
        }
        self.post_ch_buf.extend_from_slice(buf);

        while self.post_ch_buf.len() >= 4 {
            if self.client_finished_verified {
                return Err(quinn_proto::TransportError {
                    code: quinn::TransportErrorCode::crypto(0x0a),
                    frame: None,
                    reason: "unexpected handshake message after Client Finished".into(),
                });
            }
            let msg_type = self.post_ch_buf[0];
            let msg_len = ((self.post_ch_buf[1] as usize) << 16)
                | ((self.post_ch_buf[2] as usize) << 8)
                | (self.post_ch_buf[3] as usize);
            if msg_type != 0x14 || msg_len != self.expected_client_finished.len() {
                return Err(quinn_proto::TransportError {
                    code: quinn::TransportErrorCode::crypto(0x0a),
                    frame: None,
                    reason: "expected TLS 1.3 Client Finished in QUIC Handshake space".into(),
                });
            }
            if self.post_ch_buf.len() < 4 + msg_len {
                break;
            }
            let mut diff = 0u8;
            for (&a, &b) in self.post_ch_buf[4..4 + msg_len]
                .iter()
                .zip(self.expected_client_finished.iter())
            {
                diff |= a ^ b;
            }
            if diff != 0 {
                return Err(quinn_proto::TransportError {
                    code: quinn::TransportErrorCode::crypto(0x33),
                    frame: None,
                    reason: "QUIC ECH Client Finished verify_data mismatch".into(),
                });
            }
            self.post_ch_buf.drain(..4 + msg_len);
            self.client_finished_verified = true;
        }
        Ok(false)
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<quinn::crypto::Keys> {
        match self.write_stage {
            QuicServerWriteStage::EmitServerHello => {
                buf.extend_from_slice(&self.server_hello_hs);
                self.write_stage = QuicServerWriteStage::EmitEncryptedFlight;
                self.handshake_keys.take()
            }
            QuicServerWriteStage::EmitEncryptedFlight => {
                buf.extend_from_slice(&self.encrypted_flight_hs);
                self.write_stage = QuicServerWriteStage::Done;
                self.initial_1rtt_keys.take()
            }
            QuicServerWriteStage::Done => None,
        }
    }

    fn next_1rtt_keys(
        &mut self,
    ) -> Option<quinn::crypto::KeyPair<Box<dyn quinn::crypto::PacketKey>>> {
        if !matches!(self.write_stage, QuicServerWriteStage::Done) {
            return None;
        }
        let next_cli =
            advance_quic_1rtt_secret(self.version, self.suite, &self.client_app_secret).ok()?;
        let next_srv =
            advance_quic_1rtt_secret(self.version, self.suite, &self.server_app_secret).ok()?;
        let local_pkt = derive_quic_packet_protector(self.version, self.suite, &next_srv).ok()?;
        let remote_pkt = derive_quic_packet_protector(self.version, self.suite, &next_cli).ok()?;
        self.client_app_secret = next_cli;
        self.server_app_secret = next_srv;
        Some(quinn::crypto::KeyPair {
            local: Box::new(local_pkt),
            remote: Box::new(remote_pkt),
        })
    }
}

/// QUIC server TLS configuration wrapper supporting native RFC 9849 + RFC 9001 ECH handshakes.
///
/// When an incoming QUIC `ClientHelloOuter` matches one of [`EchServerInterceptor`]'s HPKE keys,
/// [`EchQuicSession`] switches to the native QUIC TLS 1.3 engine over `ClientHelloInner` with
/// authentic `ServerHello.random[24..32]` `ech accept confirmation`; ordinary non-ECH connections
/// delegate transparently to the underlying `quinn::crypto::rustls::QuicServerConfig`.
pub struct EchQuicServerConfig {
    inner: std::sync::Arc<quinn::crypto::rustls::QuicServerConfig>,
    ech: std::sync::Arc<EchServerInterceptor>,
    rustls_cfg: Option<std::sync::Arc<rustls::ServerConfig>>,
    explicit_creds: Option<EchTls13Credentials>,
    explicit_alpns: Option<Vec<Vec<u8>>>,
    probed_leaf_cert_der: Option<Vec<u8>>,
    probed_accepts_h3: bool,
}

impl EchQuicServerConfig {
    pub fn new(
        inner: std::sync::Arc<quinn::crypto::rustls::QuicServerConfig>,
        ech: std::sync::Arc<EchServerInterceptor>,
    ) -> Self {
        let (probed_leaf_cert_der, probed_accepts_h3) =
            probe_quic_server_config_cert_and_h3(&inner);
        Self {
            inner,
            ech,
            rustls_cfg: None,
            explicit_creds: None,
            explicit_alpns: None,
            probed_leaf_cert_der,
            probed_accepts_h3,
        }
    }

    /// Binds an explicit `&rustls::ServerConfig` (resolving its [`EchTls13Credentials`] via
    /// `cert_resolver` identity even across `ServerConfig::clone()`) for multi-node isolation.
    pub fn with_tls_config(mut self, tls_cfg: &rustls::ServerConfig) -> Self {
        let mut alpns = tls_cfg.alpn_protocols.clone();
        if self.probed_accepts_h3 && !alpns.iter().any(|p| p == b"h3") {
            alpns.insert(0, b"h3".to_vec());
        }
        self.explicit_alpns = Some(alpns);
        if let Some(creds) = lookup_ech_credentials_for_tls_config(tls_cfg) {
            self.explicit_creds = Some(creds);
        }
        self
    }

    /// Attaches an `Arc<rustls::ServerConfig>` directly for credential and ALPN resolution.
    pub fn with_rustls_config(mut self, rustls_cfg: std::sync::Arc<rustls::ServerConfig>) -> Self {
        let mut alpns = rustls_cfg.alpn_protocols.clone();
        if self.probed_accepts_h3 && !alpns.iter().any(|p| p == b"h3") {
            alpns.insert(0, b"h3".to_vec());
        }
        self.explicit_alpns = Some(alpns);
        if let Some(creds) = lookup_ech_server_credentials(&rustls_cfg) {
            self.explicit_creds = Some(creds);
        }
        self.rustls_cfg = Some(rustls_cfg);
        self
    }

    fn resolve_credentials_and_alpns(&self) -> (Option<EchTls13Credentials>, Vec<Vec<u8>>) {
        let creds = self
            .explicit_creds
            .clone()
            .or_else(|| {
                self.rustls_cfg
                    .as_ref()
                    .and_then(lookup_ech_server_credentials)
            })
            .or_else(|| {
                lookup_ech_credentials_by_leaf_cert_or_latest(
                    self.probed_leaf_cert_der.as_deref(),
                )
                .map(|(c, _)| c)
            });

        let mut alpns = if let Some(ref exp) = self.explicit_alpns {
            exp.clone()
        } else if let Some(ref cfg) = self.rustls_cfg {
            cfg.alpn_protocols.clone()
        } else if let Some((_, reg_alpns)) =
            lookup_ech_credentials_by_leaf_cert_or_latest(self.probed_leaf_cert_der.as_deref())
        {
            reg_alpns
        } else {
            Vec::new()
        };

        if self.probed_accepts_h3 && !alpns.iter().any(|p| p == b"h3") {
            alpns.insert(0, b"h3".to_vec());
        }
        if alpns.is_empty() {
            alpns.push(b"h3".to_vec());
        }
        (creds, alpns)
    }
}

impl quinn::crypto::ServerConfig for EchQuicServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &quinn::ConnectionId,
    ) -> std::result::Result<quinn::crypto::Keys, quinn::crypto::UnsupportedVersion> {
        quinn::crypto::ServerConfig::initial_keys(self.inner.as_ref(), version, dst_cid)
    }

    fn retry_tag(
        &self,
        version: u32,
        orig_dst_cid: &quinn::ConnectionId,
        packet: &[u8],
    ) -> [u8; 16] {
        quinn::crypto::ServerConfig::retry_tag(self.inner.as_ref(), version, orig_dst_cid, packet)
    }

    fn start_session(
        self: std::sync::Arc<Self>,
        version: u32,
        params: &quinn_proto::transport_parameters::TransportParameters,
    ) -> Box<dyn quinn::crypto::Session> {
        let mut local_tp_bytes = Vec::with_capacity(128);
        params.write(&mut local_tp_bytes);
        let (creds, alpn_protocols) = self.resolve_credentials_and_alpns();
        let inner_sess =
            quinn::crypto::ServerConfig::start_session(self.inner.clone(), version, params);
        Box::new(EchQuicSession {
            inner: inner_sess,
            ech: std::sync::Arc::clone(&self.ech),
            version,
            creds,
            alpn_protocols,
            local_tp_bytes,
            mode: EchQuicMode::Undecided {
                ch_in_buf: Vec::new(),
            },
        })
    }
}

enum EchQuicMode {
    Undecided { ch_in_buf: Vec<u8> },
    Passthrough,
    NativeEch(Box<NativeEchQuicEngine>),
}

struct EchQuicSession {
    inner: Box<dyn quinn::crypto::Session>,
    ech: std::sync::Arc<EchServerInterceptor>,
    version: u32,
    creds: Option<EchTls13Credentials>,
    alpn_protocols: Vec<Vec<u8>>,
    local_tp_bytes: Vec<u8>,
    mode: EchQuicMode,
}

impl quinn::crypto::Session for EchQuicSession {
    fn initial_keys(&self, dst_cid: &quinn::ConnectionId, side: quinn::Side) -> quinn::crypto::Keys {
        self.inner.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
        match &self.mode {
            EchQuicMode::Undecided { .. } => None,
            EchQuicMode::Passthrough => self.inner.handshake_data(),
            EchQuicMode::NativeEch(eng) => Some(Box::new(quinn::crypto::rustls::HandshakeData {
                protocol: eng.negotiated_alpn.clone(),
                server_name: eng.inner_sni.clone(),
            })),
        }
    }

    fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
        match &self.mode {
            EchQuicMode::Undecided { .. } | EchQuicMode::NativeEch(_) => None,
            EchQuicMode::Passthrough => self.inner.peer_identity(),
        }
    }

    fn early_crypto(
        &self,
    ) -> Option<(
        Box<dyn quinn::crypto::HeaderKey>,
        Box<dyn quinn::crypto::PacketKey>,
    )> {
        match &self.mode {
            EchQuicMode::Undecided { .. } | EchQuicMode::NativeEch(_) => None,
            EchQuicMode::Passthrough => self.inner.early_crypto(),
        }
    }

    fn early_data_accepted(&self) -> Option<bool> {
        match &self.mode {
            EchQuicMode::Undecided { .. } => None,
            EchQuicMode::NativeEch(_) => Some(false),
            EchQuicMode::Passthrough => self.inner.early_data_accepted(),
        }
    }

    fn is_handshaking(&self) -> bool {
        match &self.mode {
            EchQuicMode::Undecided { .. } => true,
            EchQuicMode::Passthrough => self.inner.is_handshaking(),
            EchQuicMode::NativeEch(eng) => !eng.client_finished_verified,
        }
    }

    fn read_handshake(
        &mut self,
        buf: &[u8],
    ) -> std::result::Result<bool, quinn_proto::TransportError> {
        match &mut self.mode {
            EchQuicMode::Passthrough => return self.inner.read_handshake(buf),
            EchQuicMode::NativeEch(eng) => return eng.read_post_ch_handshake(buf),
            EchQuicMode::Undecided { ch_in_buf } => {
                ch_in_buf.extend_from_slice(buf);
                if ch_in_buf.len() < 4 {
                    return Ok(false);
                }
                if ch_in_buf[0] != 0x01 {
                    let raw = std::mem::take(ch_in_buf);
                    self.mode = EchQuicMode::Passthrough;
                    return self.inner.read_handshake(&raw);
                }
                let hs_len = ((ch_in_buf[1] as usize) << 16)
                    | ((ch_in_buf[2] as usize) << 8)
                    | (ch_in_buf[3] as usize);
                if ch_in_buf.len() < 4 + hs_len {
                    if ch_in_buf.len() > 65536 {
                        return Err(quinn_proto::TransportError {
                            code: quinn::TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
                            frame: None,
                            reason: "ech client hello too large".into(),
                        });
                    }
                    return Ok(false);
                }
            }
        }

        let raw = match std::mem::replace(&mut self.mode, EchQuicMode::Passthrough) {
            EchQuicMode::Undecided { ch_in_buf } => ch_in_buf,
            _ => unreachable!(),
        };

        match self.ech.try_decrypt_client_hello_handshake(&raw) {
            Ok(Some(ch_inner_with_trailing)) => {
                if let Some(ref creds) = self.creds {
                    let engine = NativeEchQuicEngine::from_client_hello_inner(
                        self.version,
                        &ch_inner_with_trailing,
                        creds,
                        &self.alpn_protocols,
                        &self.local_tp_bytes,
                    )?;
                    self.mode = EchQuicMode::NativeEch(Box::new(engine));
                    Ok(true)
                } else {
                    tracing::warn!(
                        "QUIC ECH ClientHelloInner decrypted but server private key credentials are not registered; falling back to outer ClientHello"
                    );
                    self.inner.read_handshake(&raw)
                }
            }
            Ok(None) => self.inner.read_handshake(&raw),
            Err(_) => Err(quinn_proto::TransportError {
                code: quinn::TransportErrorCode::crypto(0x32),
                frame: None,
                reason: "invalid ECH ClientHello".into(),
            }),
        }
    }

    fn transport_parameters(
        &self,
    ) -> std::result::Result<
        Option<quinn_proto::transport_parameters::TransportParameters>,
        quinn_proto::TransportError,
    > {
        match &self.mode {
            EchQuicMode::Undecided { .. } => Ok(None),
            EchQuicMode::Passthrough => self.inner.transport_parameters(),
            EchQuicMode::NativeEch(eng) => Ok(Some(eng.peer_transport_params.clone())),
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<quinn::crypto::Keys> {
        match &mut self.mode {
            EchQuicMode::Undecided { .. } => None,
            EchQuicMode::Passthrough => self.inner.write_handshake(buf),
            EchQuicMode::NativeEch(eng) => eng.write_handshake(buf),
        }
    }

    fn next_1rtt_keys(
        &mut self,
    ) -> Option<quinn::crypto::KeyPair<Box<dyn quinn::crypto::PacketKey>>> {
        match &mut self.mode {
            EchQuicMode::Undecided { .. } => None,
            EchQuicMode::Passthrough => self.inner.next_1rtt_keys(),
            EchQuicMode::NativeEch(eng) => eng.next_1rtt_keys(),
        }
    }

    fn is_valid_retry(
        &self,
        orig_dst_cid: &quinn::ConnectionId,
        header: &[u8],
        payload: &[u8],
    ) -> bool {
        self.inner.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> std::result::Result<(), quinn::crypto::ExportKeyingMaterialError> {
        match &self.mode {
            EchQuicMode::Undecided { .. } => Err(quinn::crypto::ExportKeyingMaterialError),
            EchQuicMode::Passthrough => self.inner.export_keying_material(output, label, context),
            EchQuicMode::NativeEch(eng) => tls13_export_keying_material(
                eng.suite,
                &eng.exporter_master_secret,
                output,
                label,
                context,
            ),
        }
    }
}

struct RawTlsExt<'a> {
    ext_type: u16,
    data: &'a [u8],
    data_offset_in_body: usize,
}

struct ParsedChBody<'a> {
    legacy_version: [u8; 2],
    random: [u8; 32],
    session_id: &'a [u8],
    cipher_suites: &'a [u8],
    compression_methods: &'a [u8],
    extensions: Vec<RawTlsExt<'a>>,
    consumed_len: usize,
}

fn parse_client_hello_body(body: &[u8]) -> Result<ParsedChBody<'_>> {
    if body.len() < 38 {
        bail!("ClientHello body too short");
    }
    let legacy_version = [body[0], body[1]];
    let mut random = [0u8; 32];
    random.copy_from_slice(&body[2..34]);

    let sid_len = body[34] as usize;
    let mut c = 35;
    if body.len() < c + sid_len + 2 {
        bail!("truncated ClientHello session_id");
    }
    let session_id = &body[c..c + sid_len];
    c += sid_len;

    let cs_len = u16::from_be_bytes([body[c], body[c + 1]]) as usize;
    c += 2;
    if body.len() < c + cs_len + 1 {
        bail!("truncated ClientHello cipher_suites");
    }
    let cipher_suites = &body[c..c + cs_len];
    c += cs_len;

    let comp_len = body[c] as usize;
    c += 1;
    if body.len() < c + comp_len + 2 {
        bail!("truncated ClientHello compression_methods");
    }
    let compression_methods = &body[c..c + comp_len];
    c += comp_len;

    let exts_len = u16::from_be_bytes([body[c], body[c + 1]]) as usize;
    c += 2;
    if body.len() < c + exts_len {
        bail!("truncated ClientHello extensions");
    }

    let exts_end = c + exts_len;
    let mut extensions = Vec::new();
    while c < exts_end {
        if exts_end - c < 4 {
            bail!("truncated TLS extension header");
        }
        let ext_type = u16::from_be_bytes([body[c], body[c + 1]]);
        let elen = u16::from_be_bytes([body[c + 2], body[c + 3]]) as usize;
        c += 4;
        if exts_end - c < elen {
            bail!("truncated TLS extension payload");
        }
        extensions.push(RawTlsExt {
            ext_type,
            data: &body[c..c + elen],
            data_offset_in_body: c,
        });
        c += elen;
    }

    Ok(ParsedChBody {
        legacy_version,
        random,
        session_id,
        cipher_suites,
        compression_methods,
        extensions,
        consumed_len: exts_end,
    })
}

/// Reconstructs `ClientHelloInner` from `EncodedClientHelloInner` + `ClientHelloOuter` per RFC 9849 §5.1.
fn reconstruct_client_hello_inner_body(
    encoded_inner: &[u8],
    outer: &ParsedChBody<'_>,
) -> Result<Vec<u8>> {
    let inner = parse_client_hello_body(encoded_inner)?;
    if !inner.session_id.is_empty() {
        bail!("EncodedClientHelloInner must have empty legacy_session_id");
    }
    // Verify trailing ECH padding bytes after `EncodedClientHelloInner` are all `0x00` (RFC 9849 §5.1).
    if encoded_inner[inner.consumed_len..].iter().any(|&b| b != 0) {
        bail!("non-zero ECH padding byte in EncodedClientHelloInner");
    }

    let mut expanded_exts = BytesMut::with_capacity(512);
    let mut has_inner_ech_marker = false;
    let mut outer_cursor = 0usize;

    for ext in &inner.extensions {
        if ext.ext_type == TLS_EXT_ECH {
            if ext.data != [0x01] {
                bail!("ClientHelloInner ECH extension must equal inner marker [0x01]");
            }
            has_inner_ech_marker = true;
            expanded_exts.put_u16(TLS_EXT_ECH);
            expanded_exts.put_u16(1);
            expanded_exts.put_u8(0x01);
        } else if ext.ext_type == TLS_EXT_ECH_OUTER_EXTENSIONS {
            // `OuterExtensions` (`0xFD00`): `[len_bytes: u8][ext_type_0: u16]...` referenced linearly in order!
            if ext.data.is_empty() {
                bail!("empty ech_outer_extensions");
            }
            let list_bytes = ext.data[0] as usize;
            if list_bytes == 0 || list_bytes % 2 != 0 || ext.data.len() != 1 + list_bytes {
                bail!("malformed ech_outer_extensions list length");
            }
            for pair in ext.data[1..].chunks_exact(2) {
                let wanted_type = u16::from_be_bytes([pair[0], pair[1]]);
                if wanted_type == TLS_EXT_ECH {
                    bail!("ech_outer_extensions cannot reference encrypted_client_hello (0xFE0D)");
                }
                let found_pos = outer.extensions[outer_cursor..]
                    .iter()
                    .position(|oe| oe.ext_type == wanted_type)
                    .ok_or_else(|| {
                        anyhow!(
                            "ech_outer_extensions referenced missing/out-of-order extension 0x{wanted_type:04x}"
                        )
                    })?;
                let matched = &outer.extensions[outer_cursor + found_pos];
                outer_cursor += found_pos + 1;

                expanded_exts.put_u16(matched.ext_type);
                expanded_exts.put_u16(matched.data.len() as u16);
                expanded_exts.put_slice(matched.data);
            }
        } else {
            expanded_exts.put_u16(ext.ext_type);
            expanded_exts.put_u16(ext.data.len() as u16);
            expanded_exts.put_slice(ext.data);
        }
    }

    if !has_inner_ech_marker {
        bail!("EncodedClientHelloInner missing required inner ECH marker extension");
    }

    let mut out = BytesMut::with_capacity(128 + expanded_exts.len());
    out.put_slice(&inner.legacy_version);
    out.put_slice(&inner.random);
    // Copy `legacy_session_id` from `ClientHelloOuter`!
    out.put_u8(outer.session_id.len() as u8);
    out.put_slice(outer.session_id);
    out.put_u16(inner.cipher_suites.len() as u16);
    out.put_slice(inner.cipher_suites);
    out.put_u8(inner.compression_methods.len() as u8);
    out.put_slice(inner.compression_methods);
    out.put_u16(expanded_exts.len() as u16);
    out.put_slice(&expanded_exts);

    Ok(out.to_vec())
}

/// Client-side helper constructing an RFC 9849 `ClientHelloOuter` TLS record encapsulating `inner_sni`
/// with `ech_outer_extensions` (`0xFD00`) compression and HPKE encryption (used by ECH client & unit tests).
pub fn build_ech_client_hello_outer(
    entry: &EchConfigEntry,
    inner_sni: &str,
    outer_session_id: &[u8; 32],
    shared_alpn_ext_payload: &[u8],
) -> Result<(Vec<u8>, [u8; 32])> {
    let mut inner_random = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut inner_random);
    let mut outer_random = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut outer_random);

    let suites: &[u8] = &[0x13, 0x01, 0x13, 0x03]; // TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256

    // Build `EncodedClientHelloInner` (empty session_id, real `inner_sni`, `0xFE0D = [0x01]`, `0xFD00 = [ALPN 0x0010]`)
    let mut inner_exts = BytesMut::new();
    // Inner SNI (0x0000)
    let ib = inner_sni.as_bytes();
    inner_exts.put_u16(0x0000);
    inner_exts.put_u16((5 + ib.len()) as u16);
    inner_exts.put_u16((3 + ib.len()) as u16);
    inner_exts.put_u8(0x00);
    inner_exts.put_u16(ib.len() as u16);
    inner_exts.put_slice(ib);
    // Inner ECH marker (0xFE0D -> [0x01])
    inner_exts.put_u16(TLS_EXT_ECH);
    inner_exts.put_u16(1);
    inner_exts.put_u8(0x01);
    // OuterExtensions (0xFD00) referencing ALPN (0x0010) + SupportedVersions (0x002B) from Outer!
    inner_exts.put_u16(TLS_EXT_ECH_OUTER_EXTENSIONS);
    inner_exts.put_u16(5);
    inner_exts.put_u8(4);
    inner_exts.put_u16(0x0010);
    inner_exts.put_u16(0x002B);

    let mut encoded_inner = BytesMut::new();
    encoded_inner.put_u16(0x0303);
    encoded_inner.put_slice(&inner_random);
    encoded_inner.put_u8(0); // empty session_id in EncodedClientHelloInner
    encoded_inner.put_u16(suites.len() as u16);
    encoded_inner.put_slice(suites);
    encoded_inner.put_u8(1);
    encoded_inner.put_u8(0x00);
    encoded_inner.put_u16(inner_exts.len() as u16);
    encoded_inner.put_slice(&inner_exts);
    // 16 bytes of zero ECH padding
    encoded_inner.put_bytes(0, 16);

    let ct_len = encoded_inner.len() + 16; // AES-128-GCM tag = 16B

    // Build `ClientHelloOuter` body with zeroed ECH payload first to obtain exact `ClientHelloOuterAAD`
    let mut outer_exts = BytesMut::new();
    let ob = entry.public_name.as_bytes();
    outer_exts.put_u16(0x0000);
    outer_exts.put_u16((5 + ob.len()) as u16);
    outer_exts.put_u16((3 + ob.len()) as u16);
    outer_exts.put_u8(0x00);
    outer_exts.put_u16(ob.len() as u16);
    outer_exts.put_slice(ob);

    // ALPN (0x0010)
    outer_exts.put_u16(0x0010);
    outer_exts.put_u16(shared_alpn_ext_payload.len() as u16);
    outer_exts.put_slice(shared_alpn_ext_payload);

    // SupportedVersions (0x002B -> TLS 1.3)
    outer_exts.put_slice(&[0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]);

    // Outer ECH extension placeholder (we fill `enc` and zero `payload` for AAD)
    let ech_ext_hdr_pos_in_exts = outer_exts.len();
    let ech_data_len = 1 + 2 + 2 + 1 + 2 + 32 + 2 + ct_len;
    outer_exts.put_u16(TLS_EXT_ECH);
    outer_exts.put_u16(ech_data_len as u16);
    outer_exts.put_u8(0x00); // outer
    outer_exts.put_u16(HPKE_KDF_HKDF_SHA256);
    outer_exts.put_u16(HPKE_AEAD_AES_128_GCM);
    outer_exts.put_u8(entry.config_id);
    outer_exts.put_u16(32);
    outer_exts.put_bytes(0, 32); // placeholder for `enc`
    outer_exts.put_u16(ct_len as u16);
    outer_exts.put_bytes(0, ct_len); // zeroed payload for AAD

    let mut outer_body = BytesMut::new();
    outer_body.put_u16(0x0303);
    outer_body.put_slice(&outer_random);
    outer_body.put_u8(32);
    outer_body.put_slice(outer_session_id);
    outer_body.put_u16(suites.len() as u16);
    outer_body.put_slice(suites);
    outer_body.put_u8(1);
    outer_body.put_u8(0x00);
    let exts_start_in_body = outer_body.len() + 2;
    outer_body.put_u16(outer_exts.len() as u16);
    outer_body.put_slice(&outer_exts);

    // Sample HPKE `enc` first, write `enc` into `outer_body` BEFORE sealing so `aad` contains real `enc`!
    let (enc, shared_secret) = hpke::dhkem_x25519_encap(&entry.pk_x25519)?;
    let enc_offset = exts_start_in_body + ech_ext_hdr_pos_in_exts + 4 + 8;
    outer_body[enc_offset..enc_offset + 32].copy_from_slice(&enc);

    let info = entry.hpke_info();
    let mut hpke_ctx = hpke::HpkeAeadContext::key_schedule_base(
        HPKE_KDF_HKDF_SHA256,
        HPKE_AEAD_AES_128_GCM,
        &shared_secret,
        &info,
    )?;
    let ciphertext = hpke_ctx.seal(&outer_body, &encoded_inner)?;
    let payload_offset = enc_offset + 32 + 2;
    outer_body[payload_offset..payload_offset + ct_len].copy_from_slice(&ciphertext);

    let hs_len = outer_body.len();
    let mut rec = Vec::with_capacity(9 + hs_len);
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&((4 + hs_len) as u16).to_be_bytes());
    rec.push(0x01);
    rec.push(((hs_len >> 16) & 0xFF) as u8);
    rec.push(((hs_len >> 8) & 0xFF) as u8);
    rec.push((hs_len & 0xFF) as u8);
    rec.extend_from_slice(&outer_body);

    let _ = hpke_seal_base;
    Ok((rec, inner_random))
}

fn map_wire_named_group(code: u16) -> Option<NamedGroup> {
    match code {
        0x001D => Some(NamedGroup::X25519),
        0x0017 => Some(NamedGroup::secp256r1),
        0x0018 => Some(NamedGroup::secp384r1),
        _ => None,
    }
}

fn map_tls13_sig_scheme(code: u16) -> Option<SignatureScheme> {
    match code {
        0x0403 => Some(SignatureScheme::ECDSA_NISTP256_SHA256),
        0x0503 => Some(SignatureScheme::ECDSA_NISTP384_SHA384),
        0x0603 => Some(SignatureScheme::ECDSA_NISTP521_SHA512),
        0x0807 => Some(SignatureScheme::ED25519),
        0x0808 => Some(SignatureScheme::ED448),
        0x0804 => Some(SignatureScheme::RSA_PSS_SHA256),
        0x0805 => Some(SignatureScheme::RSA_PSS_SHA384),
        0x0806 => Some(SignatureScheme::RSA_PSS_SHA512),
        _ => None,
    }
}

fn sig_scheme_to_u16(scheme: SignatureScheme) -> Result<u16> {
    match scheme {
        SignatureScheme::ECDSA_NISTP256_SHA256 => Ok(0x0403),
        SignatureScheme::ECDSA_NISTP384_SHA384 => Ok(0x0503),
        SignatureScheme::ECDSA_NISTP521_SHA512 => Ok(0x0603),
        SignatureScheme::ED25519 => Ok(0x0807),
        SignatureScheme::ED448 => Ok(0x0808),
        SignatureScheme::RSA_PSS_SHA256 => Ok(0x0804),
        SignatureScheme::RSA_PSS_SHA384 => Ok(0x0805),
        SignatureScheme::RSA_PSS_SHA512 => Ok(0x0806),
        other => bail!("unsupported TLS 1.3 CertificateVerify signature scheme {other:?}"),
    }
}

/// Completed native RFC 9849 TLS 1.3 ECH server handshake result.
pub struct NativeEchTls13ServerOutput {
    pub stream: BoxStream,
    pub inner_sni: Option<String>,
    pub negotiated_alpn: Option<String>,
    pub vision_ctrl: std::sync::Arc<VisionDirectControl>,
}

/// Executes a full native RFC 9849 + RFC 8446 TLS 1.3 server handshake for an HPKE-decapsulated
/// `ClientHelloInner` (`ch_inner_hs`).
///
/// Computes the 8-byte RFC 9849 §7.2 `accept_confirmation` tag and writes it into
/// `ServerHello.random[24..32]` **before** deriving `HandshakeTrafficSecret`, `CertificateVerify`,
/// `Finished`, and `ApplicationTrafficSecret`, supporting:
/// - Cipher suites: `0x1301` (`TLS_AES_128_GCM_SHA256`), `0x1302` (`TLS_AES_256_GCM_SHA384`),
///   `0x1303` (`TLS_CHACHA20_POLY1305_SHA256`)
/// - Key exchange: `X25519` (`0x001D`), `secp256r1` / P-256 (`0x0017`), `secp384r1` / P-384 (`0x0018`),
///   and post-quantum hybrid `X25519MLKEM768` (`0x11EC`)
/// - Certificate signing: ECDSA P-256/P-384, Ed25519, RSA-PSS via `rustls`'s `ring` provider
/// - ALPN negotiation and `VisionDirectControl` zero-copy raw TCP splice.
pub async fn complete_native_ech_tls13_server_handshake(
    mut stream: BoxStream,
    ch_inner_hs: &[u8],
    trailing_wire: Bytes,
    creds: &EchTls13Credentials,
    server_alpn_protocols: &[Vec<u8>],
) -> Result<NativeEchTls13ServerOutput> {
    if ch_inner_hs.len() < 42 || ch_inner_hs[0] != 0x01 {
        bail!("invalid ClientHelloInner handshake message");
    }
    let hs_len = ((ch_inner_hs[1] as usize) << 16)
        | ((ch_inner_hs[2] as usize) << 8)
        | (ch_inner_hs[3] as usize);
    if ch_inner_hs.len() < 4 + hs_len {
        bail!("truncated ClientHelloInner handshake body");
    }
    let ch_inner_exact = &ch_inner_hs[..4 + hs_len];
    let parsed = parse_client_hello_body(&ch_inner_exact[4..])?;

    let mut offered_suites = Vec::with_capacity(parsed.cipher_suites.len() / 2);
    for pair in parsed.cipher_suites.chunks_exact(2) {
        offered_suites.push(u16::from_be_bytes([pair[0], pair[1]]));
    }

    let mut inner_sni: Option<String> = None;
    let mut client_alpns: Vec<Vec<u8>> = Vec::new();
    let mut supports_tls13 = false;
    let mut client_sig_schemes: Vec<SignatureScheme> = Vec::new();
    let mut client_keyshares: Vec<(u16, &[u8])> = Vec::new();

    for ext in &parsed.extensions {
        match ext.ext_type {
            // server_name (0x0000)
            0x0000 if ext.data.len() >= 5 => {
                let nlen = u16::from_be_bytes([ext.data[3], ext.data[4]]) as usize;
                if ext.data[2] == 0x00
                    && ext.data.len() >= 5 + nlen
                    && let Ok(host) = std::str::from_utf8(&ext.data[5..5 + nlen])
                {
                    inner_sni = Some(host.to_string());
                }
            }
            // ALPN (0x0010)
            0x0010 if ext.data.len() >= 2 => {
                let list_len = u16::from_be_bytes([ext.data[0], ext.data[1]]) as usize;
                if ext.data.len() >= 2 + list_len {
                    let mut p = &ext.data[2..2 + list_len];
                    while !p.is_empty() {
                        let plen = p[0] as usize;
                        if plen == 0 || p.len() < 1 + plen {
                            break;
                        }
                        client_alpns.push(p[1..1 + plen].to_vec());
                        p = &p[1 + plen..];
                    }
                }
            }
            // supported_versions (0x002B)
            0x002B if !ext.data.is_empty() => {
                let vlen = ext.data[0] as usize;
                if vlen % 2 == 0 && ext.data.len() >= 1 + vlen {
                    for pair in ext.data[1..1 + vlen].chunks_exact(2) {
                        if u16::from_be_bytes([pair[0], pair[1]]) == 0x0304 {
                            supports_tls13 = true;
                        }
                    }
                }
            }
            // signature_algorithms (0x000D)
            0x000D if ext.data.len() >= 2 => {
                let slen = u16::from_be_bytes([ext.data[0], ext.data[1]]) as usize;
                if slen % 2 == 0 && ext.data.len() >= 2 + slen {
                    for pair in ext.data[2..2 + slen].chunks_exact(2) {
                        let code = u16::from_be_bytes([pair[0], pair[1]]);
                        if let Some(sc) = map_tls13_sig_scheme(code) {
                            client_sig_schemes.push(sc);
                        }
                    }
                }
            }
            // key_share (0x0033)
            0x0033 if ext.data.len() >= 2 => {
                let kslen = u16::from_be_bytes([ext.data[0], ext.data[1]]) as usize;
                if ext.data.len() >= 2 + kslen {
                    let mut ks = &ext.data[2..2 + kslen];
                    while ks.len() >= 4 {
                        let grp = u16::from_be_bytes([ks[0], ks[1]]);
                        let kl = u16::from_be_bytes([ks[2], ks[3]]) as usize;
                        if ks.len() < 4 + kl {
                            break;
                        }
                        client_keyshares.push((grp, &ks[4..4 + kl]));
                        ks = &ks[4 + kl..];
                    }
                }
            }
            _ => {}
        }
    }

    if !supports_tls13 {
        bail!("ECH ClientHelloInner did not advertise TLS 1.3 (0x0304)");
    }

    // 1. Negotiate TLS 1.3 cipher suite (`0x1301`, `0x1302`, `0x1303`)
    let suite = offered_suites
        .iter()
        .copied()
        .find(|&cs| {
            matches!(
                cs,
                TLS13_AES_128_GCM_SHA256
                    | TLS13_AES_256_GCM_SHA384
                    | TLS13_CHACHA20_POLY1305_SHA256
            )
        })
        .ok_or_else(|| anyhow!("ECH ClientHelloInner offered no supported TLS 1.3 cipher suite"))?;

    // 2. Negotiate ECDHE / PQ Hybrid KeyShare
    let provider = ring_crypto_provider();
    let mut negotiated_kex: Option<(u16, Vec<u8>, Vec<u8>)> = None;
    for &(group_code, peer_pub) in &client_keyshares {
        if group_code == TLS_GROUP_X25519_MLKEM768 && peer_pub.len() == HYBRID_PUBKEY_LEN {
            let mut pk_arr = [0u8; HYBRID_PUBKEY_LEN];
            pk_arr.copy_from_slice(peer_pub);
            if let Ok((ct, ss)) = MlKem768X25519::encapsulate(&pk_arr) {
                negotiated_kex = Some((group_code, ct.to_vec(), ss.to_vec()));
                break;
            }
        } else if let Some(named_grp) = map_wire_named_group(group_code)
            && let Some(kx) = provider.kx_groups.iter().find(|g| g.name() == named_grp)
        {
            let active = kx
                .start()
                .map_err(|e| anyhow!("TLS 1.3 ECH ECDHE start failed: {e}"))?;
            let srv_pub = active.pub_key().to_vec();
            let ss = active
                .complete(peer_pub)
                .map_err(|e| anyhow!("TLS 1.3 ECH ECDHE complete failed: {e}"))?;
            negotiated_kex = Some((group_code, srv_pub, ss.secret_bytes().to_vec()));
            break;
        }
    }
    let (selected_group, server_keyshare, shared_secret) = negotiated_kex.ok_or_else(|| {
        anyhow!("ECH ClientHelloInner offered no supported key_share (X25519 / P-256 / P-384 / X25519MLKEM768)")
    })?;

    // 3. Negotiate ALPN
    let negotiated_alpn: Option<String> =
        if !server_alpn_protocols.is_empty() && !client_alpns.is_empty() {
            let matched = server_alpn_protocols
                .iter()
                .find(|sa| client_alpns.iter().any(|ca| ca.as_slice() == sa.as_slice()))
                .ok_or_else(|| anyhow!("TLS 1.3 ECH no_application_protocol: ALPN mismatch"))?;
            Some(
                std::str::from_utf8(matched)
                    .map_err(|_| anyhow!("non-UTF8 negotiated ALPN"))?
                    .to_string(),
            )
        } else {
            None
        };

    // 4. Select TLS 1.3 CertificateVerify signer
    if client_sig_schemes.is_empty() {
        client_sig_schemes = vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
        ];
    }
    let signer = creds
        .signing_key
        .choose_scheme(&client_sig_schemes)
        .ok_or_else(|| {
            anyhow!("server private key incompatible with client TLS 1.3 signature_algorithms")
        })?;
    let scheme_u16 = sig_scheme_to_u16(signer.scheme())?;

    // 5. Build ServerHello with RFC 9849 §7.2 `accept_confirmation` in `random[24..32]` BEFORE key schedule!
    let mut server_random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut server_random[..24]);
    let sh_zeroed = build_tls13_server_hello_hs(
        &server_random,
        parsed.session_id,
        suite,
        selected_group,
        &server_keyshare,
    );
    let accept_confirm = compute_ech_accept_confirmation(ch_inner_exact, &sh_zeroed)?;
    server_random[24..32].copy_from_slice(&accept_confirm);
    let sh_hs = build_tls13_server_hello_hs(
        &server_random,
        parsed.session_id,
        suite,
        selected_group,
        &server_keyshare,
    );

    // 6. Initialize TLS 1.3 Handshake Key Schedule over `Transcript(ClientHelloInner || ServerHello_with_confirm)`
    let mut transcript = Vec::with_capacity(ch_inner_exact.len() + sh_hs.len() + 2048);
    transcript.extend_from_slice(ch_inner_exact);
    transcript.extend_from_slice(&sh_hs);

    let schedule = Tls13HandshakeSchedule::new(suite, &shared_secret, &transcript)?;
    let mut srv_hs_cipher =
        Tls13RecordCipher::from_traffic_secret(suite, &schedule.server_hs_traffic)?;
    let mut cli_hs_cipher =
        Tls13RecordCipher::from_traffic_secret(suite, &schedule.client_hs_traffic)?;

    let ee_hs = build_encrypted_extensions_hs(negotiated_alpn.as_deref());
    transcript.extend_from_slice(&ee_hs);

    let cert_hs = build_certificate_chain_hs(&creds.cert_chain);
    transcript.extend_from_slice(&cert_hs);

    let cert_thash = tls13_transcript_hash(suite, &transcript)?;
    let cv_input = build_server_cert_verify_input(&cert_thash);
    let signature = signer
        .sign(&cv_input)
        .map_err(|e| anyhow!("TLS 1.3 ECH CertificateVerify signing failed: {e}"))?;
    let cv_hs = build_certificate_verify_with_scheme_hs(scheme_u16, &signature);
    transcript.extend_from_slice(&cv_hs);

    let pre_fin_thash = tls13_transcript_hash(suite, &transcript)?;
    let srv_fin_verify = Tls13HandshakeSchedule::compute_finished_verify_data_for_suite(
        suite,
        &schedule.server_hs_traffic,
        &pre_fin_thash,
    )?;
    let srv_fin_hs = build_finished_hs(&srv_fin_verify);
    transcript.extend_from_slice(&srv_fin_hs);

    let through_srv_fin_thash = tls13_transcript_hash(suite, &transcript)?;

    // 7. Emit ServerHello + ChangeCipherSpec + Encrypted(EE, Certificate, CertificateVerify, Finished)
    let mut flight = BytesMut::with_capacity(256 + cert_hs.len() + cv_hs.len());
    flight.put_u8(0x16);
    flight.put_u16(0x0303);
    flight.put_u16(sh_hs.len() as u16);
    flight.put_slice(&sh_hs);
    flight.put_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

    srv_hs_cipher.encrypt_record(0x16, &ee_hs, 0, &mut flight)?;
    srv_hs_cipher.encrypt_record(0x16, &cert_hs, 0, &mut flight)?;
    srv_hs_cipher.encrypt_record(0x16, &cv_hs, 0, &mut flight)?;
    srv_hs_cipher.encrypt_record(0x16, &srv_fin_hs, 0, &mut flight)?;

    stream.write_all(&flight).await?;
    stream.flush().await?;

    // 8. Read & verify Client Finished
    let expected_cli_fin = Tls13HandshakeSchedule::compute_finished_verify_data_for_suite(
        suite,
        &schedule.client_hs_traffic,
        &through_srv_fin_thash,
    )?;
    let mut rbuf = SlidingReadBuf::with_capacity(4096);
    if !trailing_wire.is_empty() {
        rbuf.extend_from_slice(&trailing_wire);
    }
    let mut cli_hs_buf = BytesMut::with_capacity(64);
    let mut cli_fin_verified = false;

    while !cli_fin_verified {
        let rec_hdr: [u8; 5] = rbuf.fill_exact(&mut stream, 5).await?.try_into().unwrap();
        let rlen = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
        rbuf.fill_exact(&mut stream, 5 + rlen).await?;

        if rec_hdr[0] == 0x14 {
            rbuf.consume(5 + rlen);
            continue;
        }
        if rec_hdr[0] != 0x17 {
            bail!(
                "expected encrypted TLS 1.3 Client Finished record (0x17), got 0x{:02x}",
                rec_hdr[0]
            );
        }
        let mut ct = rbuf.as_slice()[5..5 + rlen].to_vec();
        rbuf.consume(5 + rlen);

        let (inner_type, plain) = cli_hs_cipher.decrypt_record(&rec_hdr, &mut ct)?;
        if inner_type == 0x15 {
            bail!("client aborted ECH TLS 1.3 handshake with TLS alert");
        }
        if inner_type != 0x16 {
            bail!("unexpected inner TLS 1.3 record type 0x{inner_type:02x} before Client Finished");
        }
        cli_hs_buf.extend_from_slice(&plain);

        while cli_hs_buf.len() >= 4 {
            let msg_type = cli_hs_buf[0];
            let msg_len = ((cli_hs_buf[1] as usize) << 16)
                | ((cli_hs_buf[2] as usize) << 8)
                | (cli_hs_buf[3] as usize);
            if msg_type != 0x14 || msg_len != expected_cli_fin.len() {
                bail!("unexpected handshake message 0x{msg_type:02x} (expected Client Finished)");
            }
            if cli_hs_buf.len() < 4 + msg_len {
                break;
            }
            let msg = cli_hs_buf.split_to(4 + msg_len);
            let mut diff = 0u8;
            for i in 0..expected_cli_fin.len() {
                diff |= msg[4 + i] ^ expected_cli_fin[i];
            }
            if diff != 0 {
                bail!("TLS 1.3 ECH Client Finished verify_data mismatch");
            }
            cli_fin_verified = true;
        }
    }

    if !cli_hs_buf.is_empty() {
        bail!("unexpected trailing handshake bytes after Client Finished");
    }

    let (cli_app_cipher, srv_app_cipher) =
        schedule.derive_application_ciphers(&through_srv_fin_thash)?;
    let tls13_stream =
        RealityStream::new(stream, cli_app_cipher, srv_app_cipher, rbuf.take_remaining());
    let vision_ctrl = tls13_stream.direct_control();

    Ok(NativeEchTls13ServerOutput {
        stream: Box::new(tls13_stream),
        inner_sni,
        negotiated_alpn,
        vision_ctrl,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::tls::inbound::ech::confirm::{
        compute_ech_accept_confirmation, patch_server_hello_handshake_in_place,
        patch_server_hello_record_in_place,
    };

    #[test]
    fn test_rfc9849_ech_hpke_decapsulation_outer_extensions_and_confirmation() {
        let (entry, pem) = generate_ech_keypair(7, "cloudflare-ech.com");
        let interceptor = EchServerInterceptor::from_pem_or_base64(&pem).unwrap();
        assert_eq!(interceptor.keys().len(), 1);
        assert_eq!(interceptor.keys()[0].config_id, 7);

        let sid = [0xABu8; 32];
        let alpn_payload = &[0x00, 0x03, 0x02, b'h', b'2'];
        let (outer_rec, inner_random) = build_ech_client_hello_outer(
            &entry,
            "secret-proxy.internal.example",
            &sid,
            alpn_payload,
        )
        .unwrap();

        let (inner_rec, inner_hs) = interceptor
            .try_decrypt_client_hello_outer(&outer_rec)
            .unwrap()
            .expect("ECH decapsulation must succeed");

        // Verify reconstructed ClientHelloInner carries the inner SNI, outer session_id, and expanded ALPN!
        let parsed_inner = parse_client_hello_body(&inner_hs[4..]).unwrap();
        assert_eq!(parsed_inner.random, inner_random);
        assert_eq!(parsed_inner.session_id, &sid);
        assert!(
            parsed_inner
                .extensions
                .iter()
                .any(|e| e.ext_type == 0x0010 && e.data == alpn_payload),
            "OuterExtensions (0xFD00) must restore ALPN extension from ClientHelloOuter"
        );
        assert!(
            inner_rec
                .windows(b"secret-proxy.internal.example".len())
                .any(|w| w == b"secret-proxy.internal.example")
        );

        // Verify 8-byte ServerHello.random[24..32] ECH accept confirmation patching
        let mut fake_sh_rec = Vec::new();
        fake_sh_rec.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 74]); // 74B Handshake ServerHello
        fake_sh_rec.extend_from_slice(&[0x02, 0x00, 0x00, 70]); // ServerHello len=70
        fake_sh_rec.extend_from_slice(&[0x03, 0x03]); // legacy_version
        fake_sh_rec.extend_from_slice(&[0x11u8; 32]); // random (32B)
        fake_sh_rec.push(32);
        fake_sh_rec.extend_from_slice(&sid); // 32B echoed session_id
        fake_sh_rec.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        fake_sh_rec.push(0x00); // compression

        let expected_confirm =
            compute_ech_accept_confirmation(&inner_hs, &fake_sh_rec[5..]).unwrap();
        patch_server_hello_record_in_place(&inner_hs, &mut fake_sh_rec).unwrap();
        assert_eq!(&fake_sh_rec[35..43], &expected_confirm);

        // Verify raw QUIC CRYPTO handshake ECH decapsulation (`try_decrypt_client_hello_handshake`)
        let raw_quic_outer_hs = &outer_rec[5..];
        let quic_inner_hs = interceptor
            .try_decrypt_client_hello_handshake(raw_quic_outer_hs)
            .unwrap()
            .expect("QUIC CRYPTO ClientHello ECH decapsulation must succeed");
        assert_eq!(quic_inner_hs, inner_hs);

        let mut fake_quic_sh_hs = Vec::new();
        fake_quic_sh_hs.extend_from_slice(&[0x02, 0x00, 0x00, 70]);
        fake_quic_sh_hs.extend_from_slice(&[0x03, 0x03]);
        fake_quic_sh_hs.extend_from_slice(&[0x11u8; 32]);
        fake_quic_sh_hs.push(32);
        fake_quic_sh_hs.extend_from_slice(&sid);
        fake_quic_sh_hs.extend_from_slice(&[0x13, 0x01]);
        fake_quic_sh_hs.push(0x00);

        let patched =
            patch_server_hello_handshake_in_place(&quic_inner_hs, &mut fake_quic_sh_hs).unwrap();
        assert!(patched);
        assert_eq!(&fake_quic_sh_hs[30..38], &expected_confirm);
    }

    #[tokio::test]
    async fn test_real_tls13_ech_full_handshake_accept_confirmation_cert_verify_and_app_data() {
        use rustls::RootCertStore;
        use rustls::client::danger::ServerCertVerifier;
        use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        use crate::transport::reality::hello::parse_reality_server_hello;
        use crate::transport::tls::{
            TlsInbound, TlsInboundConfig, build_server_tls_config, ensure_rustls_crypto_provider,
            generate_self_signed_cert,
        };
        use crate::{ConnectionMeta, InboundTransportLayer};

        ensure_rustls_crypto_provider();
        let (certs, key) =
            generate_self_signed_cert(&["secret-inner.ech.local".to_string()]).unwrap();
        let srv_cfg =
            build_server_tls_config(certs.clone(), key, &["h2".to_string(), "http/1.1".to_string()])
                .unwrap();

        let (ech_entry, ech_pem) = generate_ech_keypair(19, "public-cover.example.com");
        let interceptor = EchServerInterceptor::from_pem_or_base64(&ech_pem).unwrap();
        let inbound = TlsInbound::new(TlsInboundConfig::new(srv_cfg).with_ech(Some(interceptor)));

        // Exercise ALL THREE TLS 1.3 cipher suites (`0x1301`, `0x1302` SHA-384, `0x1303`) AND both `X25519` (`0x001D`) and `P-256` (`0x0017`)!
        for (suite, group_code, named_group) in [
            (TLS13_AES_128_GCM_SHA256, 0x001Du16, NamedGroup::X25519),
            (TLS13_AES_256_GCM_SHA384, 0x0017u16, NamedGroup::secp256r1),
            (TLS13_CHACHA20_POLY1305_SHA256, 0x001Du16, NamedGroup::X25519),
        ] {
            let provider = ring_crypto_provider();
            let kx = provider
                .kx_groups
                .iter()
                .find(|g| g.name() == named_group)
                .unwrap();
            let cli_active_kx = kx.start().unwrap();
            let cli_pub = cli_active_kx.pub_key().to_vec();

            let mut inner_random = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut inner_random);
            let mut outer_random = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut outer_random);
            let mut outer_sid = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut outer_sid);

            let suites = suite.to_be_bytes();
            let alpn_payload: &[u8] = &[0x00, 0x03, 0x02, b'h', b'2'];
            let sig_algs_payload: &[u8] = &[0x00, 0x06, 0x04, 0x03, 0x05, 0x03, 0x08, 0x07];
            let mut ks_payload = BytesMut::new();
            ks_payload.put_u16((4 + cli_pub.len()) as u16);
            ks_payload.put_u16(group_code);
            ks_payload.put_u16(cli_pub.len() as u16);
            ks_payload.put_slice(&cli_pub);

            // Construct `EncodedClientHelloInner` referencing ALPN, SupportedVersions, SigAlgs, KeyShare via `0xFD00` OuterExtensions!
            let inner_host = b"secret-inner.ech.local";
            let mut inner_exts = BytesMut::new();
            inner_exts.put_u16(0x0000);
            inner_exts.put_u16((5 + inner_host.len()) as u16);
            inner_exts.put_u16((3 + inner_host.len()) as u16);
            inner_exts.put_u8(0x00);
            inner_exts.put_u16(inner_host.len() as u16);
            inner_exts.put_slice(inner_host);
            // Inner ECH marker `0xFE0D = [0x01]`
            inner_exts.put_u16(TLS_EXT_ECH);
            inner_exts.put_u16(1);
            inner_exts.put_u8(0x01);
            // `ech_outer_extensions` (`0xFD00`) -> `[0x0010, 0x002B, 0x000D, 0x0033]`
            inner_exts.put_u16(TLS_EXT_ECH_OUTER_EXTENSIONS);
            inner_exts.put_u16(9);
            inner_exts.put_u8(8);
            inner_exts.put_u16(0x0010);
            inner_exts.put_u16(0x002B);
            inner_exts.put_u16(0x000D);
            inner_exts.put_u16(0x0033);

            let mut encoded_inner = BytesMut::new();
            encoded_inner.put_u16(0x0303);
            encoded_inner.put_slice(&inner_random);
            encoded_inner.put_u8(0); // empty legacy_session_id in EncodedClientHelloInner
            encoded_inner.put_u16(2);
            encoded_inner.put_slice(&suites);
            encoded_inner.put_u8(1);
            encoded_inner.put_u8(0x00);
            encoded_inner.put_u16(inner_exts.len() as u16);
            encoded_inner.put_slice(&inner_exts);
            encoded_inner.put_bytes(0, 8); // ECH zero padding

            let ct_len = encoded_inner.len() + 16;

            // Build `ClientHelloOuter`
            let mut outer_exts = BytesMut::new();
            let ob = ech_entry.public_name.as_bytes();
            outer_exts.put_u16(0x0000);
            outer_exts.put_u16((5 + ob.len()) as u16);
            outer_exts.put_u16((3 + ob.len()) as u16);
            outer_exts.put_u8(0x00);
            outer_exts.put_u16(ob.len() as u16);
            outer_exts.put_slice(ob);

            outer_exts.put_u16(0x0010);
            outer_exts.put_u16(alpn_payload.len() as u16);
            outer_exts.put_slice(alpn_payload);

            outer_exts.put_slice(&[0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]);

            outer_exts.put_u16(0x000D);
            outer_exts.put_u16(sig_algs_payload.len() as u16);
            outer_exts.put_slice(sig_algs_payload);

            outer_exts.put_u16(0x0033);
            outer_exts.put_u16(ks_payload.len() as u16);
            outer_exts.put_slice(&ks_payload);

            let ech_ext_pos = outer_exts.len();
            let ech_data_len = 1 + 2 + 2 + 1 + 2 + 32 + 2 + ct_len;
            outer_exts.put_u16(TLS_EXT_ECH);
            outer_exts.put_u16(ech_data_len as u16);
            outer_exts.put_u8(0x00);
            outer_exts.put_u16(HPKE_KDF_HKDF_SHA256);
            outer_exts.put_u16(HPKE_AEAD_AES_128_GCM);
            outer_exts.put_u8(ech_entry.config_id);
            outer_exts.put_u16(32);
            outer_exts.put_bytes(0, 32);
            outer_exts.put_u16(ct_len as u16);
            outer_exts.put_bytes(0, ct_len);

            let mut outer_body = BytesMut::new();
            outer_body.put_u16(0x0303);
            outer_body.put_slice(&outer_random);
            outer_body.put_u8(32);
            outer_body.put_slice(&outer_sid);
            outer_body.put_u16(2);
            outer_body.put_slice(&suites);
            outer_body.put_u8(1);
            outer_body.put_u8(0x00);
            let exts_off = outer_body.len() + 2;
            outer_body.put_u16(outer_exts.len() as u16);
            outer_body.put_slice(&outer_exts);

            let (enc, hpke_ss) = hpke::dhkem_x25519_encap(&ech_entry.pk_x25519).unwrap();
            let enc_off = exts_off + ech_ext_pos + 4 + 8;
            outer_body[enc_off..enc_off + 32].copy_from_slice(&enc);
            let mut hpke_ctx = hpke::HpkeAeadContext::key_schedule_base(
                HPKE_KDF_HKDF_SHA256,
                HPKE_AEAD_AES_128_GCM,
                &hpke_ss,
                &ech_entry.hpke_info(),
            )
            .unwrap();
            let ct = hpke_ctx.seal(&outer_body, &encoded_inner).unwrap();
            let pay_off = enc_off + 32 + 2;
            outer_body[pay_off..pay_off + ct_len].copy_from_slice(&ct);

            let outer_hs_len = outer_body.len();
            let mut outer_rec = Vec::with_capacity(9 + outer_hs_len);
            outer_rec.extend_from_slice(&[0x16, 0x03, 0x01]);
            outer_rec.extend_from_slice(&((4 + outer_hs_len) as u16).to_be_bytes());
            outer_rec.push(0x01);
            outer_rec.push(((outer_hs_len >> 16) & 0xFF) as u8);
            outer_rec.push(((outer_hs_len >> 8) & 0xFF) as u8);
            outer_rec.push((outer_hs_len & 0xFF) as u8);
            outer_rec.extend_from_slice(&outer_body);

            // Reconstruct the exact `ClientHelloInner` handshake message on the client side for transcript verification
            let parsed_outer_for_cli = parse_client_hello_body(&outer_body).unwrap();
            let ch_inner_body =
                reconstruct_client_hello_inner_body(&encoded_inner[..encoded_inner.len() - 8], &parsed_outer_for_cli)
                    .unwrap();
            let mut ch_inner_hs = Vec::with_capacity(4 + ch_inner_body.len());
            ch_inner_hs.push(0x01);
            ch_inner_hs.push(((ch_inner_body.len() >> 16) & 0xFF) as u8);
            ch_inner_hs.push(((ch_inner_body.len() >> 8) & 0xFF) as u8);
            ch_inner_hs.push((ch_inner_body.len() & 0xFF) as u8);
            ch_inner_hs.extend_from_slice(&ch_inner_body);

            let (mut c_raw, s_raw) = tokio::io::duplex(64 * 1024);
            let in_c = inbound.clone();
            let srv_task = tokio::spawn(async move {
                let meta = ConnectionMeta::new("198.51.100.77:51234".parse().unwrap(), "tcp");
                let (mut srv_stream, srv_meta) = in_c.upgrade(Box::new(s_raw), meta).await.unwrap();
                assert_eq!(srv_meta.sni.as_deref(), Some("secret-inner.ech.local"));
                assert_eq!(srv_meta.alpn.as_deref(), Some("h2"));
                assert!(srv_meta.supports_vision_direct);

                let mut req = [0u8; 21];
                srv_stream.read_exact(&mut req).await.unwrap();
                assert_eq!(&req, b"ech-protected-request");
                srv_stream.write_all(b"ech-protected-response").await.unwrap();
                srv_stream.flush().await.unwrap();
            });

            // Client sends `ClientHelloOuter`
            c_raw.write_all(&outer_rec).await.unwrap();
            c_raw.flush().await.unwrap();

            // Client reads `ServerHello` and strictly verifies RFC 9849 §7.2 `accept_confirmation` in `ServerHello.random[24..32]`!
            let mut sh_rec_hdr = [0u8; 5];
            c_raw.read_exact(&mut sh_rec_hdr).await.unwrap();
            assert_eq!(sh_rec_hdr[0], 0x16);
            let sh_rec_len = u16::from_be_bytes([sh_rec_hdr[3], sh_rec_hdr[4]]) as usize;
            let mut sh_hs_wire = vec![0u8; sh_rec_len];
            c_raw.read_exact(&mut sh_hs_wire).await.unwrap();

            let expected_confirm =
                compute_ech_accept_confirmation(&ch_inner_hs, &sh_hs_wire).unwrap();
            assert_eq!(
                &sh_hs_wire[30..38],
                &expected_confirm,
                "ServerHello.random[24..32] must equal RFC 9849 accept_confirmation"
            );

            let parsed_sh = parse_reality_server_hello(&sh_hs_wire).unwrap();
            assert_eq!(parsed_sh.cipher_suite, suite);
            assert_eq!(parsed_sh.selected_group, group_code);

            // Derive TLS 1.3 Handshake keys over `Transcript(ClientHelloInner || ServerHello_with_confirm)`!
            let shared_secret = cli_active_kx
                .complete(&parsed_sh.server_keyshare)
                .unwrap()
                .secret_bytes()
                .to_vec();
            let mut transcript = Vec::new();
            transcript.extend_from_slice(&ch_inner_hs);
            transcript.extend_from_slice(&sh_hs_wire);

            let schedule =
                Tls13HandshakeSchedule::new(suite, &shared_secret, &transcript).unwrap();
            let mut srv_hs_cipher =
                Tls13RecordCipher::from_traffic_secret(suite, &schedule.server_hs_traffic).unwrap();
            let mut cli_hs_cipher =
                Tls13RecordCipher::from_traffic_secret(suite, &schedule.client_hs_traffic).unwrap();

            let mut roots = RootCertStore::empty();
            roots.add(certs[0].clone()).unwrap();
            let webpki_verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                std::sync::Arc::new(roots),
                ring_crypto_provider(),
            )
            .build()
            .unwrap();

            let mut hs_buf = BytesMut::new();
            let mut leaf_cert_der: Option<Vec<u8>> = None;
            let mut cv_verified = false;
            let mut srv_fin_verified = false;

            while !srv_fin_verified {
                let mut rh = [0u8; 5];
                c_raw.read_exact(&mut rh).await.unwrap();
                let rl = u16::from_be_bytes([rh[3], rh[4]]) as usize;
                let mut rb = vec![0u8; rl];
                c_raw.read_exact(&mut rb).await.unwrap();
                if rh[0] == 0x14 {
                    continue;
                }
                assert_eq!(rh[0], 0x17);
                let (it, pt) = srv_hs_cipher.decrypt_record(&rh, &mut rb).unwrap();
                assert_eq!(it, 0x16);
                hs_buf.extend_from_slice(&pt);

                while hs_buf.len() >= 4 {
                    let mt = hs_buf[0];
                    let ml = ((hs_buf[1] as usize) << 16)
                        | ((hs_buf[2] as usize) << 8)
                        | (hs_buf[3] as usize);
                    if hs_buf.len() < 4 + ml {
                        break;
                    }
                    let msg = hs_buf.split_to(4 + ml);
                    let body = &msg[4..];
                    match mt {
                        0x08 => {
                            transcript.extend_from_slice(&msg);
                        }
                        0x0B => {
                            let c_len = ((body[4] as usize) << 16)
                                | ((body[5] as usize) << 8)
                                | (body[6] as usize);
                            let der = body[7..7 + c_len].to_vec();
                            webpki_verifier
                                .verify_server_cert(
                                    &CertificateDer::from(der.clone()),
                                    &[],
                                    &ServerName::try_from("secret-inner.ech.local").unwrap(),
                                    &[],
                                    UnixTime::now(),
                                )
                                .expect("ECH inner certificate must pass WebPKI verification");
                            leaf_cert_der = Some(der);
                            transcript.extend_from_slice(&msg);
                        }
                        0x0F => {
                            let scheme_code = u16::from_be_bytes([body[0], body[1]]);
                            let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
                            let sig = &body[4..4 + sig_len];
                            let scheme = map_tls13_sig_scheme(scheme_code).unwrap();
                            let th = tls13_transcript_hash(suite, &transcript).unwrap();
                            let to_verify = build_server_cert_verify_input(&th);

                            let (_, x509) = x509_parser::parse_x509_certificate(
                                leaf_cert_der.as_deref().unwrap(),
                            )
                            .unwrap();
                            let spki_key = x509.public_key().subject_public_key.data.as_ref();
                            let algs = ring_crypto_provider()
                                .signature_verification_algorithms
                                .mapping
                                .iter()
                                .find(|(s, _)| *s == scheme)
                                .map(|(_, algs)| *algs)
                                .unwrap();
                            assert!(
                                algs.iter()
                                    .any(|a| a.verify_signature(spki_key, &to_verify, sig).is_ok()),
                                "CertificateVerify ECDSA signature must verify over ECH transcript"
                            );
                            cv_verified = true;
                            transcript.extend_from_slice(&msg);
                        }
                        0x14 => {
                            assert!(cv_verified);
                            let pre_fin_th = tls13_transcript_hash(suite, &transcript).unwrap();
                            let exp_fin =
                                Tls13HandshakeSchedule::compute_finished_verify_data_for_suite(
                                    suite,
                                    &schedule.server_hs_traffic,
                                    &pre_fin_th,
                                )
                                .unwrap();
                            assert_eq!(body, exp_fin.as_slice());
                            transcript.extend_from_slice(&msg);
                            srv_fin_verified = true;
                        }
                        _ => transcript.extend_from_slice(&msg),
                    }
                }
            }

            let through_fin_th = tls13_transcript_hash(suite, &transcript).unwrap();
            let cli_fin_vd = Tls13HandshakeSchedule::compute_finished_verify_data_for_suite(
                suite,
                &schedule.client_hs_traffic,
                &through_fin_th,
            )
            .unwrap();
            let mut cli_fin_wire = BytesMut::new();
            cli_fin_wire.put_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
            cli_hs_cipher
                .encrypt_record(0x16, &build_finished_hs(&cli_fin_vd), 0, &mut cli_fin_wire)
                .unwrap();
            c_raw.write_all(&cli_fin_wire).await.unwrap();
            c_raw.flush().await.unwrap();

            let (c_app, s_app) = schedule.derive_application_ciphers(&through_fin_th).unwrap();
            let mut cli_tls = RealityStream::new(c_raw, s_app, c_app, Bytes::new());

            cli_tls.write_all(b"ech-protected-request").await.unwrap();
            cli_tls.flush().await.unwrap();
            let mut resp = [0u8; 22];
            cli_tls.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"ech-protected-response");

            srv_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_quic_ech_end_to_end_quinn_endpoint_handshake_accept_confirm_and_bidi_stream() {
        use std::net::SocketAddr;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        use quinn::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
        use rustls::RootCertStore;
        use rustls::client::danger::ServerCertVerifier;
        use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

        use crate::transport::reality::hello::parse_reality_server_hello;
        use crate::transport::tls::{
            ensure_rustls_crypto_provider, generate_self_signed_cert,
            register_ech_credentials_for_config,
        };

        struct TestEchQuicClientConfig {
            inner_quic: Arc<QuicClientConfig>,
            ech_entry: EchConfigEntry,
            trust_cert: CertificateDer<'static>,
            confirm_verified: Arc<AtomicBool>,
        }

        struct TestEchQuicClientSession {
            inner_initial: Box<dyn quinn::crypto::Session>,
            version: u32,
            suite: u16,
            inner_sni: String,
            trust_cert: CertificateDer<'static>,
            confirm_verified: Arc<AtomicBool>,
            cli_kx: Option<Box<dyn rustls::crypto::ActiveKeyExchange>>,
            ch_outer_hs: Option<Vec<u8>>,
            ch_inner_hs: Vec<u8>,
            transcript: Vec<u8>,
            secrets: Option<QuicTls13Secrets>,
            pending_hs_keys: Option<quinn::crypto::Keys>,
            pending_client_finished: Option<Vec<u8>>,
            pending_1rtt_keys: Option<quinn::crypto::Keys>,
            client_app_secret: Vec<u8>,
            server_app_secret: Vec<u8>,
            exporter_master: Option<Vec<u8>>,
            hs_rx_buf: Vec<u8>,
            negotiated_alpn: Option<Vec<u8>>,
            peer_tp: Option<quinn_proto::transport_parameters::TransportParameters>,
            handshake_data_emitted: bool,
            server_hello_done: bool,
            cert_verified: bool,
            handshaking: bool,
        }

        impl quinn::crypto::ClientConfig for TestEchQuicClientConfig {
            fn start_session(
                self: Arc<Self>,
                version: u32,
                server_name: &str,
                params: &quinn_proto::transport_parameters::TransportParameters,
            ) -> std::result::Result<Box<dyn quinn::crypto::Session>, quinn::ConnectError> {
                let inner_initial = quinn::crypto::ClientConfig::start_session(
                    Arc::clone(&self.inner_quic),
                    version,
                    server_name,
                    params,
                )?;

                let mut cli_tp_bytes = Vec::with_capacity(128);
                params.write(&mut cli_tp_bytes);

                let provider = ring_crypto_provider();
                let kx_group = provider
                    .kx_groups
                    .iter()
                    .find(|g| g.name() == NamedGroup::X25519)
                    .unwrap();
                let cli_kx = kx_group.start().unwrap();
                let cli_pub = cli_kx.pub_key().to_vec();

                let suite = TLS13_AES_128_GCM_SHA256;
                let suites_bytes = suite.to_be_bytes();
                let mut inner_random = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut inner_random);
                let mut outer_random = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut outer_random);

                let alpn_payload: &[u8] = &[0x00, 0x03, 0x02, b'h', b'3'];
                let sig_algs_payload: &[u8] = &[0x00, 0x06, 0x04, 0x03, 0x05, 0x03, 0x08, 0x07];
                let mut ks_payload = BytesMut::new();
                ks_payload.put_u16((4 + cli_pub.len()) as u16);
                ks_payload.put_u16(0x001D);
                ks_payload.put_u16(cli_pub.len() as u16);
                ks_payload.put_slice(&cli_pub);

                // Build `EncodedClientHelloInner` with secret `server_name` and `ech_outer_extensions`
                // compressing ALPN, SupportedVersions, SigAlgs, KeyShare, and QUIC transport_parameters!
                let ib = server_name.as_bytes();
                let mut inner_exts = BytesMut::new();
                inner_exts.put_u16(0x0000);
                inner_exts.put_u16((5 + ib.len()) as u16);
                inner_exts.put_u16((3 + ib.len()) as u16);
                inner_exts.put_u8(0x00);
                inner_exts.put_u16(ib.len() as u16);
                inner_exts.put_slice(ib);

                inner_exts.put_u16(TLS_EXT_ECH);
                inner_exts.put_u16(1);
                inner_exts.put_u8(0x01);

                inner_exts.put_u16(TLS_EXT_ECH_OUTER_EXTENSIONS);
                inner_exts.put_u16(11);
                inner_exts.put_u8(10);
                inner_exts.put_u16(0x0010);
                inner_exts.put_u16(0x002B);
                inner_exts.put_u16(0x000D);
                inner_exts.put_u16(0x0033);
                inner_exts.put_u16(TLS_EXT_QUIC_TRANSPORT_PARAMETERS);

                let mut encoded_inner = BytesMut::new();
                encoded_inner.put_u16(0x0303);
                encoded_inner.put_slice(&inner_random);
                encoded_inner.put_u8(0); // QUIC empty legacy_session_id
                encoded_inner.put_u16(2);
                encoded_inner.put_slice(&suites_bytes);
                encoded_inner.put_u8(1);
                encoded_inner.put_u8(0x00);
                encoded_inner.put_u16(inner_exts.len() as u16);
                encoded_inner.put_slice(&inner_exts);
                encoded_inner.put_bytes(0, 12); // RFC 9849 zero padding

                let ct_len = encoded_inner.len() + 16;

                // Build `ClientHelloOuter` advertising public cover name `self.ech_entry.public_name`
                let mut outer_exts = BytesMut::new();
                let ob = self.ech_entry.public_name.as_bytes();
                outer_exts.put_u16(0x0000);
                outer_exts.put_u16((5 + ob.len()) as u16);
                outer_exts.put_u16((3 + ob.len()) as u16);
                outer_exts.put_u8(0x00);
                outer_exts.put_u16(ob.len() as u16);
                outer_exts.put_slice(ob);

                outer_exts.put_u16(0x0010);
                outer_exts.put_u16(alpn_payload.len() as u16);
                outer_exts.put_slice(alpn_payload);

                outer_exts.put_slice(&[0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]);

                outer_exts.put_u16(0x000D);
                outer_exts.put_u16(sig_algs_payload.len() as u16);
                outer_exts.put_slice(sig_algs_payload);

                outer_exts.put_u16(0x0033);
                outer_exts.put_u16(ks_payload.len() as u16);
                outer_exts.put_slice(&ks_payload);

                outer_exts.put_u16(TLS_EXT_QUIC_TRANSPORT_PARAMETERS);
                outer_exts.put_u16(cli_tp_bytes.len() as u16);
                outer_exts.put_slice(&cli_tp_bytes);

                let ech_ext_pos = outer_exts.len();
                let ech_data_len = 1 + 2 + 2 + 1 + 2 + 32 + 2 + ct_len;
                outer_exts.put_u16(TLS_EXT_ECH);
                outer_exts.put_u16(ech_data_len as u16);
                outer_exts.put_u8(0x00);
                outer_exts.put_u16(HPKE_KDF_HKDF_SHA256);
                outer_exts.put_u16(HPKE_AEAD_AES_128_GCM);
                outer_exts.put_u8(self.ech_entry.config_id);
                outer_exts.put_u16(32);
                outer_exts.put_bytes(0, 32);
                outer_exts.put_u16(ct_len as u16);
                outer_exts.put_bytes(0, ct_len);

                let mut outer_body = BytesMut::new();
                outer_body.put_u16(0x0303);
                outer_body.put_slice(&outer_random);
                outer_body.put_u8(0); // QUIC empty legacy_session_id
                outer_body.put_u16(2);
                outer_body.put_slice(&suites_bytes);
                outer_body.put_u8(1);
                outer_body.put_u8(0x00);
                let exts_off = outer_body.len() + 2;
                outer_body.put_u16(outer_exts.len() as u16);
                outer_body.put_slice(&outer_exts);

                let (enc, hpke_ss) = hpke::dhkem_x25519_encap(&self.ech_entry.pk_x25519).unwrap();
                let enc_off = exts_off + ech_ext_pos + 4 + 8;
                outer_body[enc_off..enc_off + 32].copy_from_slice(&enc);
                let mut hpke_ctx = hpke::HpkeAeadContext::key_schedule_base(
                    HPKE_KDF_HKDF_SHA256,
                    HPKE_AEAD_AES_128_GCM,
                    &hpke_ss,
                    &self.ech_entry.hpke_info(),
                )
                .unwrap();
                let ct = hpke_ctx.seal(&outer_body, &encoded_inner).unwrap();
                let pay_off = enc_off + 32 + 2;
                outer_body[pay_off..pay_off + ct_len].copy_from_slice(&ct);

                let mut ch_outer_hs = Vec::with_capacity(4 + outer_body.len());
                ch_outer_hs.push(0x01);
                ch_outer_hs.push(((outer_body.len() >> 16) & 0xFF) as u8);
                ch_outer_hs.push(((outer_body.len() >> 8) & 0xFF) as u8);
                ch_outer_hs.push((outer_body.len() & 0xFF) as u8);
                ch_outer_hs.extend_from_slice(&outer_body);

                let parsed_outer = parse_client_hello_body(&outer_body).unwrap();
                let ch_inner_body =
                    reconstruct_client_hello_inner_body(&encoded_inner, &parsed_outer).unwrap();
                let mut ch_inner_hs = Vec::with_capacity(4 + ch_inner_body.len());
                ch_inner_hs.push(0x01);
                ch_inner_hs.push(((ch_inner_body.len() >> 16) & 0xFF) as u8);
                ch_inner_hs.push(((ch_inner_body.len() >> 8) & 0xFF) as u8);
                ch_inner_hs.push((ch_inner_body.len() & 0xFF) as u8);
                ch_inner_hs.extend_from_slice(&ch_inner_body);

                Ok(Box::new(TestEchQuicClientSession {
                    inner_initial,
                    version,
                    suite,
                    inner_sni: server_name.to_string(),
                    trust_cert: self.trust_cert.clone(),
                    confirm_verified: Arc::clone(&self.confirm_verified),
                    cli_kx: Some(cli_kx),
                    ch_outer_hs: Some(ch_outer_hs),
                    ch_inner_hs,
                    transcript: Vec::new(),
                    secrets: None,
                    pending_hs_keys: None,
                    pending_client_finished: None,
                    pending_1rtt_keys: None,
                    client_app_secret: Vec::new(),
                    server_app_secret: Vec::new(),
                    exporter_master: None,
                    hs_rx_buf: Vec::new(),
                    negotiated_alpn: None,
                    peer_tp: None,
                    handshake_data_emitted: false,
                    server_hello_done: false,
                    cert_verified: false,
                    handshaking: true,
                }))
            }
        }

        impl quinn::crypto::Session for TestEchQuicClientSession {
            fn initial_keys(
                &self,
                dst_cid: &quinn::ConnectionId,
                side: quinn::Side,
            ) -> quinn::crypto::Keys {
                self.inner_initial.initial_keys(dst_cid, side)
            }

            fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
                self.negotiated_alpn.as_ref().map(|alpn| {
                    Box::new(HandshakeData {
                        protocol: Some(alpn.clone()),
                        server_name: Some(self.inner_sni.clone()),
                    }) as Box<dyn std::any::Any>
                })
            }

            fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
                None
            }

            fn early_crypto(
                &self,
            ) -> Option<(
                Box<dyn quinn::crypto::HeaderKey>,
                Box<dyn quinn::crypto::PacketKey>,
            )> {
                None
            }

            fn early_data_accepted(&self) -> Option<bool> {
                Some(false)
            }

            fn is_handshaking(&self) -> bool {
                self.handshaking
            }

            fn read_handshake(
                &mut self,
                buf: &[u8],
            ) -> std::result::Result<bool, quinn_proto::TransportError> {
                self.hs_rx_buf.extend_from_slice(buf);
                let mut emit_hs_ready = false;

                while self.hs_rx_buf.len() >= 4 {
                    let mt = self.hs_rx_buf[0];
                    let ml = ((self.hs_rx_buf[1] as usize) << 16)
                        | ((self.hs_rx_buf[2] as usize) << 8)
                        | (self.hs_rx_buf[3] as usize);
                    if self.hs_rx_buf.len() < 4 + ml {
                        break;
                    }
                    let msg: Vec<u8> = self.hs_rx_buf.drain(..4 + ml).collect();
                    let body = &msg[4..];

                    if !self.server_hello_done {
                        assert_eq!(mt, 0x02, "expected QUIC ServerHello");
                        let expected_confirm =
                            compute_ech_accept_confirmation(&self.ch_inner_hs, &msg).unwrap();
                        assert_eq!(
                            &msg[30..38],
                            &expected_confirm,
                            "QUIC ServerHello.random[24..32] must equal RFC 9849 accept_confirmation"
                        );
                        self.confirm_verified.store(true, Ordering::Release);

                        let parsed_sh = parse_reality_server_hello(&msg).unwrap();
                        assert_eq!(parsed_sh.cipher_suite, self.suite);
                        let shared_secret = self
                            .cli_kx
                            .take()
                            .unwrap()
                            .complete(&parsed_sh.server_keyshare)
                            .unwrap()
                            .secret_bytes()
                            .to_vec();

                        self.transcript.extend_from_slice(&self.ch_inner_hs);
                        self.transcript.extend_from_slice(&msg);
                        let ch_sh_thash =
                            tls13_transcript_hash(self.suite, &self.transcript).unwrap();
                        let secrets = QuicTls13Secrets::derive_handshake(
                            self.suite,
                            &shared_secret,
                            &ch_sh_thash,
                        )
                        .unwrap();
                        let hs_keys = derive_quic_key_space(
                            self.version,
                            self.suite,
                            &secrets.client_hs_traffic,
                            &secrets.server_hs_traffic,
                        )
                        .unwrap();
                        self.pending_hs_keys = Some(hs_keys);
                        self.secrets = Some(secrets);
                        self.server_hello_done = true;
                        continue;
                    }

                    match mt {
                        0x08 => {
                            assert!(body.len() >= 2);
                            let exts_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                            let mut c = 2usize;
                            while c + 4 <= 2 + exts_len {
                                let et = u16::from_be_bytes([body[c], body[c + 1]]);
                                let el = u16::from_be_bytes([body[c + 2], body[c + 3]]) as usize;
                                c += 4;
                                let ed = &body[c..c + el];
                                c += el;
                                if et == 0x0010 && ed.len() >= 3 {
                                    let plen = ed[2] as usize;
                                    self.negotiated_alpn = Some(ed[3..3 + plen].to_vec());
                                } else if et == TLS_EXT_QUIC_TRANSPORT_PARAMETERS {
                                    let tp =
                                        quinn_proto::transport_parameters::TransportParameters::read(
                                            quinn::Side::Client,
                                            &mut std::io::Cursor::new(ed),
                                        )
                                        .unwrap();
                                    self.peer_tp = Some(tp);
                                }
                            }
                            if !self.handshake_data_emitted && self.negotiated_alpn.is_some() {
                                self.handshake_data_emitted = true;
                                emit_hs_ready = true;
                            }
                            self.transcript.extend_from_slice(&msg);
                        }
                        0x0B => {
                            let c_len = ((body[4] as usize) << 16)
                                | ((body[5] as usize) << 8)
                                | (body[6] as usize);
                            let der = body[7..7 + c_len].to_vec();
                            let mut roots = RootCertStore::empty();
                            roots.add(self.trust_cert.clone()).unwrap();
                            let verifier =
                                rustls::client::WebPkiServerVerifier::builder_with_provider(
                                    Arc::new(roots),
                                    ring_crypto_provider(),
                                )
                                .build()
                                .unwrap();
                            verifier
                                .verify_server_cert(
                                    &CertificateDer::from(der),
                                    &[],
                                    &ServerName::try_from(self.inner_sni.clone()).unwrap(),
                                    &[],
                                    UnixTime::now(),
                                )
                                .expect("QUIC ECH inner certificate must pass WebPKI verification");
                            self.transcript.extend_from_slice(&msg);
                        }
                        0x0F => {
                            let scheme_code = u16::from_be_bytes([body[0], body[1]]);
                            let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
                            let sig = &body[4..4 + sig_len];
                            let scheme = map_tls13_sig_scheme(scheme_code).unwrap();
                            let th = tls13_transcript_hash(self.suite, &self.transcript).unwrap();
                            let to_verify = build_server_cert_verify_input(&th);
                            let (_, x509) =
                                x509_parser::parse_x509_certificate(self.trust_cert.as_ref())
                                    .unwrap();
                            let spki = x509.public_key().subject_public_key.data.as_ref();
                            let algs = ring_crypto_provider()
                                .signature_verification_algorithms
                                .mapping
                                .iter()
                                .find(|(s, _)| *s == scheme)
                                .map(|(_, a)| *a)
                                .unwrap();
                            assert!(
                                algs.iter()
                                    .any(|a| a.verify_signature(spki, &to_verify, sig).is_ok()),
                                "QUIC ECH CertificateVerify signature failed"
                            );
                            self.cert_verified = true;
                            self.transcript.extend_from_slice(&msg);
                        }
                        0x14 => {
                            assert!(self.cert_verified);
                            let secrets = self.secrets.as_ref().unwrap();
                            let pre_fin_th =
                                tls13_transcript_hash(self.suite, &self.transcript).unwrap();
                            let exp_srv_fin =
                                Tls13HandshakeSchedule::compute_finished_verify_data_for_suite(
                                    self.suite,
                                    &secrets.server_hs_traffic,
                                    &pre_fin_th,
                                )
                                .unwrap();
                            assert_eq!(body, exp_srv_fin.as_slice());
                            self.transcript.extend_from_slice(&msg);

                            let through_fin_th =
                                tls13_transcript_hash(self.suite, &self.transcript).unwrap();
                            let cli_fin_vd =
                                Tls13HandshakeSchedule::compute_finished_verify_data_for_suite(
                                    self.suite,
                                    &secrets.client_hs_traffic,
                                    &through_fin_th,
                                )
                                .unwrap();
                            self.pending_client_finished = Some(build_finished_hs(&cli_fin_vd));

                            let (c_app, s_app, exp_master) = secrets
                                .derive_application(self.suite, &through_fin_th)
                                .unwrap();
                            let one_rtt = derive_quic_key_space(
                                self.version,
                                self.suite,
                                &c_app,
                                &s_app,
                            )
                            .unwrap();
                            self.client_app_secret = c_app;
                            self.server_app_secret = s_app;
                            self.exporter_master = Some(exp_master);
                            self.pending_1rtt_keys = Some(one_rtt);
                            self.handshaking = false;
                        }
                        other => panic!("unexpected QUIC TLS handshake type {other}"),
                    }
                }

                Ok(emit_hs_ready)
            }

            fn transport_parameters(
                &self,
            ) -> std::result::Result<
                Option<quinn_proto::transport_parameters::TransportParameters>,
                quinn_proto::TransportError,
            > {
                Ok(self.peer_tp.clone())
            }

            fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<quinn::crypto::Keys> {
                if let Some(ch_outer) = self.ch_outer_hs.take() {
                    buf.extend_from_slice(&ch_outer);
                    return None;
                }
                if let Some(hs_keys) = self.pending_hs_keys.take() {
                    return Some(hs_keys);
                }
                if let Some(cli_fin) = self.pending_client_finished.take() {
                    buf.extend_from_slice(&cli_fin);
                    return self.pending_1rtt_keys.take();
                }
                None
            }

            fn next_1rtt_keys(
                &mut self,
            ) -> Option<quinn::crypto::KeyPair<Box<dyn quinn::crypto::PacketKey>>> {
                if self.handshaking {
                    return None;
                }
                let next_c = advance_quic_1rtt_secret(
                    self.version,
                    self.suite,
                    &self.client_app_secret,
                )
                .ok()?;
                let next_s = advance_quic_1rtt_secret(
                    self.version,
                    self.suite,
                    &self.server_app_secret,
                )
                .ok()?;
                let local = derive_quic_packet_protector(self.version, self.suite, &next_c).ok()?;
                let remote =
                    derive_quic_packet_protector(self.version, self.suite, &next_s).ok()?;
                self.client_app_secret = next_c;
                self.server_app_secret = next_s;
                Some(quinn::crypto::KeyPair {
                    local: Box::new(local),
                    remote: Box::new(remote),
                })
            }

            fn is_valid_retry(
                &self,
                orig_dst_cid: &quinn::ConnectionId,
                header: &[u8],
                payload: &[u8],
            ) -> bool {
                self.inner_initial
                    .is_valid_retry(orig_dst_cid, header, payload)
            }

            fn export_keying_material(
                &self,
                output: &mut [u8],
                label: &[u8],
                context: &[u8],
            ) -> std::result::Result<(), quinn::crypto::ExportKeyingMaterialError> {
                let exp = self
                    .exporter_master
                    .as_ref()
                    .ok_or(quinn::crypto::ExportKeyingMaterialError)?;
                tls13_export_keying_material(self.suite, exp, output, label, context)
            }
        }

        ensure_rustls_crypto_provider();
        let (certs, key) = generate_self_signed_cert(&[
            "secret-hy2.ech.internal".to_string(),
            "public-cover.example.com".to_string(),
        ])
        .unwrap();

        // Build `rustls::ServerConfig` manually and register via `register_ech_credentials_for_config`,
        // then `.clone()` it before `QuicServerConfig::try_from(...)` exactly as `hysteria2/inbound.rs` does!
        let raw_srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(ring_crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs.clone(), key.clone_key())
                .unwrap(),
        );
        register_ech_credentials_for_config(&raw_srv_cfg, certs.clone(), &key);

        let mut cloned_tls = (*raw_srv_cfg).clone();
        cloned_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_srv_cfg = Arc::new(QuicServerConfig::try_from(cloned_tls).unwrap());

        let (ech_entry, ech_pem) = generate_ech_keypair(42, "public-cover.example.com");
        let ech_interceptor = Arc::new(EchServerInterceptor::from_pem_or_base64(&ech_pem).unwrap());
        let ech_quic_srv = Arc::new(
            EchQuicServerConfig::new(quic_srv_cfg, ech_interceptor).with_tls_config(&raw_srv_cfg),
        );

        let quinn_srv_cfg = quinn::ServerConfig::with_crypto(ech_quic_srv);
        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let srv_endpoint = quinn::Endpoint::server(quinn_srv_cfg, bind_addr).unwrap();
        let srv_addr = srv_endpoint.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            // Connection 1: ECH-protected QUIC connection -> must negotiate inner SNI + "h3"!
            let inc1 = srv_endpoint.accept().await.unwrap();
            let conn1 = inc1.await.unwrap();
            let hd1 = conn1
                .handshake_data()
                .unwrap()
                .downcast::<HandshakeData>()
                .unwrap();
            assert_eq!(hd1.server_name.as_deref(), Some("secret-hy2.ech.internal"));
            assert_eq!(hd1.protocol.as_deref(), Some(&b"h3"[..]));

            let mut srv_ekm = [0u8; 32];
            conn1
                .export_keying_material(&mut srv_ekm, b"EXPORTER-hy2-ech-test", b"ctx-1")
                .unwrap();

            let (mut s_send, mut s_recv) = conn1.accept_bi().await.unwrap();
            let req = s_recv.read_to_end(1024).await.unwrap();
            assert_eq!(req, b"hysteria2-ech-client-request");
            s_send.write_all(b"hysteria2-ech-server-response").await.unwrap();
            s_send.finish().unwrap();

            // Connection 2: Ordinary non-ECH QUIC connection -> must delegate cleanly to rustls!
            let inc2 = srv_endpoint.accept().await.unwrap();
            let conn2 = inc2.await.unwrap();
            let hd2 = conn2
                .handshake_data()
                .unwrap()
                .downcast::<HandshakeData>()
                .unwrap();
            assert_eq!(hd2.server_name.as_deref(), Some("public-cover.example.com"));
            assert_eq!(hd2.protocol.as_deref(), Some(&b"h3"[..]));

            let (mut s2_send, mut s2_recv) = conn2.accept_bi().await.unwrap();
            let req2 = s2_recv.read_to_end(1024).await.unwrap();
            assert_eq!(req2, b"plain-quic-ping");
            s2_send.write_all(b"plain-quic-pong").await.unwrap();
            s2_send.finish().unwrap();
            let _ = s2_send.stopped().await;
            let _ = s_send.stopped().await;

            srv_ekm
        });

        let mut roots = RootCertStore::empty();
        roots.add(certs[0].clone()).unwrap();
        let mut base_cli_tls = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        base_cli_tls.alpn_protocols = vec![b"h3".to_vec()];
        let base_quic_cli = Arc::new(QuicClientConfig::try_from(Arc::new(base_cli_tls)).unwrap());

        // 1. Connect real `quinn::Endpoint` client carrying HPKE-encrypted ECH `ClientHelloOuter`!
        let confirm_verified = Arc::new(AtomicBool::new(false));
        let ech_cli_crypto = Arc::new(TestEchQuicClientConfig {
            inner_quic: Arc::clone(&base_quic_cli),
            ech_entry,
            trust_cert: certs[0].clone(),
            confirm_verified: Arc::clone(&confirm_verified),
        });
        let mut cli_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        cli_endpoint.set_default_client_config(quinn::ClientConfig::new(ech_cli_crypto));

        let cli_conn = tokio::time::timeout(
            Duration::from_secs(5),
            cli_endpoint
                .connect(srv_addr, "secret-hy2.ech.internal")
                .unwrap(),
        )
        .await
        .expect("QUIC ECH handshake timed out")
        .expect("QUIC ECH handshake failed");
        assert!(
            confirm_verified.load(Ordering::Acquire),
            "client must have verified RFC 9849 ECH accept_confirmation in QUIC ServerHello"
        );

        let mut cli_ekm = [0u8; 32];
        cli_conn
            .export_keying_material(&mut cli_ekm, b"EXPORTER-hy2-ech-test", b"ctx-1")
            .unwrap();

        let (mut c_send, mut c_recv) = cli_conn.open_bi().await.unwrap();
        c_send
            .write_all(b"hysteria2-ech-client-request")
            .await
            .unwrap();
        c_send.finish().unwrap();
        let resp = c_recv.read_to_end(1024).await.unwrap();
        assert_eq!(resp, b"hysteria2-ech-server-response");

        // 2. Connect ordinary non-ECH `quinn::Endpoint` client to the same server endpoint!
        cli_endpoint.set_default_client_config(quinn::ClientConfig::new(base_quic_cli));
        let plain_conn = tokio::time::timeout(
            Duration::from_secs(5),
            cli_endpoint
                .connect(srv_addr, "public-cover.example.com")
                .unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        let (mut p_send, mut p_recv) = plain_conn.open_bi().await.unwrap();
        p_send.write_all(b"plain-quic-ping").await.unwrap();
        p_send.finish().unwrap();
        let resp2 = p_recv.read_to_end(1024).await.unwrap();
        assert_eq!(resp2, b"plain-quic-pong");

        let srv_ekm = srv_task.await.unwrap();
        assert_eq!(
            cli_ekm, srv_ekm,
            "QUIC ECH TLS 1.3 exporter keying material must match between client and server"
        );
        cli_conn.close(0u32.into(), b"done");
        plain_conn.close(0u32.into(), b"done");
        cli_endpoint.close(0u32.into(), b"done");
    }
}
