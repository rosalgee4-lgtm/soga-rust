pub mod confirm;
pub mod hpke;

use anyhow::{Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{BufMut, Bytes, BytesMut};
use soga_crypto::kex::X25519KeyPair;

use self::confirm::{EchConfirmStream, patch_server_hello_handshake_in_place};
use self::hpke::{
    HPKE_AEAD_AES_128_GCM, HPKE_AEAD_AES_256_GCM, HPKE_AEAD_CHACHA20_POLY1305,
    HPKE_KDF_HKDF_SHA256, HPKE_KEM_X25519_HKDF_SHA256, hpke_open_base, hpke_seal_base,
};
use crate::buffer::SlidingReadBuf;
use crate::prefixed::PrefixedStream;
use crate::BoxStream;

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

/// Server-side RFC 9849 Encrypted Client Hello (`0xFE0D`) interceptor.
///
/// Decapsulates `ClientHelloOuter` via HPKE (`DHKEM(X25519, HKDF-SHA256)`), expands
/// `ech_outer_extensions` (`0xFD00`), injects the reconstructed `ClientHelloInner` record
/// via [`PrefixedStream`], and wraps the underlying stream with [`EchConfirmStream`] to
/// stamp the 8-byte `ech accept confirmation` into `ServerHello.random[24..32]`.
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

    /// Inspects the initial TLS record on `stream`:
    /// - If `ClientHelloOuter` carries a valid `0xFE0D` outer ECH extension matching one of `self.keys`,
    ///   reconstructs `ClientHelloInner` and wraps `stream` with [`EchConfirmStream`].
    /// - Otherwise, replays all pre-read bytes unmodified via [`PrefixedStream`].
    pub async fn intercept(&self, mut stream: BoxStream) -> Result<(BoxStream, bool)> {
        let mut rbuf = SlidingReadBuf::with_capacity(2048);
        let hdr = rbuf.fill_exact(&mut stream, 5).await?;
        if hdr[0] != 0x16 || hdr[1] != 0x03 {
            let raw = Bytes::copy_from_slice(rbuf.as_slice());
            return Ok((PrefixedStream::boxed(raw, stream), false));
        }

        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let full_rec = rbuf.fill_exact(&mut stream, 5 + rec_len).await?;

        let Some((reconstructed_record, ch_inner_hs)) =
            self.try_decrypt_client_hello_outer(&full_rec[..5 + rec_len])?
        else {
            let raw = Bytes::copy_from_slice(rbuf.as_slice());
            return Ok((PrefixedStream::boxed(raw, stream), false));
        };

        rbuf.consume(5 + rec_len);
        let trailing = rbuf.take_remaining();

        let mut replay = BytesMut::with_capacity(reconstructed_record.len() + trailing.len());
        replay.extend_from_slice(&reconstructed_record);
        replay.extend_from_slice(&trailing);

        let confirm_wrapped = EchConfirmStream::new(stream, ch_inner_hs);
        Ok((PrefixedStream::boxed(replay.freeze(), confirm_wrapped), true))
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

/// QUIC server TLS configuration wrapper intercepting QUIC `CRYPTO` frames to perform RFC 9849
/// Encrypted Client Hello (`0xFE0D`) HPKE decapsulation and `ServerHello.random[24..32]`
pub struct EchQuicServerConfig {
    inner: std::sync::Arc<quinn::crypto::rustls::QuicServerConfig>,
    ech: std::sync::Arc<EchServerInterceptor>,
}

impl EchQuicServerConfig {
    pub fn new(
        inner: std::sync::Arc<quinn::crypto::rustls::QuicServerConfig>,
        ech: std::sync::Arc<EchServerInterceptor>,
    ) -> Self {
        Self { inner, ech }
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
        let inner_sess =
            quinn::crypto::ServerConfig::start_session(self.inner.clone(), version, params);
        Box::new(EchQuicSession {
            inner: inner_sess,
            ech: std::sync::Arc::clone(&self.ech),
            ch_in_buf: Vec::new(),
            decided_ch: false,
            accepted_inner_ch: None,
            patched_sh: false,
        })
    }
}

struct EchQuicSession {
    inner: Box<dyn quinn::crypto::Session>,
    ech: std::sync::Arc<EchServerInterceptor>,
    ch_in_buf: Vec<u8>,
    decided_ch: bool,
    accepted_inner_ch: Option<Vec<u8>>,
    patched_sh: bool,
}

impl quinn::crypto::Session for EchQuicSession {
    fn initial_keys(&self, dst_cid: &quinn::ConnectionId, side: quinn::Side) -> quinn::crypto::Keys {
        self.inner.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
        self.inner.handshake_data()
    }

    fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
        self.inner.peer_identity()
    }

    fn early_crypto(&self) -> Option<(Box<dyn quinn::crypto::HeaderKey>, Box<dyn quinn::crypto::PacketKey>)> {
        self.inner.early_crypto()
    }

    fn early_data_accepted(&self) -> Option<bool> {
        self.inner.early_data_accepted()
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> std::result::Result<bool, quinn_proto::TransportError> {
        if self.decided_ch {
            return self.inner.read_handshake(buf);
        }

        self.ch_in_buf.extend_from_slice(buf);
        if self.ch_in_buf.len() < 4 {
            return Ok(false);
        }
        if self.ch_in_buf[0] != 0x01 {
            self.decided_ch = true;
            let raw = std::mem::take(&mut self.ch_in_buf);
            return self.inner.read_handshake(&raw);
        }
        let hs_len = ((self.ch_in_buf[1] as usize) << 16)
            | ((self.ch_in_buf[2] as usize) << 8)
            | (self.ch_in_buf[3] as usize);
        if self.ch_in_buf.len() < 4 + hs_len {
            if self.ch_in_buf.len() > 65536 {
                return Err(quinn_proto::TransportError {
                    code: quinn::TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
                    frame: None,
                    reason: "ech client hello too large".into(),
                });
            }
            return Ok(false);
        }

        self.decided_ch = true;
        let raw = std::mem::take(&mut self.ch_in_buf);
        match self.ech.try_decrypt_client_hello_handshake(&raw) {
            Ok(Some(inner_hs)) => {
                let inner_ch_len = 4
                    + (((inner_hs[1] as usize) << 16)
                        | ((inner_hs[2] as usize) << 8)
                        | (inner_hs[3] as usize));
                self.accepted_inner_ch = Some(inner_hs[..inner_ch_len].to_vec());
                self.inner.read_handshake(&inner_hs)
            }
            Ok(None) => self.inner.read_handshake(&raw),
            Err(_) => Err(quinn_proto::TransportError {
                code: quinn::TransportErrorCode::crypto(0x32), // decode_error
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
        self.inner.transport_parameters()
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<quinn::crypto::Keys> {
        let start_idx = buf.len();
        let keys = self.inner.write_handshake(buf);
        if !self.patched_sh
            && let Some(ref inner_ch) = self.accepted_inner_ch
            && buf.len() > start_idx
            && let Ok(true) = patch_server_hello_handshake_in_place(inner_ch, &mut buf[start_idx..])
        {
            self.patched_sh = true;
        }
        keys
    }

    fn next_1rtt_keys(&mut self) -> Option<quinn::crypto::KeyPair<Box<dyn quinn::crypto::PacketKey>>> {
        self.inner.next_1rtt_keys()
    }

    fn is_valid_retry(&self, orig_dst_cid: &quinn::ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.inner.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> std::result::Result<(), quinn::crypto::ExportKeyingMaterialError> {
        self.inner.export_keying_material(output, label, context)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::tls::inbound::ech::confirm::{
        compute_ech_accept_confirmation, patch_server_hello_record_in_place,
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
}
