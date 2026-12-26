use anyhow::{Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use rand::{Rng, RngCore};
use soga_crypto::AeadCipher;
use soga_crypto::aead::{AEAD_TAG_LEN, increment_nonce_be};

use crate::protocol::mieru::entropy::{
    LOW_ENTROPY_CHUNK_LEN, LowEntropyMode, MAX_MIERU_PDU, TrafficPattern, decode_low_entropy,
    encode_low_entropy, is_valid_low_entropy_rotation, low_entropy_encoded_len,
    low_entropy_params, sample_half_mask,
};
use crate::protocol::mieru::secret::MIERU_NONCE_LEN;

/// Plaintext length of every Mieru segment metadata header (`32` bytes).
pub const MIERU_HEADER_PLAIN_LEN: usize = 32;

/// Encrypted length of a Mieru segment metadata header (`32B + 16B Poly1305 Tag = 48B`).
pub const MIERU_HEADER_WIRE_LEN: usize = MIERU_HEADER_PLAIN_LEN + AEAD_TAG_LEN;

/// Minimum wire length of an initial TCP flight or any standalone Mieru UDP datagram (`24B Nonce + 48B Header = 72B`).
pub const MIERU_MIN_PACKET_LEN: usize = MIERU_NONCE_LEN + MIERU_HEADER_WIRE_LEN;

/// Maximum payload allowed on `OpenSession` / `CloseSession` control segments (`1024` bytes).
pub const MAX_SESSION_CTRL_PAYLOAD: u16 = 1024;

/// Mieru v3 segment protocol opcodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ProtocolType {
    CloseConnRequest = 0,
    CloseConnResponse = 1,
    OpenSessionRequest = 2,
    OpenSessionResponse = 3,
    CloseSessionRequest = 4,
    CloseSessionResponse = 5,
    DataClientToServer = 6,
    DataServerToClient = 7,
    AckClientToServer = 8,
    AckServerToClient = 9,
    DataClientToServerLowEntropy = 10,
    DataServerToClientLowEntropy = 11,
}

impl ProtocolType {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::CloseConnRequest),
            1 => Some(Self::CloseConnResponse),
            2 => Some(Self::OpenSessionRequest),
            3 => Some(Self::OpenSessionResponse),
            4 => Some(Self::CloseSessionRequest),
            5 => Some(Self::CloseSessionResponse),
            6 => Some(Self::DataClientToServer),
            7 => Some(Self::DataServerToClient),
            8 => Some(Self::AckClientToServer),
            9 => Some(Self::AckServerToClient),
            10 => Some(Self::DataClientToServerLowEntropy),
            11 => Some(Self::DataServerToClientLowEntropy),
            _ => None,
        }
    }

    #[inline]
    pub const fn is_low_entropy(self) -> bool {
        matches!(
            self,
            Self::DataClientToServerLowEntropy | Self::DataServerToClientLowEntropy
        )
    }

    #[inline]
    pub const fn is_session_control(self) -> bool {
        matches!(
            self,
            Self::OpenSessionRequest
                | Self::OpenSessionResponse
                | Self::CloseSessionRequest
                | Self::CloseSessionResponse
        )
    }

    #[inline]
    pub const fn is_data_or_ack(self) -> bool {
        matches!(
            self,
            Self::DataClientToServer
                | Self::DataServerToClient
                | Self::AckClientToServer
                | Self::AckServerToClient
                | Self::DataClientToServerLowEntropy
                | Self::DataServerToClientLowEntropy
        )
    }
}

/// 32-byte Mieru segment metadata header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentMetadata {
    pub protocol: ProtocolType,
    /// Unix minute timestamp (`unix_secs / 60`).
    pub timestamp_min: u32,
    pub session_id: u32,
    pub seq: u32,
    /// Status byte for session control segments (`OpenSession*` / `CloseSession*`).
    pub status: u8,
    /// Unacknowledged sequence number (`Data*` / `Ack*`).
    pub unack_seq: u32,
    /// Flow-control window size (`Data*` / `Ack*`).
    pub window_size: u16,
    /// Fragment index (`Data*` / `Ack*`).
    pub fragment: u8,
    /// Prefix padding length between encrypted header and encrypted payload (`Data*` / `Ack*`).
    pub prefix_padding_len: u8,
    /// Wire payload ciphertext body length (excluding the 16-byte AEAD tag!).
    pub payload_len: u16,
    /// Trailing padding length after encrypted payload + tag.
    pub suffix_padding_len: u8,
    /// Low-entropy bit-scatter mode (`1..=4` when `protocol` is `10` or `11`).
    pub low_entropy_mode: u8,
    /// 32-bit half-mask duplicated into 64-bit scatter/gather mask (`bytes 25..29`).
    pub low_entropy_mask: u32,
    /// raw ciphertext body length prior to low-entropy bit-expansion (`bytes 29..31`).
    pub extracted_payload_len: u16,
    /// Per-chunk 64-bit mask rotation step (`byte 31`).
    pub low_entropy_rotation: u8,
}

impl SegmentMetadata {
    pub fn new_session_ctrl(
        protocol: ProtocolType,
        session_id: u32,
        seq: u32,
        now_secs: u64,
    ) -> Self {
        Self {
            protocol,
            timestamp_min: (now_secs / 60) as u32,
            session_id,
            seq,
            status: 0,
            unack_seq: 0,
            window_size: 0,
            fragment: 0,
            prefix_padding_len: 0,
            payload_len: 0,
            suffix_padding_len: 0,
            low_entropy_mode: 0,
            low_entropy_mask: 0,
            extracted_payload_len: 0,
            low_entropy_rotation: 0,
        }
    }

    pub fn new_data(
        protocol: ProtocolType,
        session_id: u32,
        seq: u32,
        unack_seq: u32,
        window_size: u16,
        now_secs: u64,
    ) -> Self {
        Self {
            protocol,
            timestamp_min: (now_secs / 60) as u32,
            session_id,
            seq,
            status: 0,
            unack_seq,
            window_size,
            fragment: 0,
            prefix_padding_len: 0,
            payload_len: 0,
            suffix_padding_len: 0,
            low_entropy_mode: 0,
            low_entropy_mask: 0,
            extracted_payload_len: 0,
            low_entropy_rotation: 0,
        }
    }

    /// Serializes this metadata header into its exact 32-byte plaintext layout.
    pub fn marshal(&self) -> [u8; MIERU_HEADER_PLAIN_LEN] {
        let mut b = [0u8; MIERU_HEADER_PLAIN_LEN];
        b[0] = self.protocol as u8;
        b[2..6].copy_from_slice(&self.timestamp_min.to_be_bytes());
        b[6..10].copy_from_slice(&self.session_id.to_be_bytes());
        b[10..14].copy_from_slice(&self.seq.to_be_bytes());

        if self.protocol.is_session_control() {
            b[14] = self.status;
            b[15..17].copy_from_slice(&self.payload_len.to_be_bytes());
            b[17] = self.suffix_padding_len;
        } else if self.protocol.is_data_or_ack() {
            b[14..18].copy_from_slice(&self.unack_seq.to_be_bytes());
            b[18..20].copy_from_slice(&self.window_size.to_be_bytes());
            b[20] = self.fragment;
            b[21] = self.prefix_padding_len;
            b[22..24].copy_from_slice(&self.payload_len.to_be_bytes());
            b[24] = self.suffix_padding_len;
        }

        if self.protocol.is_low_entropy() {
            b[1] = self.low_entropy_mode;
            b[25..29].copy_from_slice(&self.low_entropy_mask.to_be_bytes());
            b[29..31].copy_from_slice(&self.extracted_payload_len.to_be_bytes());
            b[31] = self.low_entropy_rotation;
        }
        b
    }

    /// Parses and validates a 32-byte decrypted metadata header against `now_secs` (`±1` minute window).
    pub fn unmarshal_at(b: &[u8], now_secs: u64) -> Result<Self> {
        if b.len() != MIERU_HEADER_PLAIN_LEN {
            bail!(
                "mieru metadata length {}, want {MIERU_HEADER_PLAIN_LEN}",
                b.len()
            );
        }

        let stamp = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
        let now_min = (now_secs / 60) as u32;
        if stamp.abs_diff(now_min) > 1 {
            bail!(
                "invalid mieru metadata timestamp {}",
                u64::from(stamp) * 60
            );
        }

        let raw_proto = b[0];
        let Some(protocol) = ProtocolType::from_u8(raw_proto) else {
            bail!("unknown mieru protocol type {raw_proto}");
        };
        if matches!(
            protocol,
            ProtocolType::CloseConnRequest | ProtocolType::CloseConnResponse
        ) {
            // Connection close control frames carry only common prefix
        }

        let session_id = u32::from_be_bytes([b[6], b[7], b[8], b[9]]);
        let seq = u32::from_be_bytes([b[10], b[11], b[12], b[13]]);

        let mut meta = Self {
            protocol,
            timestamp_min: stamp,
            session_id,
            seq,
            status: 0,
            unack_seq: 0,
            window_size: 0,
            fragment: 0,
            prefix_padding_len: 0,
            payload_len: 0,
            suffix_padding_len: 0,
            low_entropy_mode: 0,
            low_entropy_mask: 0,
            extracted_payload_len: 0,
            low_entropy_rotation: 0,
        };

        if protocol.is_session_control() {
            meta.status = b[14];
            meta.payload_len = u16::from_be_bytes([b[15], b[16]]);
            meta.suffix_padding_len = b[17];
            if meta.payload_len > MAX_SESSION_CTRL_PAYLOAD {
                bail!(
                    "mieru session payload size {} exceeds maximum {MAX_SESSION_CTRL_PAYLOAD}",
                    meta.payload_len
                );
            }
        } else if protocol.is_data_or_ack() {
            meta.unack_seq = u32::from_be_bytes([b[14], b[15], b[16], b[17]]);
            meta.window_size = u16::from_be_bytes([b[18], b[19]]);
            meta.fragment = b[20];
            meta.prefix_padding_len = b[21];
            meta.payload_len = u16::from_be_bytes([b[22], b[23]]);
            meta.suffix_padding_len = b[24];

            if protocol.is_low_entropy() {
                meta.low_entropy_mode = b[1];
                meta.low_entropy_mask = u32::from_be_bytes([b[25], b[26], b[27], b[28]]);
                meta.extracted_payload_len = u16::from_be_bytes([b[29], b[30]]);
                meta.low_entropy_rotation = b[31];
                meta.validate_low_entropy()?;
            }
        }

        Ok(meta)
    }

    pub fn validate_low_entropy(&self) -> Result<()> {
        if usize::from(self.extracted_payload_len) > MAX_MIERU_PDU {
            bail!(
                "invalid extracted payload length {}",
                self.extracted_payload_len
            );
        }
        if usize::from(self.payload_len) % LOW_ENTROPY_CHUNK_LEN != 0 {
            bail!("invalid low entropy payload length {}", self.payload_len);
        }
        let Some((_, expected_ones)) = low_entropy_params(self.low_entropy_mode) else {
            bail!("invalid low entropy mode {}", self.low_entropy_mode);
        };
        if self.low_entropy_mask.count_ones() != expected_ones {
            bail!(
                "low entropy mask has {} one-bits, want {expected_ones}",
                self.low_entropy_mask.count_ones()
            );
        }
        if !is_valid_low_entropy_rotation(self.low_entropy_rotation) {
            bail!(
                "invalid low entropy mask rotation {}",
                self.low_entropy_rotation
            );
        }
        if self.extracted_payload_len == 0 {
            if self.payload_len != 0 {
                bail!(
                    "low entropy payload length is {}, want 0",
                    self.payload_len
                );
            }
            return Ok(());
        }
        let want = low_entropy_encoded_len(
            usize::from(self.extracted_payload_len),
            self.low_entropy_mode,
        )?;
        if usize::from(self.payload_len) != want {
            bail!(
                "low entropy payload length is {}, want {want}",
                self.payload_len
            );
        }
        Ok(())
    }
}

/// Decoded Mieru segment (`SegmentMetadata` + decrypted plaintext payload).
#[derive(Clone, Debug)]
pub struct DecodedSegment {
    pub meta: SegmentMetadata,
    pub payload: Bytes,
}

/// Skewed low-length random padding sampler matching `ofUaiB3MIo` (`int(amount * r^1.5)`).
pub fn sample_skewed_padding_len(max_inclusive: u8) -> u8 {
    if max_inclusive == 0 {
        return 0;
    }
    let mut rng = rand::thread_rng();
    let amount = f64::from(rng.gen_range(0..=u32::from(max_inclusive)));
    let r: f64 = rng.r#gen();
    (amount * (r * r * r).sqrt()) as u8
}

/// Generates printable-ASCII-enriched random padding bytes matching `rRHwjt` / `goAOlbfD50OV`.
pub fn generate_padding_bytes(len: u8, printable_ascii: bool) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; usize::from(len)];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    if printable_ascii {
        let mut rng = rand::thread_rng();
        for b in &mut buf {
            if !(32..=126).contains(b) {
                let c7 = *b & 0x7F;
                *b = if (32..=126).contains(&c7) {
                    c7
                } else {
                    rng.gen_range(32..=126)
                };
            }
        }
    }
    buf
}

/// Seals a Mieru segment (`[optional 24B outer nonce] || 48B EncHeader || PrefixPad || [EncBody + 16B Tag] || SuffixPad`)
/// while advancing `nonce` big-endian after each AEAD operation.
pub fn seal_stream_segment(
    cipher: &AeadCipher,
    nonce: &mut [u8; MIERU_NONCE_LEN],
    include_outer_nonce: bool,
    mut meta: SegmentMetadata,
    plaintext: &[u8],
    pattern: Option<&TrafficPattern>,
    enable_low_entropy: bool,
) -> Result<Bytes> {
    let max_mid = pattern.map(|p| p.max_middle_padding).unwrap_or(64);
    let max_end = pattern.map(|p| p.max_end_padding).unwrap_or(128);

    let prefix_len = if meta.protocol.is_data_or_ack() {
        sample_skewed_padding_len(max_mid)
    } else {
        0
    };
    let suffix_len = sample_skewed_padding_len(max_end);

    let mut use_low_entropy = false;
    let mut wire_body_len = plaintext.len();

    if enable_low_entropy && !plaintext.is_empty() {
        if let Some(pat) = pattern {
            if pat.low_entropy_mode != LowEntropyMode::Off {
                let mode_u8 = pat.low_entropy_mode as u8;
                wire_body_len = low_entropy_encoded_len(plaintext.len(), mode_u8)?;
                meta.protocol = match meta.protocol {
                    ProtocolType::DataClientToServer => ProtocolType::DataClientToServerLowEntropy,
                    ProtocolType::DataServerToClient => ProtocolType::DataServerToClientLowEntropy,
                    other => other,
                };
                if meta.protocol.is_low_entropy() {
                    use_low_entropy = true;
                    meta.low_entropy_mode = mode_u8;
                    meta.low_entropy_rotation = pat.low_entropy_rotation;
                    meta.low_entropy_mask = sample_half_mask(mode_u8)?;
                    meta.extracted_payload_len = plaintext.len() as u16;
                }
            }
        }
    }

    if wire_body_len > u16::MAX as usize {
        bail!("mieru segment payload exceeds u16::MAX: {wire_body_len}");
    }

    meta.prefix_padding_len = prefix_len;
    meta.payload_len = wire_body_len as u16;
    meta.suffix_padding_len = suffix_len;

    let total_cap = (if include_outer_nonce {
        MIERU_NONCE_LEN
    } else {
        0
    }) + MIERU_HEADER_WIRE_LEN
        + usize::from(prefix_len)
        + (if plaintext.is_empty() {
            0
        } else {
            wire_body_len + AEAD_TAG_LEN
        })
        + usize::from(suffix_len);

    let mut out = BytesMut::with_capacity(total_cap);
    if include_outer_nonce {
        out.put_slice(nonce);
    }

    // 1. Seal 32B header with current `nonce`, then increment `nonce` big-endian!
    let mut hdr_plain = meta.marshal();
    let hdr_tag = cipher.seal_in_place_separate_tag(nonce, &[], &mut hdr_plain)?;
    increment_nonce_be(nonce);
    out.put_slice(&hdr_plain);
    out.put_slice(&hdr_tag);

    // 2. Optional prefix padding
    if prefix_len > 0 {
        out.put_slice(&generate_padding_bytes(prefix_len, false));
    }

    // 3. Optional encrypted payload (optionally low-entropy bit-scattered before detached 16B tag)
    if !plaintext.is_empty() {
        let mut body_ct = plaintext.to_vec();
        let body_tag = cipher.seal_in_place_separate_tag(nonce, &[], &mut body_ct)?;
        increment_nonce_be(nonce);

        if use_low_entropy {
            let pad_bit = pattern.map(|p| p.padding_bit).unwrap_or(0);
            let expanded = encode_low_entropy(
                &body_ct,
                meta.low_entropy_mode,
                meta.low_entropy_mask,
                meta.low_entropy_rotation,
                pad_bit,
            )?;
            out.put_slice(&expanded);
        } else {
            out.put_slice(&body_ct);
        }
        out.put_slice(&body_tag);
    }

    // 4. Trailing suffix padding
    if suffix_len > 0 {
        out.put_slice(&generate_padding_bytes(
            suffix_len,
            meta.protocol.is_session_control(),
        ));
    }

    Ok(out.freeze())
}

/// Decrypts the body of a Mieru segment given an already decrypted `meta` and raw encrypted payload slice (`wire_payload_with_tag`).
pub fn open_segment_payload(
    cipher: &AeadCipher,
    nonce: &[u8; MIERU_NONCE_LEN],
    meta: &SegmentMetadata,
    wire_payload_with_tag: &[u8],
) -> Result<Bytes> {
    if meta.payload_len == 0 {
        return Ok(Bytes::new());
    }
    let wire_body_len = usize::from(meta.payload_len);
    if wire_payload_with_tag.len() != wire_body_len + AEAD_TAG_LEN {
        bail!(
            "mieru encrypted payload length mismatch: got {}, want {}",
            wire_payload_with_tag.len(),
            wire_body_len + AEAD_TAG_LEN
        );
    }

    let mut combined = if meta.protocol.is_low_entropy() {
        let gathered = decode_low_entropy(
            &wire_payload_with_tag[..wire_body_len],
            usize::from(meta.extracted_payload_len),
            meta.low_entropy_mode,
            meta.low_entropy_mask,
            meta.low_entropy_rotation,
        )?;
        let mut buf = Vec::with_capacity(gathered.len() + AEAD_TAG_LEN);
        buf.extend_from_slice(&gathered);
        buf.extend_from_slice(&wire_payload_with_tag[wire_body_len..]);
        buf
    } else {
        wire_payload_with_tag.to_vec()
    };

    let pt_len = cipher.open_in_place(nonce, &[], &mut combined)?.len();
    combined.truncate(pt_len);
    Ok(Bytes::from(combined))
}
