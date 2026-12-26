use anyhow::{Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rand::Rng;

/// Maximum plaintext bytes per Mieru data PDU (`32 KiB`).
pub const MAX_MIERU_PDU: usize = 32 * 1024;

/// Low-entropy wire block size (`8` bytes = 64 bits).
pub const LOW_ENTROPY_CHUNK_LEN: usize = 8;

/// Official Mieru `Common64Set` printable ASCII substitution alphabet.
pub const COMMON_64_SET: &[u8; 64] =
    b"WKYu29q87rl6ifoVgGGyiAN7JwYx8sgTSAebhHsySEeTfZKzWDOzhX6D1xneQlx0";

/// Mieru v3 Low-Entropy bit-scatter mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum LowEntropyMode {
    #[default]
    Off = 0,
    /// 4 ciphertext bytes (32 bits) spread across 8 wire bytes (`half_mask` popcount = 16).
    Mode1 = 1,
    /// 5 ciphertext bytes (40 bits) spread across 8 wire bytes (`half_mask` popcount = 20).
    Mode2 = 2,
    /// 6 ciphertext bytes (48 bits) spread across 8 wire bytes (`half_mask` popcount = 24).
    Mode3 = 3,
    /// 7 ciphertext bytes (56 bits) spread across 8 wire bytes (`half_mask` popcount = 28).
    Mode4 = 4,
}

impl LowEntropyMode {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Off),
            1 => Some(Self::Mode1),
            2 => Some(Self::Mode2),
            3 => Some(Self::Mode3),
            4 => Some(Self::Mode4),
            _ => None,
        }
    }
}

/// Returns `(source_bytes_per_8b_chunk, half_mask_one_bits)` for `mode` (`1..=4`).
#[inline]
pub const fn low_entropy_params(mode: u8) -> Option<(usize, u32)> {
    match mode {
        1 => Some((4, 16)),
        2 => Some((5, 20)),
        3 => Some((6, 24)),
        4 => Some((7, 28)),
        _ => None,
    }
}

/// Validates a Mieru low-entropy rotation step byte (`0..=15` right-rotate, `16..=240` step `16` left-rotate).
#[inline]
pub const fn is_valid_low_entropy_rotation(rot: u8) -> bool {
    rot <= 15 || (rot <= 240 && rot % 16 == 0)
}

/// Computes the low-entropy wire byte length (`multiple of 8`, `<= 65535`) for `extracted_len` raw ciphertext bytes.
pub fn low_entropy_encoded_len(extracted_len: usize, mode: u8) -> Result<usize> {
    let Some((src_per_chunk, _)) = low_entropy_params(mode) else {
        bail!("invalid low entropy mode {mode}");
    };
    if extracted_len == 0 {
        return Ok(0);
    }
    let encoded = extracted_len.div_ceil(src_per_chunk) * LOW_ENTROPY_CHUNK_LEN;
    if encoded > u16::MAX as usize {
        bail!(
            "encoded low-entropy payload length {encoded} for {extracted_len} bytes exceeds u16::MAX"
        );
    }
    Ok(encoded)
}

/// Rotates the 64-bit bitmask for 8-byte block index `chunk_idx`.
#[inline]
pub fn rotate_low_entropy_mask(mask64: u64, rotation: u8, chunk_idx: usize) -> u64 {
    if rotation == 0 || chunk_idx == 0 {
        return mask64;
    }
    let c = (chunk_idx % 64) as u32;
    if rotation <= 15 {
        mask64.rotate_right(c * u32::from(rotation))
    } else {
        mask64.rotate_left(c * u32::from(rotation / 16))
    }
}

#[inline]
const fn low_bits_u64(n: usize) -> u64 {
    if n >= 64 {
        u64::MAX
    } else if n == 0 {
        0
    } else {
        (1u64 << n) - 1
    }
}

/// Software `PDEP` (Parallel Bits Deposit): scatters contiguous low bits of `x` into `1`-positions of `mask`.
#[inline]
pub fn pdep64(x: u64, mut mask: u64) -> u64 {
    let mut out = 0u64;
    let mut bit = 1u64;
    while mask != 0 {
        let lowest = mask & mask.wrapping_neg();
        if (x & bit) != 0 {
            out |= lowest;
        }
        mask &= mask - 1;
        bit = bit.wrapping_shl(1);
    }
    out
}

/// Software `PEXT` (Parallel Bits Extract): gathers bits of `x` at `1`-positions of `mask` into contiguous low bits.
#[inline]
pub fn pext64(x: u64, mut mask: u64) -> u64 {
    let mut out = 0u64;
    let mut bit = 1u64;
    while mask != 0 {
        let lowest = mask & mask.wrapping_neg();
        if (x & lowest) != 0 {
            out |= bit;
        }
        mask &= mask - 1;
        bit = bit.wrapping_shl(1);
    }
    out
}

/// Samples a random 32-bit half-mask with exact popcount required by `mode` (`16`, `20`, `24`, or `28`).
pub fn sample_half_mask(mode: u8) -> Result<u32> {
    let Some((_, ones)) = low_entropy_params(mode) else {
        bail!("invalid low entropy mode {mode}");
    };
    let mut positions: [u32; 32] = std::array::from_fn(|i| i as u32);
    let mut rng = rand::thread_rng();
    let mut mask = 0u32;
    for i in 0..(ones as usize) {
        let j = rng.gen_range(i..32);
        positions.swap(i, j);
        mask |= 1u32 << positions[i];
    }
    debug_assert_eq!(mask.count_ones(), ones);
    Ok(mask)
}

/// Scatters high-entropy AEAD ciphertext bytes `src` into lower-entropy 8-byte blocks.
pub fn encode_low_entropy(
    src: &[u8],
    mode: u8,
    half_mask: u32,
    rotation: u8,
    padding_bit: u8,
) -> Result<Vec<u8>> {
    let Some((src_per_chunk, expected_ones)) = low_entropy_params(mode) else {
        bail!("invalid low entropy mode {mode}");
    };
    if half_mask.count_ones() != expected_ones {
        bail!(
            "low entropy mask has {} one-bits, want {expected_ones}",
            half_mask.count_ones()
        );
    }
    if !is_valid_low_entropy_rotation(rotation) {
        bail!("invalid low entropy mask rotation {rotation}");
    }

    let encoded_len = low_entropy_encoded_len(src.len(), mode)?;
    let mut out = vec![0u8; encoded_len];
    let mask64 = (u64::from(half_mask) << 32) | u64::from(half_mask);

    for (chunk_idx, piece) in src.chunks(src_per_chunk).enumerate() {
        let size = piece.len();
        let mut scratch = [0u8; LOW_ENTROPY_CHUNK_LEN];
        scratch[LOW_ENTROPY_CHUNK_LEN - size..].copy_from_slice(piece);

        let chunk_mask = rotate_low_entropy_mask(mask64, rotation, chunk_idx);
        let mut word = pdep64(u64::from_be_bytes(scratch), chunk_mask);
        if (padding_bit & 1) == 1 {
            word |= !pdep64(low_bits_u64(size * 8), chunk_mask);
        }
        let dst_off = chunk_idx * LOW_ENTROPY_CHUNK_LEN;
        out[dst_off..dst_off + LOW_ENTROPY_CHUNK_LEN].copy_from_slice(&word.to_be_bytes());
    }

    Ok(out)
}

/// Gathers high-entropy AEAD ciphertext bytes of length `extracted_len` from low-entropy `encoded`.
pub fn decode_low_entropy(
    encoded: &[u8],
    extracted_len: usize,
    mode: u8,
    half_mask: u32,
    rotation: u8,
) -> Result<Vec<u8>> {
    let Some((src_per_chunk, expected_ones)) = low_entropy_params(mode) else {
        bail!("invalid low entropy mode {mode}");
    };
    if extracted_len > MAX_MIERU_PDU {
        bail!("invalid extracted payload length {extracted_len}");
    }
    if half_mask.count_ones() != expected_ones {
        bail!(
            "low entropy mask has {} one-bits, want {expected_ones}",
            half_mask.count_ones()
        );
    }
    if !is_valid_low_entropy_rotation(rotation) {
        bail!("invalid low entropy mask rotation {rotation}");
    }
    let want_len = low_entropy_encoded_len(extracted_len, mode)?;
    if encoded.len() != want_len {
        bail!(
            "encoded low-entropy payload length is {}, want {want_len}",
            encoded.len()
        );
    }
    if extracted_len == 0 {
        return Ok(Vec::new());
    }

    let mut out = vec![0u8; extracted_len];
    let mask64 = (u64::from(half_mask) << 32) | u64::from(half_mask);
    let mut observed_pad_bit = 0u8;

    let mut chunk_idx = 0usize;
    let mut out_off = 0usize;
    while out_off < extracted_len {
        let size = src_per_chunk.min(extracted_len - out_off);
        let wire_off = chunk_idx * LOW_ENTROPY_CHUNK_LEN;
        let word = u64::from_be_bytes(
            encoded[wire_off..wire_off + LOW_ENTROPY_CHUNK_LEN]
                .try_into()
                .unwrap(),
        );
        let chunk_mask = rotate_low_entropy_mask(mask64, rotation, chunk_idx);
        let padding_mask = !pdep64(low_bits_u64(size * 8), chunk_mask);
        let padding_bits = word & padding_mask;

        if chunk_idx == 0 {
            if padding_bits == 0 {
                observed_pad_bit = 0;
            } else if padding_bits == padding_mask {
                observed_pad_bit = 1;
            } else {
                bail!("low entropy chunk {chunk_idx} has mixed padding bits");
            }
        } else if (observed_pad_bit == 0 && padding_bits != 0)
            || (observed_pad_bit == 1 && padding_bits != padding_mask)
        {
            bail!("low entropy chunk {chunk_idx} has non-uniform padding bits");
        }

        let gathered = pext64(word, chunk_mask).to_be_bytes();
        out[out_off..out_off + size]
            .copy_from_slice(&gathered[LOW_ENTROPY_CHUNK_LEN - size..]);

        out_off += size;
        chunk_idx += 1;
    }

    Ok(out)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NoncePatternKind {
    #[default]
    Random = 0,
    PrintableAscii = 1,
    Common64Subset = 2,
    FixedHexPrefixes = 3,
}

/// Mieru v3 TrafficPattern configuration (parsed from panel Base64 protobuf or constructed directly).
#[derive(Clone, Debug)]
pub struct TrafficPattern {
    pub nonce_kind: NoncePatternKind,
    pub nonce_min_len: usize,
    pub nonce_max_len: usize,
    pub nonce_apply_all_udp: bool,
    pub nonce_fixed_prefixes: Vec<Vec<u8>>,
    pub max_middle_padding: u8,
    pub max_end_padding: u8,
    pub low_entropy_mode: LowEntropyMode,
    pub low_entropy_rotation: u8,
    pub padding_bit: u8,
}

impl Default for TrafficPattern {
    fn default() -> Self {
        Self {
            nonce_kind: NoncePatternKind::PrintableAscii,
            nonce_min_len: 8,
            nonce_max_len: 12,
            nonce_apply_all_udp: false,
            nonce_fixed_prefixes: Vec::new(),
            max_middle_padding: 64,
            max_end_padding: 128,
            low_entropy_mode: LowEntropyMode::Off,
            low_entropy_rotation: 0,
            padding_bit: 0,
        }
    }
}

impl TrafficPattern {
    /// Creates a `TrafficPattern` explicitly enabling a `LowEntropyMode` and mask rotation.
    pub fn with_low_entropy(mode: LowEntropyMode, rotation: u8) -> Result<Self> {
        if !is_valid_low_entropy_rotation(rotation) {
            bail!("invalid low entropy mask rotation {rotation}");
        }
        Ok(Self {
            low_entropy_mode: mode,
            low_entropy_rotation: rotation,
            ..Self::default()
        })
    }

    /// Parses a Base64-encoded Mieru `TrafficPattern` protobuf string exported by `mieru export traffic-pattern`.
    pub fn parse_base64(encoded: &str) -> Result<Self> {
        let trimmed = encoded.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        let bytes = BASE64_STANDARD
            .decode(trimmed)
            .map_err(|e| anyhow!("decode traffic pattern base64 failed: {e}"))?;

        let mut pat = Self::default();
        walk_proto(&bytes, |field_num, varint_val, sub_bytes| {
            match field_num {
                4 => {
                    if let Some(sub) = sub_bytes {
                        walk_proto(sub, |f, v, s| {
                            match f {
                                1 => {
                                    pat.nonce_kind = match v {
                                        0 => NoncePatternKind::Random,
                                        1 => NoncePatternKind::PrintableAscii,
                                        2 => NoncePatternKind::Common64Subset,
                                        3 => NoncePatternKind::FixedHexPrefixes,
                                        _ => NoncePatternKind::PrintableAscii,
                                    };
                                }
                                2 => pat.nonce_apply_all_udp = v != 0,
                                3 => pat.nonce_min_len = (v as usize).min(12),
                                4 => pat.nonce_max_len = (v as usize).min(12),
                                5 => {
                                    if let Some(hex_raw) = s {
                                        let hex_str = std::str::from_utf8(hex_raw)?;
                                        let decoded = decode_hex(hex_str)?;
                                        if decoded.len() > 12 {
                                            bail!("nonce customHexStrings exceeds 12 bytes");
                                        }
                                        pat.nonce_fixed_prefixes.push(decoded);
                                    }
                                }
                                _ => {}
                            }
                            Ok(())
                        })?;
                    }
                }
                5 => {
                    if let Some(sub) = sub_bytes {
                        walk_proto(sub, |f, v, _| {
                            match f {
                                1 => pat.max_middle_padding = (v.min(255)) as u8,
                                2 => pat.max_end_padding = (v.min(255)) as u8,
                                _ => {}
                            }
                            Ok(())
                        })?;
                    }
                }
                6 => {
                    if let Some(sub) = sub_bytes {
                        walk_proto(sub, |f, v, _| {
                            match f {
                                1 => {
                                    pat.low_entropy_mode = LowEntropyMode::from_u8(v as u8)
                                        .ok_or_else(|| anyhow!("invalid lowEntropy mode {v}"))?;
                                }
                                2 => {
                                    let r = v as u8;
                                    if !is_valid_low_entropy_rotation(r) {
                                        bail!("invalid lowEntropy maskRotation {r}");
                                    }
                                    pat.low_entropy_rotation = r;
                                }
                                _ => {}
                            }
                            Ok(())
                        })?;
                    }
                }
                _ => {
                    let _ = varint_val;
                }
            }
            Ok(())
        })?;

        if pat.nonce_min_len > pat.nonce_max_len {
            pat.nonce_max_len = pat.nonce_min_len;
        }
        Ok(pat)
    }

    /// Rewrites the leading `0..=12` bytes of a 24-byte Mieru nonce before computing the 4-byte user hint tag.
    pub fn apply_to_nonce(&self, nonce: &mut [u8]) {
        let max_len = self.nonce_max_len.min(nonce.len()).min(12);
        let min_len = self.nonce_min_len.min(max_len);
        let mut rng = rand::thread_rng();
        let rewrite_len = if min_len >= max_len {
            max_len
        } else {
            rng.gen_range(min_len..=max_len)
        };

        match self.nonce_kind {
            NoncePatternKind::Random => {}
            NoncePatternKind::PrintableAscii => {
                for b in &mut nonce[..rewrite_len] {
                    let c = *b;
                    if (32..=126).contains(&c) {
                        continue;
                    }
                    let stripped = c & 0x7F;
                    if (32..=126).contains(&stripped) {
                        *b = stripped;
                    } else {
                        *b = rng.gen_range(32..=126);
                    }
                }
            }
            NoncePatternKind::Common64Subset => {
                for b in &mut nonce[..rewrite_len] {
                    *b = COMMON_64_SET[usize::from(*b & 0x3F)];
                }
            }
            NoncePatternKind::FixedHexPrefixes => {
                if !self.nonce_fixed_prefixes.is_empty() {
                    let pick =
                        &self.nonce_fixed_prefixes[rng.gen_range(0..self.nonce_fixed_prefixes.len())];
                    let n = pick.len().min(nonce.len());
                    nonce[..n].copy_from_slice(&pick[..n]);
                }
            }
        }
    }

    /// Returns the maximum plaintext bytes that fit in a single TCP data frame without exceeding `u16::MAX` wire length.
    pub fn max_data_fragment(&self) -> usize {
        match low_entropy_params(self.low_entropy_mode as u8) {
            None => MAX_MIERU_PDU,
            Some((src_per_chunk, _)) => {
                MAX_MIERU_PDU.min((u16::MAX as usize / LOW_ENTROPY_CHUNK_LEN) * src_per_chunk)
            }
        }
    }

    /// Returns the maximum plaintext bytes per standalone UDP data segment (`<= 1500` wire MTU):
    /// `mode * 164 + 492` (`656B`, `820B`, `984B`, `1148B`) for low-entropy modes `1..=4`,
    /// or `1200B` when low-entropy mode is disabled.
    pub fn max_udp_data_fragment(&self) -> usize {
        match self.low_entropy_mode as u8 {
            m @ 1..=4 => usize::from(m) * 164 + 492,
            _ => 1200,
        }
    }
}

#[inline]
fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("invalid hex byte 0x{b:02x}"),
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        bail!("odd-length hex string");
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn read_proto_varint(buf: &[u8]) -> Result<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for (idx, &b) in buf.iter().enumerate() {
        val |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Ok((val, idx + 1));
        }
        shift += 7;
        if shift >= 64 {
            bail!("protobuf varint overflow");
        }
    }
    bail!("truncated protobuf varint")
}

fn walk_proto<F>(mut buf: &[u8], mut f: F) -> Result<()>
where
    F: FnMut(u32, u64, Option<&[u8]>) -> Result<()>,
{
    while !buf.is_empty() {
        let (tag, n) = read_proto_varint(buf)?;
        buf = &buf[n..];
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        match wire_type {
            0 => {
                let (v, vn) = read_proto_varint(buf)?;
                buf = &buf[vn..];
                f(field_num, v, None)?;
            }
            1 => {
                if buf.len() < 8 {
                    bail!("truncated protobuf fixed64");
                }
                buf = &buf[8..];
            }
            2 => {
                let (len, ln) = read_proto_varint(buf)?;
                buf = &buf[ln..];
                let len = len as usize;
                if buf.len() < len {
                    bail!("truncated protobuf bytes field");
                }
                let sub = &buf[..len];
                buf = &buf[len..];
                f(field_num, 0, Some(sub))?;
            }
            5 => {
                if buf.len() < 4 {
                    bail!("truncated protobuf fixed32");
                }
                buf = &buf[4..];
            }
            other => bail!("unsupported protobuf wire type {other}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_hex_non_ascii_utf8_never_panics() {
        assert_eq!(decode_hex("").unwrap(), Vec::<u8>::new());
        assert_eq!(
            decode_hex("00ffAb12").unwrap(),
            vec![0x00, 0xff, 0xab, 0x12]
        );
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("zz").is_err());
        // Multi-byte UTF-8 strings with even byte length (e.g. 6 bytes for "中文", 4 bytes for "a中")
        // previously panicked on `&s[i..i + 2]`; must return clean `Err`!
        assert!(decode_hex("中文").is_err());
        assert!(decode_hex("a中").is_err());
        assert!(decode_hex("🦀").is_err());

        // Also test via `TrafficPattern::parse_base64` with field 4 -> subfield 5 (`customHexStrings = "中文"`)
        // Submessage: tag=(5<<3)|2 = 0x2a, len=6, "中文" (e4 b8 ad e6 96 87) -> 8 bytes
        // Outer message: tag=(4<<3)|2 = 0x22, len=8, submessage
        let mut proto = vec![0x22, 0x08, 0x2a, 0x06];
        proto.extend_from_slice("中文".as_bytes());
        let b64 = BASE64_STANDARD.encode(&proto);
        assert!(TrafficPattern::parse_base64(&b64).is_err());
    }

    #[test]
    fn test_max_udp_data_fragment_scales_with_low_entropy_mode() {
        assert_eq!(TrafficPattern::default().max_udp_data_fragment(), 1200);
        assert_eq!(
            TrafficPattern::with_low_entropy(LowEntropyMode::Mode1, 0)
                .unwrap()
                .max_udp_data_fragment(),
            656
        );
        assert_eq!(
            TrafficPattern::with_low_entropy(LowEntropyMode::Mode2, 0)
                .unwrap()
                .max_udp_data_fragment(),
            820
        );
        assert_eq!(
            TrafficPattern::with_low_entropy(LowEntropyMode::Mode3, 0)
                .unwrap()
                .max_udp_data_fragment(),
            984
        );
        assert_eq!(
            TrafficPattern::with_low_entropy(LowEntropyMode::Mode4, 0)
                .unwrap()
                .max_udp_data_fragment(),
            1148
        );
    }
}
