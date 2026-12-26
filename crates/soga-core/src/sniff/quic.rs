use std::net::IpAddr;
use std::str::FromStr;

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use anyhow::{Result, anyhow, bail};
use hkdf::Hkdf;
use sha2::Sha256;

/// QUIC Version 1 (RFC 9000 / RFC 9001).
pub const QUIC_VERSION_1: u32 = 0x0000_0001;
/// QUIC IETF draft-29.
pub const QUIC_VERSION_DRAFT_29: u32 = 0xFF00_001D;
/// QUIC Version 2 (RFC 9369).
pub const QUIC_VERSION_2: u32 = 0x6B33_43CF;

/// RFC 9001 §5.2 Initial Salt for QUIC v1 (`38762cf7f55934b34d179ae6a4c80cadccbb7f0a`).
pub const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
    0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];

/// IETF draft-29 Initial Salt (`afbfec289993d24c9e9786f19c6111e04390a899`).
pub const QUIC_DRAFT29_INITIAL_SALT: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11,
    0xe0, 0x43, 0x90, 0xa8, 0x99,
];

/// RFC 9369 §3.3.1 Initial Salt for QUIC v2 (`0dede3def700a6db819381be6e269dcbf9bd2ed9`).
pub const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
    0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
];

/// Upper cap (`16 KiB`) on buffered QUIC Initial `CRYPTO` bytes per flow (accommodating PQ `X25519MLKEM768` ClientHellos).
pub const MAX_QUIC_CRYPTO_REASSEMBLY_LEN: usize = 16 * 1024;

/// Derived client Initial secrets (`key`, `iv`, `hp`) for QUIC v1, draft-29, or v2.
#[derive(Clone, Copy, Debug)]
pub struct QuicInitialKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

/// TLS 1.3 `HKDF-Expand-Label` (`RFC 8446 §7.1`).
pub fn tls13_hkdf_expand_label(hkdf: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) -> Result<()> {
    let full_label_len = 6 + label.len();
    if full_label_len > 255 || out.len() > u16::MAX as usize {
        bail!("invalid HKDF-Expand-Label length");
    }
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0x00); // empty Context
    hkdf.expand(&info, out)
        .map_err(|_| anyhow!("HKDF-Expand-Label output length overflow"))
}

/// Derives client Initial AEAD + Header Protection keys from `version` and `dcid`.
pub fn derive_quic_client_initial_keys(version: u32, dcid: &[u8]) -> Option<QuicInitialKeys> {
    let (salt, is_v2) = match version {
        QUIC_VERSION_1 => (&QUIC_V1_INITIAL_SALT, false),
        QUIC_VERSION_DRAFT_29 => (&QUIC_DRAFT29_INITIAL_SALT, false),
        QUIC_VERSION_2 => (&QUIC_V2_INITIAL_SALT, true),
        _ => return None,
    };

    let initial_hkdf = Hkdf::<Sha256>::new(Some(salt), dcid);
    let mut client_initial_secret = [0u8; 32];
    tls13_hkdf_expand_label(&initial_hkdf, b"client in", &mut client_initial_secret).ok()?;

    let client_hkdf = Hkdf::<Sha256>::from_prk(&client_initial_secret).ok()?;
    let (key_label, iv_label, hp_label): (&[u8], &[u8], &[u8]) = if is_v2 {
        (b"quicv2 key", b"quicv2 iv", b"quicv2 hp")
    } else {
        (b"quic key", b"quic iv", b"quic hp")
    };

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    tls13_hkdf_expand_label(&client_hkdf, key_label, &mut key).ok()?;
    tls13_hkdf_expand_label(&client_hkdf, iv_label, &mut iv).ok()?;
    tls13_hkdf_expand_label(&client_hkdf, hp_label, &mut hp).ok()?;

    Some(QuicInitialKeys { key, iv, hp })
}

/// Decodes a QUIC RFC 9000 §16 variable-length integer from `buf`, returning `(value, consumed_bytes)`.
#[inline]
pub fn read_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let tag = first >> 6;
    let len = 1usize << tag;
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3F);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

/// Encodes `val` as a minimal QUIC RFC 9000 §16 variable-length integer.
pub fn write_quic_varint(out: &mut Vec<u8>, val: u64) {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        out.extend_from_slice(&((val as u16) | 0x4000).to_be_bytes());
    } else if val < (1 << 30) {
        out.extend_from_slice(&((val as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(val | 0xC000_0000_0000_0000).to_be_bytes());
    }
}

/// Returns `true` if `(first_byte, version)` represents a QUIC Long-Header `Initial` packet.
///
/// - QUIC v1 & draft-29 (RFC 9000 §17.2): Long Packet Type `0b00` (`(first_byte & 0x30) == 0x00`).
/// - QUIC v2 (RFC 9369 §3.2): Long Packet Type `0b01` (`(first_byte & 0x30) == 0x10`).
#[inline]
pub const fn is_quic_initial_long_header(first_byte: u8, version: u32) -> bool {
    if (first_byte & 0xC0) != 0xC0 {
        return false;
    }
    let pkt_type = (first_byte & 0x30) >> 4;
    match version {
        QUIC_VERSION_1 | QUIC_VERSION_DRAFT_29 => pkt_type == 0x00,
        QUIC_VERSION_2 => pkt_type == 0x01,
        _ => false,
    }
}

/// Stateful out-of-order / multi-datagram QUIC Initial `CRYPTO (0x06)` stream reassembler.
#[derive(Clone, Debug, Default)]
pub struct QuicCryptoAssembler {
    buf: Vec<u8>,
    present: Vec<bool>,
}

impl QuicCryptoAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn insert_chunk(&mut self, offset: usize, data: &[u8]) {
        if data.is_empty() || offset >= MAX_QUIC_CRYPTO_REASSEMBLY_LEN {
            return;
        }
        let end = offset
            .saturating_add(data.len())
            .min(MAX_QUIC_CRYPTO_REASSEMBLY_LEN);
        let copy_len = end - offset;
        if self.buf.len() < end {
            self.buf.resize(end, 0);
            self.present.resize(end, false);
        }
        self.buf[offset..end].copy_from_slice(&data[..copy_len]);
        self.present[offset..end].fill(true);
    }

    /// Returns the longest contiguous prefix starting at byte offset `0`.
    pub fn contiguous_prefix(&self) -> &[u8] {
        let len = self.present.iter().take_while(|&&b| b).count();
        &self.buf[..len]
    }

    /// Attempts to extract the TLS 1.3 `ClientHello` SNI from the reassembled `CRYPTO` stream.
    pub fn try_extract_sni(&self) -> Option<String> {
        let prefix = self.contiguous_prefix();
        parse_tls_handshake_message_sni(prefix)
    }
}

/// Decrypts one or more coalesced QUIC Initial packets inside a single UDP `datagram`,
/// feeding all `CRYPTO (0x06)` frames into `assembler` and returning `Some(sni)` as soon as
/// the embedded TLS 1.3 `ClientHelloserver_name` extension is complete.
pub fn sniff_quic_datagram_into(
    datagram: &[u8],
    assembler: &mut QuicCryptoAssembler,
) -> Option<String> {
    let mut cursor = 0usize;
    let mut decrypted_any = false;

    while cursor + 7 <= datagram.len() {
        let pkt = &datagram[cursor..];
        let first_byte = pkt[0];
        // Short header has bit 7 == 0; coalesced short-header packet ends Initial inspection.
        if (first_byte & 0x80) == 0 {
            break;
        }
        let version = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
        let dcid_len = pkt[5] as usize;
        if dcid_len > 20 || pkt.len() < 6 + dcid_len + 1 {
            break;
        }
        let dcid = &pkt[6..6 + dcid_len];
        let scid_len = pkt[6 + dcid_len] as usize;
        let mut pos = 7 + dcid_len + scid_len;
        if scid_len > 20 || pkt.len() < pos {
            break;
        }

        if !is_quic_initial_long_header(first_byte, version) {
            break;
        }

        let (token_len, tok_vi_bytes) = read_quic_varint(&pkt[pos..])?;
        pos = pos.checked_add(tok_vi_bytes)?.checked_add(usize::try_from(token_len).ok()?)?;
        if pos >= pkt.len() {
            break;
        }

        let (rem_len_u64, len_vi_bytes) = read_quic_varint(&pkt[pos..])?;
        let rem_len = usize::try_from(rem_len_u64).ok()?;
        let pn_offset = pos.checked_add(len_vi_bytes)?;
        let pkt_total_len = pn_offset.checked_add(rem_len)?;
        if pkt_total_len > pkt.len() {
            break;
        }

        // RFC 9001 §5.4.2: 16-byte sample starts strictly at `pn_offset + 4`.
        if pn_offset + 20 <= pkt_total_len
            && let Some(keys) = derive_quic_client_initial_keys(version, dcid)
            && let Ok(hp_cipher) = Aes128::new_from_slice(&keys.hp)
        {
            let mut mask = aes::Block::clone_from_slice(&pkt[pn_offset + 4..pn_offset + 20]);
            hp_cipher.encrypt_block(&mut mask);

            let unmasked_first = first_byte ^ (mask[0] & 0x0F);
            let pn_len = ((unmasked_first & 0x03) + 1) as usize;

            if pn_offset + pn_len + 16 <= pkt_total_len {
                let mut aad = pkt[..pn_offset + pn_len].to_vec();
                aad[0] = unmasked_first;

                let mut pn_val = 0u64;
                for i in 0..pn_len {
                    let b = pkt[pn_offset + i] ^ mask[1 + i];
                    aad[pn_offset + i] = b;
                    pn_val = (pn_val << 8) | u64::from(b);
                }

                let mut nonce_bytes = keys.iv;
                let pn_be = pn_val.to_be_bytes();
                for i in 0..8 {
                    nonce_bytes[4 + i] ^= pn_be[i];
                }

                let ciphertext = &pkt[pn_offset + pn_len..pkt_total_len];
                if let Ok(aead) = Aes128Gcm::new_from_slice(&keys.key)
                    && let Ok(plaintext) = aead.decrypt(
                        Nonce::from_slice(&nonce_bytes),
                        Payload {
                            msg: ciphertext,
                            aad: &aad,
                        },
                    )
                {
                    decrypted_any = true;
                    extract_crypto_frames(&plaintext, assembler);
                }
            }
        }

        cursor += pkt_total_len;
    }

    if decrypted_any {
        assembler.try_extract_sni()
    } else {
        None
    }
}

/// Stateless single-datagram convenience wrapper for QUIC Initial SNI sniffing.
pub fn sniff_quic_initial_sni(datagram: &[u8]) -> Option<String> {
    let mut assembler = QuicCryptoAssembler::new();
    sniff_quic_datagram_into(datagram, &mut assembler)
}

fn extract_crypto_frames(plaintext: &[u8], assembler: &mut QuicCryptoAssembler) {
    let mut pos = 0usize;
    while pos < plaintext.len() {
        let Some((frame_type, ft_len)) = read_quic_varint(&plaintext[pos..]) else {
            break;
        };
        pos += ft_len;

        match frame_type {
            // PADDING (0x00) or PING (0x01)
            0x00 | 0x01 => {}
            // ACK (0x02) or ACK_ECN (0x03)
            0x02 | 0x03 => {
                let Some((_, n1)) = read_quic_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += n1;
                let Some((_, n2)) = read_quic_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += n2;
                let Some((range_count, n3)) = read_quic_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += n3;
                let Some((_, n4)) = read_quic_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += n4;

                let mut ok = true;
                for _ in 0..range_count {
                    let Some((_, g_len)) = read_quic_varint(&plaintext[pos..]) else {
                        ok = false;
                        break;
                    };
                    pos += g_len;
                    let Some((_, r_len)) = read_quic_varint(&plaintext[pos..]) else {
                        ok = false;
                        break;
                    };
                    pos += r_len;
                }
                if !ok {
                    break;
                }
                if frame_type == 0x03 {
                    for _ in 0..3 {
                        let Some((_, e_len)) = read_quic_varint(&plaintext[pos..]) else {
                            ok = false;
                            break;
                        };
                        pos += e_len;
                    }
                    if !ok {
                        break;
                    }
                }
            }
            // CRYPTO (0x06): `[Offset (i)][Length (i)][Crypto Data (..)]`
            0x06 => {
                let Some((offset_u64, o_len)) = read_quic_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += o_len;
                let Some((data_len_u64, l_len)) = read_quic_varint(&plaintext[pos..]) else {
                    break;
                };
                pos += l_len;
                let Ok(offset) = usize::try_from(offset_u64) else {
                    break;
                };
                let Ok(data_len) = usize::try_from(data_len_u64) else {
                    break;
                };
                let Some(end) = pos.checked_add(data_len) else {
                    break;
                };
                if end > plaintext.len() {
                    break;
                }
                assembler.insert_chunk(offset, &plaintext[pos..end]);
                pos = end;
            }
            _ => break,
        }
    }
}

// ---------------------------------------------------------------------------
// Shared TLS ClientHello & HTTP 7-Method Host Parsers
// ---------------------------------------------------------------------------

/// Parses one or more TLS Handshake records (`0x16 0x03 0x00..0x04 [len: u16 BE]`) from a TCP stream prefix
/// (reassembling across record boundaries if a single ClientHello spans multiple TLS records!)
/// and extracts the validated `server_name` (SNI) hostname.
pub fn parse_tls_records_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 || buf[2] > 0x04 {
        return None;
    }

    // Fast path: single TLS record
    let first_rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf.len() <= 5 + first_rec_len {
        return parse_tls_handshake_message_sni(&buf[5..]);
    }

    // Multi-record reassembly path (when a large PQ ClientHello is fragmented across multiple TLS 0x16 records)
    let mut assembled = Vec::with_capacity(buf.len());
    let mut pos = 0usize;
    while pos + 5 <= buf.len() {
        if buf[pos] != 0x16 || buf[pos + 1] != 0x03 || buf[pos + 2] > 0x04 {
            break;
        }
        let rlen = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        let end = (pos + 5 + rlen).min(buf.len());
        assembled.extend_from_slice(&buf[pos + 5..end]);
        pos = end;
        if rlen == 0 {
            break;
        }
    }
    parse_tls_handshake_message_sni(&assembled)
}

/// Parses a raw TLS Handshake message (`0x01 [u24 len] [ClientHelloBody]`, without the 5-byte TLS record header)
/// and extracts the `server_name` (`0x0000`) extension even if trailing extensions after SNI are truncated.
pub fn parse_tls_handshake_message_sni(hs: &[u8]) -> Option<String> {
    if hs.len() < 42 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let body_end = (4 + hs_len).min(hs.len());
    let body = &hs[4..body_end];
    if body.len() < 38 {
        return None;
    }

    // legacy_version (2B) + random (32B) = 34 bytes
    let sid_len = body[34] as usize;
    let mut pos = 35 + sid_len;
    if pos + 2 > body.len() {
        return None;
    }

    let cipher_suites_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;
    if pos + 1 > body.len() {
        return None;
    }

    let comp_methods_len = body[pos] as usize;
    pos += 1 + comp_methods_len;
    if pos + 2 > body.len() {
        return None;
    }

    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let exts_end = (pos + exts_len).min(body.len());

    while pos + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts_end {
            break;
        }
        let ext_data = &body[pos..pos + ext_len];
        pos += ext_len;

        // Extension 0x0000: `server_name`
        if ext_type == 0x0000 && ext_data.len() >= 5 {
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            let list_end = (2 + list_len).min(ext_data.len());
            let mut lpos = 2usize;
            while lpos + 3 <= list_end {
                let name_type = ext_data[lpos];
                let name_len = u16::from_be_bytes([ext_data[lpos + 1], ext_data[lpos + 2]]) as usize;
                lpos += 3;
                if lpos + name_len > list_end {
                    break;
                }
                if name_type == 0x00
                    && let Ok(raw_sni) = std::str::from_utf8(&ext_data[lpos..lpos + name_len])
                    && let Some(clean) = sanitize_sniffed_domain(raw_sni)
                {
                    return Some(clean);
                }
                lpos += name_len;
            }
        }
    }

    None
}

/// Parses HTTP/1.x 7-method (`GET`, `POST`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`, `PATCH`, plus `CONNECT` — 8 methods total!)
/// request headers and extracts the `Host:` domain name.
pub fn parse_http_host(buf: &[u8]) -> Option<String> {
    const METHODS: [&[u8]; 8] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];

    if buf.len() < 10 {
        return None;
    }

    let matched_method = METHODS.iter().find(|&&m| {
        buf.len() >= m.len() && buf[..m.len()].eq_ignore_ascii_case(m)
    })?;

    let first_line_end = buf.iter().position(|&b| b == b'\n').unwrap_or(buf.len());
    let first_line = std::str::from_utf8(&buf[..first_line_end]).ok()?.trim_end_matches('\r');

    // Scan headers for `Host:` first
    let mut line_start = first_line_end.saturating_add(1);
    while line_start < buf.len() {
        let rel_end = buf[line_start..]
            .iter()
            .position(|&b| b == b'\n')
            .unwrap_or(buf.len() - line_start);
        let line_bytes = &buf[line_start..line_start + rel_end];
        line_start += rel_end + 1;

        let trimmed_bytes = if let Some(stripped) = line_bytes.strip_suffix(b"\r") {
            stripped
        } else {
            line_bytes
        };
        if trimmed_bytes.is_empty() {
            // Reached `\r\n\r\n` end of HTTP headers
            break;
        }
        if trimmed_bytes.len() > 5 && trimmed_bytes[..5].eq_ignore_ascii_case(b"host:") {
            if let Ok(val_str) = std::str::from_utf8(&trimmed_bytes[5..])
                && let Some(domain) = extract_host_authority_domain(val_str)
            {
                return Some(domain);
            }
        }
    }

    // Fallback for `CONNECT example.com:443 HTTP/1.1` when `Host:` header is omitted
    if matched_method.eq_ignore_ascii_case(b"CONNECT ") {
        let mut parts = first_line.split_whitespace();
        let _method = parts.next()?;
        let authority = parts.next()?;
        return extract_host_authority_domain(authority);
    }

    None
}

/// Strips `[IPv6]:port` brackets and `:port` suffix, lowercases, strips trailing `.`,
/// and returns `Some(domain)` strictly for valid DNS hostnames (skipping IPv4/IPv6 literals!).
pub fn extract_host_authority_domain(raw_authority: &str) -> Option<String> {
    let trimmed = raw_authority.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Bracketed IPv6 literal (`[2001:db8::1]:8080` or `[2001:db8::1]`) -> valid IP literal, NOT a domain name!
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let (inside, _rest) = after_open.split_once(']')?;
        if IpAddr::from_str(inside).is_ok() {
            return None;
        }
        return sanitize_sniffed_domain(inside);
    }

    // Strip `:port` if single colon present
    let host_part = if trimmed.bytes().filter(|&b| b == b':').count() == 1 {
        let (h, p) = trimmed.split_once(':')?;
        if !p.is_empty() && !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        h
    } else {
        trimmed
    };

    sanitize_sniffed_domain(host_part)
}

/// Normalizes a sniffed hostname: strips trailing dot, lowercases, rejects IPv4/IPv6 literals,
/// and validates RFC 1035 / RFC 1123 ASCII hostname characters.
pub fn sanitize_sniffed_domain(raw: &str) -> Option<String> {
    let s = raw.trim().trim_end_matches('.');
    if s.is_empty() || s.len() > 253 {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if IpAddr::from_str(&lower).is_ok() {
        return None;
    }
    // Must contain at least one alphabetic character and only valid DNS characters
    let mut has_alpha = false;
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        for b in label.bytes() {
            if b.is_ascii_lowercase() {
                has_alpha = true;
            } else if !b.is_ascii_digit() && b != b'-' && b != b'_' {
                return None;
            }
        }
    }
    has_alpha.then_some(lower)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Synthesizes a TLS 1.3 ClientHello Handshake message (`0x01 [u24 len]...`) carrying `sni`
    /// and optional extra padding extension bytes (to simulate large post-quantum ClientHellos).
    pub(crate) fn build_test_client_hello_hs(sni: &str, extra_pad_len: usize) -> Vec<u8> {
        let sni_b = sni.as_bytes();
        let mut exts = Vec::new();
        // Optional front padding extension (0x0015) so SNI is pushed into a second fragment in multi-packet tests!
        if extra_pad_len > 0 {
            exts.extend_from_slice(&0x0015u16.to_be_bytes());
            exts.extend_from_slice(&(extra_pad_len as u16).to_be_bytes());
            exts.resize(exts.len() + extra_pad_len, 0);
        }
        // Extension 0x0000: server_name
        let entry_len = 3 + sni_b.len();
        let ext_len = 2 + entry_len;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni_b);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&[0x42; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01);
        let blen = body.len() as u32;
        hs.extend_from_slice(&blen.to_be_bytes()[1..4]);
        hs.extend_from_slice(&body);
        hs
    }

    /// Encrypts a genuine wire-format QUIC Initial packet (`QUIC_VERSION_1` or `QUIC_VERSION_2`)
    /// carrying a `CRYPTO (0x06)` frame at `(crypto_offset, crypto_chunk)` with real HKDF, AES-128-GCM, and AES-128-ECB HP!
    fn encrypt_test_quic_initial_packet(
        version: u32,
        dcid: &[u8],
        pn: u32,
        crypto_offset: u64,
        crypto_chunk: &[u8],
    ) -> Vec<u8> {
        let keys = derive_quic_client_initial_keys(version, dcid).unwrap();

        // Build plaintext frames: CRYPTO (0x06) + PADDING so ciphertext >= 20 bytes for HP sample!
        let mut plain = Vec::new();
        write_quic_varint(&mut plain, 0x06);
        write_quic_varint(&mut plain, crypto_offset);
        write_quic_varint(&mut plain, crypto_chunk.len() as u64);
        plain.extend_from_slice(crypto_chunk);
        while plain.len() < 32 {
            plain.push(0x00); // PADDING
        }

        // Long Header:
        // QUIC v1: 0xC0 | (0x00 << 4) | 0x01 (2-byte PN) = 0xC1
        // QUIC v2: 0xC0 | (0x01 << 4) | 0x01 (2-byte PN) = 0xD1
        let first_unmasked: u8 = if version == QUIC_VERSION_2 { 0xD1 } else { 0xC1 };
        let pn_len = 2usize;
        let rem_len = pn_len + plain.len() + 16; // +16B AES-GCM tag

        let mut hdr = Vec::new();
        hdr.push(first_unmasked);
        hdr.extend_from_slice(&version.to_be_bytes());
        hdr.push(dcid.len() as u8);
        hdr.extend_from_slice(dcid);
        hdr.push(0); // SCID len = 0
        write_quic_varint(&mut hdr, 0); // Token len = 0
        write_quic_varint(&mut hdr, rem_len as u64);
        let pn_offset = hdr.len();
        hdr.extend_from_slice(&(pn as u16).to_be_bytes());

        // Encrypt with AES-128-GCM
        let mut nonce = keys.iv;
        let pn_be = u64::from(pn).to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_be[i];
        }
        let aead = Aes128Gcm::new_from_slice(&keys.key).unwrap();
        let ciphertext = aead
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &hdr,
                },
            )
            .unwrap();

        let mut wire = hdr;
        wire.extend_from_slice(&ciphertext);

        // Apply AES-128-ECB Header Protection using sample at `pn_offset + 4`
        let hp_cipher = Aes128::new_from_slice(&keys.hp).unwrap();
        let mut mask = aes::Block::clone_from_slice(&wire[pn_offset + 4..pn_offset + 20]);
        hp_cipher.encrypt_block(&mut mask);
        wire[0] ^= mask[0] & 0x0F;
        for i in 0..pn_len {
            wire[pn_offset + i] ^= mask[1 + i];
        }
        wire
    }

    #[test]
    fn test_quic_v1_and_quic_v2_initial_aead_and_out_of_order_fragmented_crypto_sni() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

        // 1. Single-packet QUIC v1 Initial SNI extraction
        let ch_v1 = build_test_client_hello_hs("QuicV1.Example.COM.", 0);
        let pkt_v1 = encrypt_test_quic_initial_packet(QUIC_VERSION_1, &dcid, 1, 0, &ch_v1);
        assert_eq!(
            sniff_quic_initial_sni(&pkt_v1).as_deref(),
            Some("quicv1.example.com")
        );

        // 2. Multi-packet OUT-OF-ORDER fragmented QUIC v2 Initial CRYPTO frames (simulating 1300B PQ ClientHello!)
        let ch_v2 = build_test_client_hello_hs("pq-v2.cloudflare.com", 900);
        let mid = 600;
        let pkt_v2_part2 =
            encrypt_test_quic_initial_packet(QUIC_VERSION_2, &dcid, 2, mid as u64, &ch_v2[mid..]);
        let pkt_v2_part1 =
            encrypt_test_quic_initial_packet(QUIC_VERSION_2, &dcid, 1, 0, &ch_v2[..mid]);

        let mut assembler = QuicCryptoAssembler::new();
        // Arrive out-of-order: packet 2 first -> incomplete prefix -> None
        assert_eq!(sniff_quic_datagram_into(&pkt_v2_part2, &mut assembler), None);
        // Packet 1 arrives -> fills offset 0..600 -> full PQ ClientHello reassembled & decrypted -> SNI extracted!
        assert_eq!(
            sniff_quic_datagram_into(&pkt_v2_part1, &mut assembler).as_deref(),
            Some("pq-v2.cloudflare.com")
        );
    }

    #[test]
    fn test_http_7_methods_and_ipv6_host_skipping() {
        let req = b"PATCH /v1/items HTTP/1.1\r\nUser-Agent: test\r\nHost: Api.GitHub.com.:8443\r\n\r\n";
        assert_eq!(parse_http_host(req).as_deref(), Some("api.github.com"));

        let connect_req = b"CONNECT tunnel.anthropic.com:443 HTTP/1.1\r\n\r\n";
        assert_eq!(
            parse_http_host(connect_req).as_deref(),
            Some("tunnel.anthropic.com")
        );

        // IPv6 literal with port in brackets must NOT be misclassified as a domain name
        let ipv6_req = b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n";
        assert_eq!(parse_http_host(ipv6_req), None);
    }
}
