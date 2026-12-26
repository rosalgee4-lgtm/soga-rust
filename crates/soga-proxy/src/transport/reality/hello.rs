use anyhow::{Result, bail};
use soga_crypto::kex::HYBRID_PUBKEY_LEN;

use super::{TLS_GROUP_X25519, TLS_GROUP_X25519_MLKEM768};

/// Parsed TLS 1.3 `ClientHello` for REALITY authentication and key exchange.
#[derive(Clone, Debug)]
pub struct ParsedRealityClientHello {
    /// Complete 5-byte TLS record header + handshake message.
    pub raw_record: Vec<u8>,
    /// Handshake message (`[0x01, len_24, legacy_ver(2), random(32), sid_len(1), sid...]`).
    pub handshake_msg: Vec<u8>,
    pub client_random: [u8; 32],
    pub session_id: Option<[u8; 32]>,
    pub session_id_offset_in_hs: usize,
    pub cipher_suites: Vec<u16>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    /// Classical `0x001D` (`X25519`) 32-byte client ephemeral key share.
    pub x25519_keyshare: Option<[u8; 32]>,
    /// Post-quantum hybrid `0x11EC` (`X25519MLKEM768`) 1216-byte client key share (`1184B ek || 32B x25519_pk`).
    pub hybrid_pq_keyshare: Option<Box<[u8; HYBRID_PUBKEY_LEN]>>,
}

impl ParsedRealityClientHello {
    /// Produces the exact REALITY AEAD `AAD`: the `ClientHello` handshake message (`[0x01, len_24,...]`)
    /// with all 32 bytes of `legacy_session_id` zeroed out.
    pub fn zeroed_session_id_aad(&self) -> Vec<u8> {
        let mut aad = self.handshake_msg.clone();
        if self.session_id.is_some() && aad.len() >= self.session_id_offset_in_hs + 32 {
            aad[self.session_id_offset_in_hs..self.session_id_offset_in_hs + 32].fill(0);
        }
        aad
    }

    /// Returns the 32-byte client ephemeral X25519 public key used for REALITY `AuthKey` derivation
    /// (preferring `0x001D`, or falling back to the 32-byte X25519 half `ek_and_pk[1184..1216]` of `0x11EC`).
    pub fn auth_x25519_public(&self) -> Option<[u8; 32]> {
        if let Some(pk) = self.x25519_keyshare {
            return Some(pk);
        }
        if let Some(ref hybrid) = self.hybrid_pq_keyshare {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&hybrid[1184..1216]);
            return Some(pk);
        }
        None
    }
}

/// Parses a single-record TLS `ClientHello` record (`0x16 0x03 0x01/0x03`).
pub fn parse_reality_client_hello(tls_record: &[u8]) -> Result<ParsedRealityClientHello> {
    if tls_record.len() < 47 || tls_record[0] != 0x16 || tls_record[1] != 0x03 {
        bail!("not a TLS Handshake ClientHello record");
    }
    let rec_len = u16::from_be_bytes([tls_record[3], tls_record[4]]) as usize;
    if tls_record.len() < 5 + rec_len {
        bail!("truncated TLS ClientHello record");
    }
    let hs = &tls_record[5..5 + rec_len];
    parse_reality_client_hello_handshake(hs, &tls_record[..5 + rec_len])
}

/// Parses a reassembled TLS `ClientHello` handshake payload (`[0x01, len_u24, ...]`),
/// preserving the original outer TLS record wire bytes (`raw_wire`) for transparent fallback.
pub fn parse_reality_client_hello_handshake(
    hs: &[u8],
    raw_wire: &[u8],
) -> Result<ParsedRealityClientHello> {
    if hs.len() < 4 || hs[0] != 0x01 {
        bail!("TLS handshake record is not ClientHello (0x01)");
    }
    let hs_body_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if 4 + hs_body_len < 39 {
        bail!("REALITY ClientHello handshake body too short: {}", hs_body_len);
    }
    if hs.len() < 42 || hs.len() < 4 + hs_body_len {
        bail!("truncated ClientHello handshake body");
    }
    let hs_msg = hs[..4 + hs_body_len].to_vec();

    // Offsets inside `hs_msg`: `[0]=0x01, [1..4]=len, [4..6]=legacy_ver, [6..38]=random, [38]=sid_len`
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&hs_msg[6..38]);

    let sid_len = hs_msg[38] as usize;
    let sid_offset = 39;
    let mut c = sid_offset + sid_len;
    if hs_msg.len() < c + 2 {
        bail!("truncated ClientHello session_id");
    }
    let session_id = if sid_len == 32 {
        let mut sid = [0u8; 32];
        sid.copy_from_slice(&hs_msg[sid_offset..sid_offset + 32]);
        Some(sid)
    } else {
        None
    };

    let cs_bytes = u16::from_be_bytes([hs_msg[c], hs_msg[c + 1]]) as usize;
    c += 2;
    if cs_bytes % 2 != 0 || hs_msg.len() < c + cs_bytes + 1 {
        bail!("invalid ClientHello cipher_suites");
    }
    let mut cipher_suites = Vec::with_capacity(cs_bytes / 2);
    for pair in hs_msg[c..c + cs_bytes].chunks_exact(2) {
        cipher_suites.push(u16::from_be_bytes([pair[0], pair[1]]));
    }
    c += cs_bytes;

    let comp_len = hs_msg[c] as usize;
    c += 1 + comp_len;
    if hs_msg.len() < c + 2 {
        bail!("ClientHello missing extensions");
    }

    let exts_len = u16::from_be_bytes([hs_msg[c], hs_msg[c + 1]]) as usize;
    c += 2;
    if hs_msg.len() < c + exts_len {
        bail!("truncated ClientHello extensions");
    }

    let mut sni = None;
    let mut alpn = Vec::new();
    let mut x25519_keyshare = None;
    let mut hybrid_pq_keyshare = None;

    let mut exts = &hs_msg[c..c + exts_len];
    while exts.len() >= 4 {
        let et = u16::from_be_bytes([exts[0], exts[1]]);
        let el = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        if exts.len() < 4 + el {
            bail!("truncated extension 0x{et:04x}");
        }
        let ed = &exts[4..4 + el];
        exts = &exts[4 + el..];

        match et {
            // server_name
            0x0000 if ed.len() >= 5 => {
                let nlen = u16::from_be_bytes([ed[3], ed[4]]) as usize;
                if ed[2] == 0x00
                    && ed.len() >= 5 + nlen
                    && let Ok(host) = std::str::from_utf8(&ed[5..5 + nlen])
                {
                    sni = Some(host.to_string());
                }
            }
            // ALPN
            0x0010 if ed.len() >= 2 => {
                let list_len = u16::from_be_bytes([ed[0], ed[1]]) as usize;
                if ed.len() >= 2 + list_len {
                    let mut p = &ed[2..2 + list_len];
                    while !p.is_empty() {
                        let plen = p[0] as usize;
                        if p.len() < 1 + plen {
                            break;
                        }
                        if let Ok(proto) = std::str::from_utf8(&p[1..1 + plen]) {
                            alpn.push(proto.to_string());
                        }
                        p = &p[1 + plen..];
                    }
                }
            }
            // key_share
            0x0033 if ed.len() >= 2 => {
                let ks_len = u16::from_be_bytes([ed[0], ed[1]]) as usize;
                if ed.len() >= 2 + ks_len {
                    let mut ks = &ed[2..2 + ks_len];
                    while ks.len() >= 4 {
                        let group = u16::from_be_bytes([ks[0], ks[1]]);
                        let klen = u16::from_be_bytes([ks[2], ks[3]]) as usize;
                        if ks.len() < 4 + klen {
                            break;
                        }
                        let kbytes = &ks[4..4 + klen];
                        if group == TLS_GROUP_X25519 && klen == 32 && x25519_keyshare.is_none() {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(kbytes);
                            x25519_keyshare = Some(arr);
                        } else if group == TLS_GROUP_X25519_MLKEM768
                            && klen == HYBRID_PUBKEY_LEN
                            && hybrid_pq_keyshare.is_none()
                        {
                            let mut arr = Box::new([0u8; HYBRID_PUBKEY_LEN]);
                            arr.copy_from_slice(kbytes);
                            hybrid_pq_keyshare = Some(arr);
                        }
                        ks = &ks[4 + klen..];
                    }
                }
            }
            _ => {}
        }
    }

    Ok(ParsedRealityClientHello {
        raw_record: raw_wire.to_vec(),
        handshake_msg: hs_msg,
        client_random,
        session_id,
        session_id_offset_in_hs: sid_offset,
        cipher_suites,
        sni,
        alpn,
        x25519_keyshare,
        hybrid_pq_keyshare,
    })
}

/// Parsed TLS 1.3 `ServerHello` message (`0x02`).
#[derive(Clone, Debug)]
pub struct ParsedRealityServerHello {
    pub handshake_msg: Vec<u8>,
    pub server_random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suite: u16,
    pub selected_group: u16,
    pub server_keyshare: Vec<u8>,
}

/// Parses a TLS 1.3 `ServerHello` handshake record body (`hs` starting at `0x02`).
pub fn parse_reality_server_hello(hs: &[u8]) -> Result<ParsedRealityServerHello> {
    if hs.len() < 44 || hs[0] != 0x02 {
        bail!("invalid TLS ServerHello handshake message");
    }
    let body_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() < 4 + body_len {
        bail!("truncated ServerHello body");
    }
    if 4 + body_len < 39 {
        bail!("unsupported tls server hello");
    }
    let msg = hs[..4 + body_len].to_vec();

    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(&msg[6..38]);

    let sid_len = msg[38] as usize;
    let mut c = 39;
    if msg.len() < c + sid_len + 3 {
        bail!("truncated ServerHello session_id");
    }
    let session_id = msg[c..c + sid_len].to_vec();
    c += sid_len;

    let cipher_suite = u16::from_be_bytes([msg[c], msg[c + 1]]);
    c += 2;
    let _comp = msg[c];
    c += 1;

    if msg.len() < c + 2 {
        bail!("TLS 1.3 ServerHello missing extensions");
    }
    let exts_len = u16::from_be_bytes([msg[c], msg[c + 1]]) as usize;
    c += 2;
    if msg.len() < c + exts_len {
        bail!("truncated ServerHello extensions");
    }

    let mut selected_version = 0u16;
    let mut selected_group = 0u16;
    let mut server_keyshare = Vec::new();

    let mut exts = &msg[c..c + exts_len];
    while exts.len() >= 4 {
        let et = u16::from_be_bytes([exts[0], exts[1]]);
        let el = u16::from_be_bytes([exts[2], exts[3]]) as usize;
        if exts.len() < 4 + el {
            bail!("truncated ServerHello extension");
        }
        let ed = &exts[4..4 + el];
        exts = &exts[4 + el..];

        match et {
            // supported_versions
            0x002B if el == 2 => {
                selected_version = u16::from_be_bytes([ed[0], ed[1]]);
            }
            // key_share
            0x0033 if el >= 4 => {
                selected_group = u16::from_be_bytes([ed[0], ed[1]]);
                let klen = u16::from_be_bytes([ed[2], ed[3]]) as usize;
                if el != 4 + klen {
                    bail!("malformed ServerHello key_share length");
                }
                server_keyshare = ed[4..4 + klen].to_vec();
            }
            _ => {}
        }
    }

    if selected_version != 0x0304 {
        bail!("ServerHello did not negotiate TLS 1.3 (got 0x{selected_version:04x})");
    }
    if server_keyshare.is_empty() {
        bail!("ServerHello missing TLS 1.3 key_share");
    }

    Ok(ParsedRealityServerHello {
        handshake_msg: msg,
        server_random,
        session_id,
        cipher_suite,
        selected_group,
        server_keyshare,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_short_hs_body_len_bounds_in_client_and_server_hello() {
        for hs_body_len in [0usize, 1, 30, 34, 35] {
            for total_record_len in [47usize, 64] {
                let rec_len = total_record_len - 5;
                let mut ch_rec = vec![0u8; total_record_len];
                ch_rec[0] = 0x16;
                ch_rec[1] = 0x03;
                ch_rec[2] = 0x01;
                ch_rec[3..5].copy_from_slice(&(rec_len as u16).to_be_bytes());
                ch_rec[5] = 0x01; // ClientHello
                ch_rec[6] = ((hs_body_len >> 16) & 0xFF) as u8;
                ch_rec[7] = ((hs_body_len >> 8) & 0xFF) as u8;
                ch_rec[8] = (hs_body_len & 0xFF) as u8;

                let err = parse_reality_client_hello(&ch_rec).unwrap_err();
                if hs_body_len < 35 {
                    assert!(
                        err.to_string()
                            .contains("REALITY ClientHello handshake body too short"),
                        "unexpected ClientHello error for hs_body_len={hs_body_len}: {err}"
                    );
                }

                let mut sh_rec = vec![0u8; total_record_len];
                sh_rec[0] = 0x16;
                sh_rec[1] = 0x03;
                sh_rec[2] = 0x03;
                sh_rec[3..5].copy_from_slice(&(rec_len as u16).to_be_bytes());
                sh_rec[5] = 0x02; // ServerHello
                sh_rec[6] = ((hs_body_len >> 16) & 0xFF) as u8;
                sh_rec[7] = ((hs_body_len >> 8) & 0xFF) as u8;
                sh_rec[8] = (hs_body_len & 0xFF) as u8;

                let sh_err = parse_reality_server_hello(&sh_rec[5..]).unwrap_err();
                if rec_len >= 44 && hs_body_len < 35 {
                    assert_eq!(
                        sh_err.to_string(),
                        "unsupported tls server hello",
                        "unexpected ServerHello error for hs_body_len={hs_body_len}: {sh_err}"
                    );
                }
            }
        }
    }
}
