use anyhow::Result;
use bytes::{BufMut, BytesMut};
use rand::seq::SliceRandom;
use rand::{Rng, RngCore};
use soga_crypto::kex::{HybridKeyPair, X25519KeyPair};

use super::auth::{RealitySessionPayload, derive_reality_auth_key, encrypt_reality_session_id};
use super::{DEFAULT_REALITY_VERSION, TLS_GROUP_X25519, TLS_GROUP_X25519_MLKEM768};

const GREASE_TABLE: [u16; 16] = [
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
    0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
];

#[inline]
fn sample_grease() -> u16 {
    GREASE_TABLE[rand::thread_rng().gen_range(0..GREASE_TABLE.len())]
}

/// Supported uTLS browser ClientHello fingerprint profiles.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BrowserFingerprint {
    #[default]
    Chrome,
    Firefox,
    Safari,
    Edge,
    Ios,
    Random,
}

impl BrowserFingerprint {
    pub fn from_name(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "" | "chrome" | "chrome140" | "360" | "qq" => Self::Chrome,
            "firefox" => Self::Firefox,
            "safari" => Self::Safari,
            "edge" => Self::Edge,
            "ios" => Self::Ios,
            _ => Self::Random,
        }
    }

    fn uses_pq_mlkem(self) -> bool {
        matches!(self, Self::Chrome | Self::Edge | Self::Firefox | Self::Random)
    }

    fn uses_extension_shuffle(self) -> bool {
        matches!(self, Self::Chrome | Self::Edge | Self::Random)
    }
}

/// Ephemeral secrets and wire bytes of a constructed uTLS-fingerprinted REALITY `ClientHello`.
pub struct BuiltRealityClientHello {
    pub record_bytes: Vec<u8>,
    pub handshake_msg: Vec<u8>,
    pub client_random: [u8; 32],
    pub session_id: [u8; 32],
    pub auth_key: [u8; 32],
    pub x25519_ephemeral: X25519KeyPair,
    pub hybrid_ephemeral: Option<HybridKeyPair>,
}

/// Constructs a uTLS-grade browser-fingerprinted TLS 1.3 `ClientHello` (`Chrome 140` / `Firefox` / `Safari`)
/// embedding GREASE values, post-quantum `X25519MLKEM768` (`0x11EC`) + `X25519` (`0x001D`) KeyShares,
/// shuffled extensions, and the AES-256-GCM authenticated 32-byte `SessionID`.
pub fn build_reality_client_hello(
    fingerprint: BrowserFingerprint,
    server_public_key: &[u8; 32],
    short_id: [u8; 8],
    server_name: &str,
    alpn_list: &[String],
) -> Result<BuiltRealityClientHello> {
    let mut rng = rand::thread_rng();
    let mut client_random = [0u8; 32];
    rng.fill_bytes(&mut client_random);

    // Share the exact same ephemeral X25519 scalar between `0x11EC` (`X25519MLKEM768`) and `0x001D` (`X25519`),
    // matching BoringSSL / Chrome 131+ wire behavior and guaranteeing `AuthKey` works regardless of which group is picked!
    let mut mlkem_seed = [0u8; 64];
    rng.fill_bytes(&mut mlkem_seed);
    let x25519_eph = X25519KeyPair::generate();
    let eph_x25519_pub = x25519_eph.public_bytes();

    let hybrid_eph = if fingerprint.uses_pq_mlkem() {
        Some(HybridKeyPair::from_seeds(&mlkem_seed, x25519_eph.secret_bytes()))
    } else {
        None
    };

    let auth_key = derive_reality_auth_key(
        x25519_eph.secret_bytes(),
        server_public_key,
        &client_random,
    )?;

    let grease_cs = sample_grease();
    let grease_group = sample_grease();
    let grease_ver = sample_grease();
    let grease_ext1 = sample_grease();
    let mut grease_ext2 = sample_grease();
    if grease_ext2 == grease_ext1 {
        grease_ext2 = GREASE_TABLE[(GREASE_TABLE
            .iter()
            .position(|&g| g == grease_ext1)
            .unwrap_or(0)
            + 1)
            % GREASE_TABLE.len()];
    }

    // Build modular TLS extensions
    let mut middle_exts: Vec<(u16, Vec<u8>)> = Vec::with_capacity(14);

    // 1. server_name (0x0000)
    if !server_name.is_empty() {
        let sb = server_name.as_bytes();
        let mut d = BytesMut::with_capacity(5 + sb.len());
        d.put_u16((3 + sb.len()) as u16);
        d.put_u8(0x00);
        d.put_u16(sb.len() as u16);
        d.put_slice(sb);
        middle_exts.push((0x0000, d.to_vec()));
    }

    // 2. extended_master_secret (0x0017) & renegotiation_info (0xFF01)
    middle_exts.push((0x0017, Vec::new()));
    middle_exts.push((0xFF01, vec![0x00]));

    // 3. supported_groups (0x000A)
    {
        let mut g = BytesMut::new();
        g.put_u16(grease_group);
        if hybrid_eph.is_some() {
            g.put_u16(TLS_GROUP_X25519_MLKEM768);
        }
        g.put_u16(TLS_GROUP_X25519);
        g.put_u16(0x0017); // secp256r1
        g.put_u16(0x0018); // secp384r1
        let mut d = BytesMut::with_capacity(2 + g.len());
        d.put_u16(g.len() as u16);
        d.put_slice(&g);
        middle_exts.push((0x000A, d.to_vec()));
    }

    // 4. ec_point_formats (0x000B) & session_ticket (0x0023) & status_request (0x0005)
    middle_exts.push((0x000B, vec![0x01, 0x00]));
    middle_exts.push((0x0023, Vec::new()));
    middle_exts.push((0x0005, vec![0x01, 0x00, 0x00, 0x00, 0x00]));

    // 5. ALPN (0x0010)
    {
        let protos: Vec<&str> = if alpn_list.is_empty() {
            vec!["h2", "http/1.1"]
        } else {
            alpn_list.iter().map(String::as_str).collect()
        };
        let mut list = BytesMut::new();
        for p in protos {
            if !p.is_empty() {
                list.put_u8(p.len() as u8);
                list.put_slice(p.as_bytes());
            }
        }
        let mut d = BytesMut::with_capacity(2 + list.len());
        d.put_u16(list.len() as u16);
        d.put_slice(&list);
        middle_exts.push((0x0010, d.to_vec()));
    }

    // 6. signature_algorithms (0x000D) — includes Ed25519 (0x0807) + modern browser algorithms
    middle_exts.push((
        0x000D,
        vec![
            0x00, 0x10, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x08, 0x07,
            0x08, 0x06, 0x06, 0x01,
        ],
    ));

    // 7. key_share (0x0033): GREASE(1B) + [0x11EC X25519MLKEM768 (1216B)] + 0x001D X25519 (32B)
    {
        let mut ks = BytesMut::with_capacity(1300);
        ks.put_u16(grease_group);
        ks.put_u16(1);
        ks.put_u8(0x00);

        if let Some(ref hyb) = hybrid_eph {
            let hyb_pk = hyb.public_key_bytes();
            ks.put_u16(TLS_GROUP_X25519_MLKEM768);
            ks.put_u16(hyb_pk.len() as u16);
            ks.put_slice(&hyb_pk);
        }

        ks.put_u16(TLS_GROUP_X25519);
        ks.put_u16(32);
        ks.put_slice(&eph_x25519_pub);

        let mut d = BytesMut::with_capacity(2 + ks.len());
        d.put_u16(ks.len() as u16);
        d.put_slice(&ks);
        middle_exts.push((0x0033, d.to_vec()));
    }

    // 8. psk_key_exchange_modes (0x002D), supported_versions (0x002B), compress_certificate (0x001B Brotli)
    middle_exts.push((0x002D, vec![0x01, 0x01]));
    {
        let mut sv = BytesMut::with_capacity(7);
        sv.put_u8(6);
        sv.put_u16(grease_ver);
        sv.put_u16(0x0304); // TLS 1.3
        sv.put_u16(0x0303); // TLS 1.2
        middle_exts.push((0x002B, sv.to_vec()));
    }
    middle_exts.push((0x001B, vec![0x02, 0x00, 0x02])); // Brotli cert compression

    // Chromium 106+ / 140 randomizes middle extension ordering between leading/trailing GREASE extensions!
    if fingerprint.uses_extension_shuffle() {
        middle_exts.shuffle(&mut rng);
    }

    let mut exts_buf = BytesMut::with_capacity(1536);
    exts_buf.put_u16(grease_ext1);
    exts_buf.put_u16(0);
    for (etype, edata) in &middle_exts {
        exts_buf.put_u16(*etype);
        exts_buf.put_u16(edata.len() as u16);
        exts_buf.put_slice(edata);
    }
    exts_buf.put_u16(grease_ext2);
    exts_buf.put_u16(1);
    exts_buf.put_u8(0x00);

    // CipherSuites matching Chromium TLS 1.3 + 1.2 fallback table
    let suites: [u16; 10] = [
        grease_cs,
        0x1301, // TLS_AES_128_GCM_SHA256
        0x1302, // TLS_AES_256_GCM_SHA384
        0x1303, // TLS_CHACHA20_POLY1305_SHA256
        0xC02B,
        0xC02F,
        0xC02C,
        0xC030,
        0xCCA9,
        0xCCA8,
    ];

    let body_len = 2 + 32 + 1 + 32 + 2 + (suites.len() * 2) + 2 + 2 + exts_buf.len();
    let mut hs_msg = BytesMut::with_capacity(4 + body_len);
    hs_msg.put_u8(0x01); // ClientHello
    hs_msg.put_u8(((body_len >> 16) & 0xFF) as u8);
    hs_msg.put_u16((body_len & 0xFFFF) as u16);
    hs_msg.put_u16(0x0303);
    hs_msg.put_slice(&client_random);
    hs_msg.put_u8(32);
    let sid_offset_in_hs = hs_msg.len();
    hs_msg.put_bytes(0, 32); // Zeroed 32-byte SessionID for computing AAD!
    hs_msg.put_u16((suites.len() * 2) as u16);
    for cs in suites {
        hs_msg.put_u16(cs);
    }
    hs_msg.put_u8(1);
    hs_msg.put_u8(0x00);
    hs_msg.put_u16(exts_buf.len() as u16);
    hs_msg.put_slice(&exts_buf);

    let session_payload = RealitySessionPayload {
        version: DEFAULT_REALITY_VERSION,
        timestamp: soga_common::ntp::now_secs() as u32,
        short_id,
    };
    let encrypted_sid = encrypt_reality_session_id(
        &auth_key,
        &client_random,
        &hs_msg,
        &session_payload,
    )?;

    // Stamp encrypted 32-byte SessionID into `hs_msg[39..71]`
    hs_msg[sid_offset_in_hs..sid_offset_in_hs + 32].copy_from_slice(&encrypted_sid);

    let mut record = BytesMut::with_capacity(5 + hs_msg.len());
    record.put_u8(0x16);
    record.put_u16(0x0301);
    record.put_u16(hs_msg.len() as u16);
    record.put_slice(&hs_msg);

    Ok(BuiltRealityClientHello {
        record_bytes: record.to_vec(),
        handshake_msg: hs_msg.to_vec(),
        client_random,
        session_id: encrypted_sid,
        auth_key,
        x25519_ephemeral: x25519_eph,
        hybrid_ephemeral: hybrid_eph,
    })
}
