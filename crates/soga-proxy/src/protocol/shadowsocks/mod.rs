pub mod inbound;
pub mod outbound;
pub mod stream;

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use anyhow::{Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use sha2::{Digest, Sha256};
use soga_crypto::aead::AeadCipherKind;

pub use self::inbound::{ShadowsocksInbound, ShadowsocksInboundConfig};
pub use self::outbound::{ShadowsocksOutbound, ShadowsocksOutboundConfig};
pub use self::stream::SsStream;

/// Maximum plaintext payload length per classic Shadowsocks AEAD TCP chunk (`16,383` bytes).
pub const SS_AEAD_MAX_PAYLOAD_LEN: usize = 0x3FFF;

/// Maximum clock skew permitted by Shadowsocks-2022 (`±30` seconds).
pub const SS2022_MAX_TIME_DIFF_SECS: u64 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShadowsocksMethod {
    Aead(AeadCipherKind),
    Aead2022(AeadCipherKind),
}

impl ShadowsocksMethod {
    /// Parses the exact 6 Shadowsocks cipher identifiers supported by `soga v3.1.0`:
    /// - Classic AEAD (4): `aes-128-gcm`, `aes-192-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`
    /// - Shadowsocks-2022 (2): `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`
    pub fn from_name(name: &str) -> Result<Self> {
        let trimmed = name.trim();
        if trimmed.eq_ignore_ascii_case("aes-128-gcm") {
            Ok(Self::Aead(AeadCipherKind::Aes128Gcm))
        } else if trimmed.eq_ignore_ascii_case("aes-192-gcm") {
            Ok(Self::Aead(AeadCipherKind::Aes192Gcm))
        } else if trimmed.eq_ignore_ascii_case("aes-256-gcm") {
            Ok(Self::Aead(AeadCipherKind::Aes256Gcm))
        } else if trimmed.eq_ignore_ascii_case("chacha20-ietf-poly1305") {
            Ok(Self::Aead(AeadCipherKind::ChaCha20Poly1305))
        } else if trimmed.eq_ignore_ascii_case("2022-blake3-aes-128-gcm") {
            Ok(Self::Aead2022(AeadCipherKind::Aes128Gcm))
        } else if trimmed.eq_ignore_ascii_case("2022-blake3-aes-256-gcm") {
            Ok(Self::Aead2022(AeadCipherKind::Aes256Gcm))
        } else {
            bail!("unsupported shadowsocks cipher: {trimmed}")
        }
    }

    #[inline]
    pub const fn supports_ss2022_eih(self) -> bool {
        matches!(
            self,
            Self::Aead2022(AeadCipherKind::Aes128Gcm | AeadCipherKind::Aes256Gcm)
        )
    }
}

#[inline]
pub fn unix_now_secs_u64() -> u64 {
    soga_common::ntp::now_secs()
}

#[inline]
pub fn is_ss2022_timestamp_valid(peer_ts: u64, now_ts: u64) -> bool {
    peer_ts.abs_diff(now_ts) <= SS2022_MAX_TIME_DIFF_SECS
}

/// Decodes a single Shadowsocks-2022 Base64 PSK of `expected_len` bytes ( +):
/// 1. Strict Base64 decode (`STANDARD` or `STANDARD_NO_PAD`), rejecting non-Base64 credentials;
/// 2. Rejects keys shorter than `expected_len`;
/// 3. Returns `decoded` when `decoded.len() == expected_len`;
/// 4. Derives `SHA-256(decoded)[..expected_len]` when `decoded.len() > expected_len` (e.g. 32B panel key on AES-128-GCM node).
pub fn decode_ss2022_psk(raw: &str, expected_len: usize) -> Result<Vec<u8>> {
    let trimmed = raw.trim();
    let decoded = STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed.trim_end_matches('=')))
        .map_err(|e| anyhow!("ss2022 key is not base64: {e}"))?;
    if decoded.len() < expected_len {
        bail!(
            "ss2022 key is {} bytes, needs {}",
            decoded.len(),
            expected_len
        );
    }
    if decoded.len() == expected_len {
        return Ok(decoded);
    }
    let digest = Sha256::digest(&decoded);
    if expected_len > digest.len() {
        bail!("unsupported ss2022 expected key length: {expected_len}");
    }
    Ok(digest[..expected_len].to_vec())
}

/// Decodes a Shadowsocks-2022 user `uPSK` of `expected_len` bytes (`16` or `32`):
/// 1. Tries standard Base64 decoding (`STANDARD` or `STANDARD_NO_PAD`):
///    - returns `decoded` when `decoded.len() == expected_len`;
///    - derives `SHA-256(decoded)[..expected_len]` when `decoded` is a longer Base64 PSK;
/// 2. Falls back to raw UTF-8 prefix `&secret.as_bytes()[..expected_len]` when Base64 decoding
///    fails or does not yield `expected_len` bytes and `secret.len() >= expected_len`
///    (e.g. 36-byte UUID strings issued by v2board / Xboard / xiaov2board / PPanel);
/// 3. Rejects credentials shorter than `expected_len`.
pub fn decode_ss2022_user_psk(raw: &str, expected_len: usize) -> Result<Vec<u8>> {
    let trimmed = raw.trim();
    if let Ok(decoded) = STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed.trim_end_matches('=')))
    {
        if decoded.len() == expected_len {
            return Ok(decoded);
        }
        if decoded.len() > expected_len && (decoded.len() == 32 || trimmed.ends_with('=')) {
            let digest = Sha256::digest(&decoded);
            if expected_len > digest.len() {
                bail!("unsupported ss2022 expected key length: {expected_len}");
            }
            return Ok(digest[..expected_len].to_vec());
        }
    }
    if trimmed.len() >= expected_len {
        return Ok(trimmed.as_bytes()[..expected_len].to_vec());
    }
    if raw.len() >= expected_len {
        return Ok(raw.as_bytes()[..expected_len].to_vec());
    }
    bail!(
        "ss2022 user key is too short ({} bytes, needs {expected_len})",
        trimmed.len()
    )
}

/// Parses a `:`-delimited Shadowsocks-2022 PSK chain (`iPSK_0:iPSK_1:...:uPSK`).
pub fn decode_ss2022_psk_chain(spec: &str, expected_len: usize) -> Result<Vec<Vec<u8>>> {
    let parts: Vec<&str> = spec
        .split(':')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        bail!("empty shadowsocks-2022 PSK chain");
    }
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        out.push(decode_ss2022_psk(part, expected_len)?);
    }
    Ok(out)
}

#[inline]
pub fn ss2022_user_hash(u_psk: &[u8]) -> [u8; 16] {
    let digest = blake3::hash(u_psk);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out
}

/// Encrypts a single 16-byte block with AES-128-ECB or AES-256-ECB (`key.len() ∈ {16, 32}`).
pub fn aes_ecb_encrypt_block(key: &[u8], block: &mut [u8; 16]) -> Result<()> {
    let mut b = aes::Block::clone_from_slice(block);
    match key.len() {
        16 => {
            let c = Aes128::new_from_slice(key).map_err(|_| anyhow!("invalid AES-128 key"))?;
            c.encrypt_block(&mut b);
        }
        32 => {
            let c = Aes256::new_from_slice(key).map_err(|_| anyhow!("invalid AES-256 key"))?;
            c.encrypt_block(&mut b);
        }
        other => bail!("invalid AES-ECB key length: {other}"),
    }
    block.copy_from_slice(b.as_slice());
    Ok(())
}

/// Decrypts a single 16-byte block with AES-128-ECB or AES-256-ECB (`key.len() ∈ {16, 32}`).
pub fn aes_ecb_decrypt_block(key: &[u8], block: &mut [u8; 16]) -> Result<()> {
    let mut b = aes::Block::clone_from_slice(block);
    match key.len() {
        16 => {
            let c = Aes128::new_from_slice(key).map_err(|_| anyhow!("invalid AES-128 key"))?;
            c.decrypt_block(&mut b);
        }
        32 => {
            let c = Aes256::new_from_slice(key).map_err(|_| anyhow!("invalid AES-256 key"))?;
            c.decrypt_block(&mut b);
        }
        other => bail!("invalid AES-ECB key length: {other}"),
    }
    block.copy_from_slice(b.as_slice());
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use bytes::{Bytes, BytesMut};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    use super::inbound::ERR_SS_IP_FORBIDDEN;
    use super::*;
    use crate::candidates::BanConfig;
    use crate::chain::InboundChain;
    use crate::ip_cache::IpUserCache;
    use crate::transport::tunnel::TunnelDatagram;
    use crate::{
        AsyncDatagram, ConnectionMeta, InboundOutcome, InboundProtocolHandler, PanelCredential,
        ProxyUser, TargetAddr,
    };

    fn ss_user(id: u32, password: &str) -> ProxyUser {
        ProxyUser {
            id,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password(password.to_string()),
        }
    }

    #[test]
    fn test_shadowsocks_rejects_non_aead_stream_ciphers() {
        for unsupported in [
            "aes-256-cfb",
            "aes-128-cfb",
            "aes-128-ctr",
            "aes-256-ctr",
            "chacha20-ietf",
            "rc4-md5",
            "none",
            "plain",
            "xchacha20-ietf-poly1305",
            "2022-blake3-chacha20-poly1305",
        ] {
            let err = ShadowsocksMethod::from_name(unsupported)
                .expect_err("Shadowsocks must reject non-original ciphers");
            assert!(
                err.to_string().contains("unsupported shadowsocks cipher"),
                "unexpected error for {unsupported}: {err}"
            );
        }

        // Verify the exact 6 supported ciphers
        for allowed in [
            "aes-128-gcm",
            "aes-192-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
        ] {
            assert!(
                ShadowsocksMethod::from_name(allowed).is_ok(),
                "{allowed} must be accepted"
            );
        }
    }

    #[tokio::test]
    async fn test_shadowsocks_classic_aead_multi_user_tcp_and_udp() {
        for cipher_name in [
            "aes-128-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
        ] {
            let method = ShadowsocksMethod::from_name(cipher_name).unwrap();
            let users = vec![
                ss_user(11, "alpha-pass-11"),
                ss_user(22, "bravo-pass-22"),
                ss_user(33, "charlie-pass-33"),
            ];
            let inbound = ShadowsocksInbound::new(
                ShadowsocksInboundConfig {
                    method,
                    server_psk: None,
                    invalid_access: BanConfig::default(),
                    ip_cache: None,
                },
                &users,
            )
            .unwrap();

            let outbound = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
                server_addr: TargetAddr::new("127.0.0.1", 8388),
                method,
                password: "bravo-pass-22".to_string(),
            })
            .unwrap();

            // TCP multi-chunk round-trip (including > 0x3FFF payload split across chunks!)
            let (client_io, server_io) = tokio::io::duplex(128 * 1024);
            let target = TargetAddr::new("api.github.com", 443);
            let big_payload: Vec<u8> = (0..25_000usize).map(|i| (i % 251) as u8).collect();
            let big_payload_clone = big_payload.clone();

            let srv = async {
                let meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)), 44444),
                    "tcp",
                );
                match inbound.handle_stream(Box::new(server_io), meta).await.unwrap() {
                    InboundOutcome::Stream { mut stream, meta } => {
                        assert_eq!(meta.user_id, Some(22));
                        assert_eq!(meta.target.as_ref(), Some(&target));
                        let mut got = vec![0u8; big_payload_clone.len()];
                        stream.read_exact(&mut got).await.unwrap();
                        assert_eq!(got, big_payload_clone);
                        stream.write_all(b"ss-aead-response-ok").await.unwrap();
                        stream.shutdown().await.unwrap();
                    }
                    _ => panic!("expected SS Stream outcome for {cipher_name}"),
                }
            };

            let cli = async {
                let mut s = outbound
                    .handshake_stream(Box::new(client_io), &target)
                    .await
                    .unwrap();
                s.write_all(&big_payload).await.unwrap();
                s.flush().await.unwrap();
                let mut resp = Vec::new();
                s.read_to_end(&mut resp).await.unwrap();
                assert_eq!(&resp, b"ss-aead-response-ok");
            };

            tokio::join!(srv, cli);

            // UDP packet round-trip (both async and sync)
            let udp_target = TargetAddr::new("1.1.1.1", 53);
            let wire_pkt = outbound
                .encode_udp_packet(&udp_target, b"ss-udp-ping")
                .unwrap();
            let (uid, decoded_addr, decoded_payload) = inbound
                .decrypt_udp_packet_async(
                    wire_pkt.clone(),
                    IpAddr::V4(Ipv4Addr::new(10, 10, 0, 3)),
                )
                .await
                .unwrap();
            assert_eq!(uid, 22);
            assert_eq!(decoded_addr, udp_target);
            assert_eq!(&decoded_payload[..], b"ss-udp-ping");

            let (uid_sync, decoded_addr_sync, decoded_payload_sync) = inbound
                .decrypt_udp_packet(
                    &wire_pkt,
                    IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)),
                )
                .unwrap();
            assert_eq!(uid_sync, 22);
            assert_eq!(decoded_addr_sync, udp_target);
            assert_eq!(&decoded_payload_sync[..], b"ss-udp-ping");

            let resp_wire = inbound
                .encrypt_udp_packet(uid, &udp_target, b"ss-udp-pong")
                .unwrap();
            let (client_addr, client_payload) = outbound.decode_udp_packet(&resp_wire).unwrap();
            assert_eq!(client_addr, udp_target);
            assert_eq!(&client_payload[..], b"ss-udp-pong");
        }
    }

    #[tokio::test]
    async fn test_ss2022_eih_multi_user_and_chacha20_tcp_and_udp() {
        // 1. Multi-user EIH over 2022-blake3-aes-128-gcm (16B keys) and 2022-blake3-aes-256-gcm (32B keys)
        for (cipher_name, key_len) in [
            ("2022-blake3-aes-128-gcm", 16usize),
            ("2022-blake3-aes-256-gcm", 32usize),
        ] {
            let method = ShadowsocksMethod::from_name(cipher_name).unwrap();
            let i_psk_b64 = STANDARD.encode(vec![0x42u8; key_len]);
            let u1_psk_b64 = STANDARD.encode(vec![0xA1u8; key_len]);
            let u2_psk_b64 = STANDARD.encode(vec![0xB2u8; key_len]);

            let users = vec![ss_user(1001, &u1_psk_b64), ss_user(1002, &u2_psk_b64)];
            let inbound = ShadowsocksInbound::new(
                ShadowsocksInboundConfig {
                    method,
                    server_psk: Some(i_psk_b64.clone()),
                    invalid_access: BanConfig::default(),
                    ip_cache: None,
                },
                &users,
            )
            .unwrap();

            let outbound = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
                server_addr: TargetAddr::new("127.0.0.1", 9000),
                method,
                password: format!("{i_psk_b64}:{u2_psk_b64}"),
            })
            .unwrap();

            // TCP EIH O(1) roundtrip
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let target = TargetAddr::new("example.com", 443);

            let srv = async {
                let meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 5)), 33333),
                    "tcp",
                );
                match inbound.handle_stream(Box::new(server_io), meta).await.unwrap() {
                    InboundOutcome::Stream { mut stream, meta } => {
                        assert_eq!(meta.user_id, Some(1002));
                        assert_eq!(meta.target.as_ref(), Some(&target));
                        let mut req = [0u8; 21];
                        stream.read_exact(&mut req).await.unwrap();
                        assert_eq!(&req, b"ss2022-eih-hello-rust");
                        stream.write_all(b"ss2022-eih-server-ack").await.unwrap();
                        stream.shutdown().await.unwrap();
                    }
                    _ => panic!("expected SS2022 EIH Stream outcome"),
                }
            };

            let cli = async {
                let mut s = outbound
                    .handshake_stream(Box::new(client_io), &target)
                    .await
                    .unwrap();
                s.write_all(b"ss2022-eih-hello-rust").await.unwrap();
                s.flush().await.unwrap();
                let mut resp = Vec::new();
                s.read_to_end(&mut resp).await.unwrap();
                assert_eq!(&resp, b"ss2022-eih-server-ack");
            };

            tokio::join!(srv, cli);

            // UDP EIH O(1) session roundtrip + replay rejection
            let udp_dst = TargetAddr::new("9.9.9.9", 53);
            let pkt1 = outbound
                .encode_udp_packet(&udp_dst, b"ss2022-eih-udp-1")
                .unwrap();
            let (uid, d_addr, d_data) = inbound
                .decrypt_udp_packet(&pkt1, IpAddr::V4(Ipv4Addr::LOCALHOST))
                .unwrap();
            assert_eq!(uid, 1002);
            assert_eq!(d_addr, udp_dst);
            assert_eq!(&d_data[..], b"ss2022-eih-udp-1");

            // Replaying exact same PacketID must be rejected!
            assert!(
                inbound
                    .decrypt_udp_packet(&pkt1, IpAddr::V4(Ipv4Addr::LOCALHOST))
                    .is_err()
            );

            let srv_udp = inbound
                .encrypt_udp_packet(uid, &udp_dst, b"ss2022-eih-udp-reply")
                .unwrap();
            let (c_addr, c_data) = outbound.decode_udp_packet(&srv_udp).unwrap();
            assert_eq!(c_addr, udp_dst);
            assert_eq!(&c_data[..], b"ss2022-eih-udp-reply");
        }

        // 2. Single-user 2022-blake3-aes-256-gcm TCP + UDP
        {
            let method = ShadowsocksMethod::from_name("2022-blake3-aes-256-gcm").unwrap();
            let psk_b64 = STANDARD.encode([0x77u8; 32]);
            let inbound = ShadowsocksInbound::new(
                ShadowsocksInboundConfig {
                    method,
                    server_psk: None,
                    invalid_access: BanConfig::default(),
                    ip_cache: None,
                },
                &[ss_user(55, &psk_b64)],
            )
            .unwrap();
            let outbound = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
                server_addr: TargetAddr::new("127.0.0.1", 9001),
                method,
                password: psk_b64,
            })
            .unwrap();

            let (client_io, server_io) = tokio::io::duplex(32 * 1024);
            let target = TargetAddr::new("example.org", 80);
            let srv = async {
                let meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1234),
                    "tcp",
                );
                match inbound.handle_stream(Box::new(server_io), meta).await.unwrap() {
                    InboundOutcome::Stream { mut stream, meta } => {
                        assert_eq!(meta.user_id, Some(55));
                        let mut b = [0u8; 8];
                        stream.read_exact(&mut b).await.unwrap();
                        assert_eq!(&b, b"aes25622");
                        stream.write_all(b"ok-2022!").await.unwrap();
                        stream.shutdown().await.unwrap();
                    }
                    _ => panic!("expected SS2022 AES-256 stream"),
                }
            };
            let cli = async {
                let mut s = outbound
                    .handshake_stream(Box::new(client_io), &target)
                    .await
                    .unwrap();
                s.write_all(b"aes25622").await.unwrap();
                s.flush().await.unwrap();
                let mut r = Vec::new();
                s.read_to_end(&mut r).await.unwrap();
                assert_eq!(&r, b"ok-2022!");
            };
            tokio::join!(srv, cli);

            let udp_dst = TargetAddr::new("1.0.0.1", 53);
            let upkt = outbound.encode_udp_packet(&udp_dst, b"aes256-udp").unwrap();
            let (uid, ua, up) = inbound
                .decrypt_udp_packet(&upkt, IpAddr::V4(Ipv4Addr::LOCALHOST))
                .unwrap();
            assert_eq!(uid, 55);
            assert_eq!(ua, udp_dst);
            assert_eq!(&up[..], b"aes256-udp");
        }
    }

    #[tokio::test]
    async fn test_shadowsocks_aead_ban_tracker_tcp_and_udp_enforcement() {
        let method = ShadowsocksMethod::from_name("aes-128-gcm").unwrap();
        let users: Vec<ProxyUser> = (1..=120)
            .map(|id| ss_user(id, &format!("valid-pass-{id}")))
            .collect();

        let shared_ip_cache = Arc::new(IpUserCache::new(Duration::from_secs(3600)));
        let inbound = Arc::new(
            ShadowsocksInbound::new(
                ShadowsocksInboundConfig {
                    method,
                    server_psk: None,
                    invalid_access: BanConfig {
                        enable: true,
                        max_fails: 2,
                        window: Duration::from_secs(60),
                        ban_duration: Duration::from_secs(600),
                    },
                    ip_cache: Some(Arc::clone(&shared_ip_cache)),
                },
                &users,
            )
            .unwrap(),
        );
        let chain = InboundChain::new(Vec::new(), Arc::clone(&inbound) as Arc<dyn InboundProtocolHandler>);

        let bad_outbound = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 8388),
            method,
            password: "wrong-password-attacker".to_string(),
        })
        .unwrap();
        let good_outbound = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 8388),
            method,
            password: "valid-pass-77".to_string(),
        })
        .unwrap();

        let attacker_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88));
        let udp_dst = TargetAddr::new("8.8.8.8", 53);

        // Spoofed UDP bad packets must NOT ban the source IP (`BanTracker::record_fail` is TCP-only in `soga_orig`).
        for i in 0..3 {
            let bad_pkt = bad_outbound.encode_udp_packet(&udp_dst, b"probe").unwrap();
            let err = inbound
                .decrypt_udp_packet_async(bad_pkt, attacker_ip)
                .await
                .expect_err("wrong password must fail");
            assert!(
                err.to_string().contains("no shadowsocks aead user matched"),
                "attempt {i} unexpected error: {err}"
            );
        }
        let pre_ban_ok = good_outbound.encode_udp_packet(&udp_dst, b"pre-ban-ok").unwrap();
        assert!(
            inbound
                .decrypt_udp_packet_async(pre_ban_ok, attacker_ip)
                .await
                .is_ok(),
            "spoofed UDP failures must not ban victim IP"
        );

        // 1st, 2nd, and 3rd failed TCP attempts (`count > max_fails=2`) trigger the IP ban.
        for _ in 0..3 {
            let (bad_cli, bad_srv) = tokio::io::duplex(16 * 1024);
            let srv_fut = async {
                let meta = ConnectionMeta::new(SocketAddr::new(attacker_ip, 50000), "tcp");
                chain.accept(Box::new(bad_srv), meta).await.unwrap()
            };
            let cli_fut = async {
                let mut s = bad_outbound
                    .handshake_stream(Box::new(bad_cli), &TargetAddr::new("example.com", 443))
                    .await
                    .unwrap();
                let _ = s.write_all(b"bad").await;
                let _ = s.shutdown().await;
            };
            let (out, ()) = tokio::join!(srv_fut, cli_fut);
            assert!(matches!(out, InboundOutcome::Drained));
        }

        // Now even a VALID packet from the TCP-banned attacker IP is immediately blocked on UDP by Stage 2!
        let valid_pkt = good_outbound.encode_udp_packet(&udp_dst, b"legit").unwrap();
        let ban_err = inbound
            .decrypt_udp_packet_async(valid_pkt.clone(), attacker_ip)
            .await
            .expect_err("banned IP must be blocked on async UDP");
        assert_eq!(ban_err.to_string(), ERR_SS_IP_FORBIDDEN);

        let ban_err_sync = inbound
            .decrypt_udp_packet(&valid_pkt, attacker_ip)
            .expect_err("banned IP must be blocked on sync UDP");
        assert_eq!(ban_err_sync.to_string(), ERR_SS_IP_FORBIDDEN);

        // Banned IP over TCP is immediately drained via InboundChain + DrainStream without authenticating even with valid credentials.
        let (cli_io, srv_io) = tokio::io::duplex(16 * 1024);
        let srv_fut = async {
            let meta = ConnectionMeta::new(SocketAddr::new(attacker_ip, 50000), "tcp");
            chain.accept(Box::new(srv_io), meta).await.unwrap()
        };
        let cli_fut = async {
            let mut s = good_outbound
                .handshake_stream(Box::new(cli_io), &TargetAddr::new("example.com", 443))
                .await
                .unwrap();
            s.write_all(b"hello").await.unwrap();
            s.shutdown().await.unwrap();
            drop(s);
        };
        let (outcome, ()) = tokio::join!(srv_fut, cli_fut);
        assert!(matches!(outcome, InboundOutcome::Drained));

        // Meanwhile, an unbanned IP with 2 failures followed by a valid TCP auth clears its failure count!
        let honest_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12));
        for _ in 0..2 {
            let (bad_cli, bad_srv) = tokio::io::duplex(8 * 1024);
            let sf = async {
                let meta = ConnectionMeta::new(SocketAddr::new(honest_ip, 50001), "tcp");
                chain.accept(Box::new(bad_srv), meta).await.unwrap()
            };
            let cf = async {
                let mut s = bad_outbound
                    .handshake_stream(Box::new(bad_cli), &TargetAddr::new("example.com", 80))
                    .await
                    .unwrap();
                s.write_all(b"bad").await.unwrap();
                s.shutdown().await.unwrap();
                drop(s);
            };
            let (out, ()) = tokio::join!(sf, cf);
            assert!(matches!(out, InboundOutcome::Drained));
        }

        // Valid auth succeeds, populates shared `IpUserCache`, and resets failure count so a subsequent typo does NOT ban!
        let (good_cli, good_srv) = tokio::io::duplex(16 * 1024);
        let sf = async {
            let meta = ConnectionMeta::new(SocketAddr::new(honest_ip, 50002), "tcp");
            match chain.accept(Box::new(good_srv), meta).await.unwrap() {
                InboundOutcome::Stream { mut stream, meta } => {
                    assert_eq!(meta.user_id, Some(77));
                    let mut buf = [0u8; 4];
                    stream.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"ping");
                    stream.write_all(b"pong").await.unwrap();
                    stream.shutdown().await.unwrap();
                }
                _ => panic!("expected authenticated stream"),
            }
        };
        let cf = async {
            let mut s = good_outbound
                .handshake_stream(Box::new(good_cli), &TargetAddr::new("example.com", 443))
                .await
                .unwrap();
            s.write_all(b"ping").await.unwrap();
            s.flush().await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            assert_eq!(&resp, b"pong");
        };
        tokio::join!(sf, cf);
        assert_eq!(shared_ip_cache.get_hints(honest_ip).as_slice(), &[77]);

        // One more failure after `clear` is only count=1 (<= max_fails=2), so honest_ip remains unbanned!
        let bad_pkt = bad_outbound.encode_udp_packet(&udp_dst, b"typo").unwrap();
        assert!(
            inbound
                .decrypt_udp_packet_async(bad_pkt, honest_ip)
                .await
                .is_err()
        );
        let ok_pkt = good_outbound.encode_udp_packet(&udp_dst, b"still-ok").unwrap();
        let (uid, _, payload) = inbound
            .decrypt_udp_packet_async(ok_pkt, honest_ip)
            .await
            .unwrap();
        assert_eq!(uid, 77);
        assert_eq!(&payload[..], b"still-ok");
    }

    #[tokio::test]
    async fn test_ss2022_udp_session_idle_eviction_and_self_gc() {
        let method = ShadowsocksMethod::from_name("2022-blake3-aes-128-gcm").unwrap();
        let i_psk_b64 = STANDARD.encode([0x11u8; 16]);
        let u1_psk_b64 = STANDARD.encode([0x22u8; 16]);
        let u2_psk_b64 = STANDARD.encode([0x33u8; 16]);

        let inbound = ShadowsocksInbound::new(
            ShadowsocksInboundConfig {
                method,
                server_psk: Some(i_psk_b64.clone()),
                invalid_access: BanConfig::default(),
                ip_cache: None,
            },
            &[ss_user(101, &u1_psk_b64), ss_user(202, &u2_psk_b64)],
        )
        .unwrap();

        let out1 = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 9100),
            method,
            password: format!("{i_psk_b64}:{u1_psk_b64}"),
        })
        .unwrap();
        let out2 = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 9100),
            method,
            password: format!("{i_psk_b64}:{u2_psk_b64}"),
        })
        .unwrap();

        let dst = TargetAddr::new("1.1.1.1", 53);
        let p1 = out1.encode_udp_packet(&dst, b"u1-pkt").unwrap();
        let p2 = out2.encode_udp_packet(&dst, b"u2-pkt").unwrap();

        inbound
            .decrypt_udp_packet(&p1, IpAddr::V4(Ipv4Addr::LOCALHOST))
            .unwrap();
        inbound
            .decrypt_udp_packet(&p2, IpAddr::V4(Ipv4Addr::LOCALHOST))
            .unwrap();
        assert_eq!(inbound.ss2022_udp_session_counts(), (2, 2));

        tokio::time::sleep(Duration::from_millis(30)).await;

        // Refresh user 101 via downlink encryption so only user 202 expires!
        let _ = inbound.encrypt_udp_packet(101, &dst, b"keep-101-alive").unwrap();

        inbound.evict_expired_udp_sessions(Duration::from_millis(20));
        assert_eq!(
            inbound.ss2022_udp_session_counts(),
            (1, 1),
            "idle session 202 and its uid_last_session entry must be evicted while active 101 remains"
        );

        tokio::time::sleep(Duration::from_millis(30)).await;
        inbound.evict_expired_udp_sessions(Duration::from_millis(20));
        assert_eq!(inbound.ss2022_udp_session_counts(), (0, 0));

        // Also verify throttled self-GC inside `validate_and_record_udp_session`
        let p1_next = out1.encode_udp_packet(&dst, b"u1-pkt-2").unwrap();
        inbound
            .decrypt_udp_packet(&p1_next, IpAddr::V4(Ipv4Addr::LOCALHOST))
            .unwrap();
        assert_eq!(inbound.ss2022_udp_session_counts(), (1, 1));
        inbound.force_age_ss2022_udp_sessions_for_test(Duration::from_secs(400));
        let p2_next = out2.encode_udp_packet(&dst, b"u2-triggers-self-gc").unwrap();
        inbound
            .decrypt_udp_packet(&p2_next, IpAddr::V4(Ipv4Addr::LOCALHOST))
            .unwrap();
        assert_eq!(
            inbound.ss2022_udp_session_counts(),
            (1, 1),
            "throttled self-GC must evict aged session 101 when new packet arrives"
        );
    }

    #[tokio::test]
    async fn test_shadowsocks_accept_tunnel_datagram_auth_and_cross_user_rejection() {
        let method = ShadowsocksMethod::from_name("aes-256-gcm").unwrap();
        let inbound = ShadowsocksInbound::new(
            ShadowsocksInboundConfig {
                method,
                server_psk: None,
                invalid_access: BanConfig::default(),
                ip_cache: None,
            },
            &[ss_user(10, "user-10-pass"), ss_user(20, "user-20-pass")],
        )
        .unwrap();

        let out_u10 = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 8388),
            method,
            password: "user-10-pass".to_string(),
        })
        .unwrap();
        let out_u20 = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 8388),
            method,
            password: "user-20-pass".to_string(),
        })
        .unwrap();

        let (cli_stream, srv_stream) = tokio::io::duplex(64 * 1024);
        let cli_tunnel = TunnelDatagram::new(Box::new(cli_stream));
        let srv_tunnel = TunnelDatagram::new(Box::new(srv_stream));

        let outer_target = TargetAddr::new("127.0.0.1", 8388);
        let inner_dst1 = TargetAddr::new("1.1.1.1", 53);
        let inner_dst2 = TargetAddr::new("8.8.8.8", 5353);

        let cli_task = async {
            // 1. User 10 sends first inner SS UDP packet over TunnelDatagram
            let w1 = out_u10.encode_udp_packet(&inner_dst1, b"first-pkt-u10").unwrap();
            cli_tunnel.send_to(&w1, &outer_target).await.unwrap();

            // 2. Receive encrypted response from server and verify User 10 can decrypt it
            let (resp_wire, _) = cli_tunnel.recv_from().await.unwrap();
            let (r_addr, r_plain) = out_u10.decode_udp_packet(&resp_wire).unwrap();
            assert_eq!(r_addr, inner_dst1);
            assert_eq!(&r_plain[..], b"reply-to-u10");

            // 3. User 10 sends second packet
            let w2 = out_u10.encode_udp_packet(&inner_dst2, b"second-pkt-u10").unwrap();
            cli_tunnel.send_to(&w2, &outer_target).await.unwrap();

            // 4. Inject cross-user packet encrypted by User 20 onto User 10's tunnel session!
            let w_cross = out_u20.encode_udp_packet(&inner_dst1, b"hijack-from-u20").unwrap();
            cli_tunnel.send_to(&w_cross, &outer_target).await.unwrap();
        };

        let srv_task = async {
            let meta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 40000),
                "tcp",
            );
            let outcome = inbound
                .accept_tunnel_datagram(Box::new(srv_tunnel), meta)
                .await
                .unwrap();
            let InboundOutcome::Datagram { datagram, meta } = outcome else {
                panic!("expected InboundOutcome::Datagram");
            };
            assert_eq!(meta.user_id, Some(10));
            assert_eq!(meta.network, "udp");
            assert_eq!(meta.target.as_ref(), Some(&inner_dst1));

            // First recv_from pops buffered first packet
            let (p1, t1) = datagram.recv_from().await.unwrap();
            assert_eq!(t1, inner_dst1);
            assert_eq!(&p1[..], b"first-pkt-u10");

            // Send downlink response
            let written = datagram.send_to(b"reply-to-u10", &inner_dst1).await.unwrap();
            assert_eq!(written, b"reply-to-u10".len());

            // Second recv_from decrypts subsequent packet from User 10
            let (p2, t2) = datagram.recv_from().await.unwrap();
            assert_eq!(t2, inner_dst2);
            assert_eq!(&p2[..], b"second-pkt-u10");

            // Third recv_from catches cross-user packet from User 20!
            let err = datagram
                .recv_from()
                .await
                .expect_err("cross-user packet must be rejected");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                err.to_string(),
                "shadowsocks datagram from another user"
            );
            let _ = Bytes::new();
        };

        tokio::join!(cli_task, srv_task);

        // Also verify SS-2022 EIH `accept_tunnel_datagram` user auth + cross-user interception
        let ss22_method = ShadowsocksMethod::from_name("2022-blake3-aes-128-gcm").unwrap();
        let i_psk = STANDARD.encode([0x55u8; 16]);
        let u10_psk = STANDARD.encode([0x66u8; 16]);
        let u20_psk = STANDARD.encode([0x77u8; 16]);
        let ss22_in = ShadowsocksInbound::new(
            ShadowsocksInboundConfig {
                method: ss22_method,
                server_psk: Some(i_psk.clone()),
                invalid_access: BanConfig::default(),
                ip_cache: None,
            },
            &[ss_user(10, &u10_psk), ss_user(20, &u20_psk)],
        )
        .unwrap();
        let ss22_u10 = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
            server_addr: outer_target.clone(),
            method: ss22_method,
            password: format!("{i_psk}:{u10_psk}"),
        })
        .unwrap();
        let ss22_u20 = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
            server_addr: outer_target.clone(),
            method: ss22_method,
            password: format!("{i_psk}:{u20_psk}"),
        })
        .unwrap();

        let (c22, s22) = tokio::io::duplex(64 * 1024);
        let c22_tun = TunnelDatagram::new(Box::new(c22));
        let s22_tun = TunnelDatagram::new(Box::new(s22));

        let c22_fut = async {
            let p1 = ss22_u10.encode_udp_packet(&inner_dst1, b"ss22-u10-first").unwrap();
            c22_tun.send_to(&p1, &outer_target).await.unwrap();
            let p_cross = ss22_u20.encode_udp_packet(&inner_dst1, b"ss22-u20-cross").unwrap();
            c22_tun.send_to(&p_cross, &outer_target).await.unwrap();
        };
        let s22_fut = async {
            let meta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)), 40001),
                "tcp",
            );
            let InboundOutcome::Datagram { datagram, meta } = ss22_in
                .accept_tunnel_datagram(Box::new(s22_tun), meta)
                .await
                .unwrap()
            else {
                panic!("expected SS2022 Datagram outcome");
            };
            assert_eq!(meta.user_id, Some(10));
            let (p1, _) = datagram.recv_from().await.unwrap();
            assert_eq!(&p1[..], b"ss22-u10-first");
            let err = datagram.recv_from().await.expect_err("SS2022 cross-user must fail");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(err.to_string(), "shadowsocks datagram from another user");
        };
        tokio::join!(c22_fut, s22_fut);
    }

    struct WriteCountingTransport<S> {
        inner: S,
        writes: Arc<AtomicUsize>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for WriteCountingTransport<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for WriteCountingTransport<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn test_ss2022_psk_strict_base64_sha256_truncation_and_empty_first_frame_rejection() {
        // 1. Non-Base64 PSK MUST fail (`"ss2022 key is not base64"`)
        let bad_b64_err = decode_ss2022_psk("not!valid@base64#key$", 16)
            .expect_err("non-base64 must fail");
        assert!(
            bad_b64_err.to_string().contains("ss2022 key is not base64"),
            "unexpected error: {bad_b64_err}"
        );

        // 2. Too-short Base64 PSK MUST fail (`"ss2022 key is 8 bytes, needs 16"`)
        let short_b64 = STANDARD.encode([0xAAu8; 8]);
        let short_err = decode_ss2022_psk(&short_b64, 16)
            .expect_err("8B base64 key must fail for AES-128");
        assert!(
            short_err.to_string().contains("ss2022 key is 8 bytes, needs 16"),
            "unexpected error: {short_err}"
        );

        // 3. 32B panel Base64 PSK on `2022-blake3-aes-128-gcm` (16B) MUST derive `SHA-256(decoded)[..16]`!
        let raw_32 = [0x5Cu8; 32];
        let panel_32_b64 = STANDARD.encode(raw_32);
        let derived_16 = decode_ss2022_psk(&panel_32_b64, 16).unwrap();
        let expected_sha256_prefix = &Sha256::digest(raw_32)[..16];
        assert_eq!(derived_16.as_slice(), expected_sha256_prefix);

        let exact_16_b64 = STANDARD.encode(expected_sha256_prefix);
        let method = ShadowsocksMethod::from_name("2022-blake3-aes-128-gcm").unwrap();
        let inbound = Arc::new(
            ShadowsocksInbound::new(
                ShadowsocksInboundConfig {
                    method,
                    server_psk: None,
                    invalid_access: BanConfig {
                        enable: true,
                        max_fails: 1,
                        window: Duration::from_secs(60),
                        ban_duration: Duration::from_secs(600),
                    },
                    ip_cache: None,
                },
                &[ss_user(301, &panel_32_b64)],
            )
            .unwrap(),
        );
        // Client configured with the exact 16B `SHA-256(raw_32)[..16]` Base64 key interoperates 1:1 with server holding 32B panel key!
        let client_exact = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 9200),
            method,
            password: exact_16_b64.clone(),
        })
        .unwrap();

        let (cli_raw, srv_raw) = tokio::io::duplex(32 * 1024);
        let write_count = Arc::new(AtomicUsize::new(0));
        let counted_cli = WriteCountingTransport {
            inner: cli_raw,
            writes: Arc::clone(&write_count),
        };
        let dst = TargetAddr::new("panel-compat.example", 443);

        let srv_fut = async {
            let meta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1)), 42000),
                "tcp",
            );
            match inbound.handle_stream(Box::new(srv_raw), meta).await.unwrap() {
                InboundOutcome::Stream { mut stream, meta } => {
                    assert_eq!(meta.user_id, Some(301));
                    let mut req = [0u8; 12];
                    stream.read_exact(&mut req).await.unwrap();
                    assert_eq!(&req, b"sha256-trunc");
                    stream.write_all(b"ack-128").await.unwrap();
                    stream.shutdown().await.unwrap();
                }
                _ => panic!("expected SS2022 stream"),
            }
        };
        let cli_fut = async {
            let mut s = client_exact
                .handshake_stream(Box::new(counted_cli), &dst)
                .await
                .unwrap();
            assert_eq!(
                write_count.load(Ordering::SeqCst),
                0,
                "DeferredWriteStream must hold SS2022 header before first write"
            );
            s.write_all(b"sha256-trunc").await.unwrap();
            s.flush().await.unwrap();
            assert_eq!(
                write_count.load(Ordering::SeqCst),
                1,
                "DeferredWriteStream must coalesce SS2022 header + first payload into 1 write"
            );
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            assert_eq!(&resp, b"ack-128");
        };
        tokio::join!(srv_fut, cli_fut);

        // 4. S-02: Zero-padding empty-payload first frame (`pad_len == 0 && initial_payload.is_empty()`) MUST be rejected!
        let chain = InboundChain::new(Vec::new(), Arc::clone(&inbound) as Arc<dyn InboundProtocolHandler>);
        let (mut bad_cli, bad_srv) = tokio::io::duplex(16 * 1024);
        let mut var_zero_pad = BytesMut::new();
        dst.encode_socks5(&mut var_zero_pad).unwrap();
        var_zero_pad.extend_from_slice(&0u16.to_be_bytes()); // pad_len = 0, initial_payload = []

        let mut malformed_client = SsStream::new_ss2022_client(
            &mut bad_cli,
            soga_crypto::aead::AeadCipherKind::Aes128Gcm,
            derived_16,
            vec![0x33u8; 16],
            &[],
            &var_zero_pad,
        )
        .unwrap();
        let prober_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200));
        let (out1, ()) = tokio::join!(
            async {
                let meta = ConnectionMeta::new(SocketAddr::new(prober_ip, 55000), "tcp");
                chain.accept(Box::new(bad_srv), meta).await.unwrap()
            },
            async {
                malformed_client.flush().await.unwrap();
                malformed_client.shutdown().await.unwrap();
            }
        );
        assert!(
            matches!(out1, InboundOutcome::Drained),
            "zero-padding empty-payload SS2022 first frame must be rejected and drained"
        );
    }

    #[tokio::test]
    async fn test_shadowsocks_cgnat_mru_ip_cache_singleflight_and_deferred_coalescing() {
        let method = ShadowsocksMethod::from_name("aes-128-gcm").unwrap();
        let users: Vec<ProxyUser> = (1..=80)
            .map(|id| ss_user(id, &format!("cgnat-pass-{id}")))
            .collect();
        let ip_cache = Arc::new(IpUserCache::new(Duration::from_secs(3600)));
        let inbound = Arc::new(
            ShadowsocksInbound::new(
                ShadowsocksInboundConfig {
                    method,
                    server_psk: None,
                    invalid_access: BanConfig::enabled_default(),
                    ip_cache: Some(Arc::clone(&ip_cache)),
                },
                &users,
            )
            .unwrap(),
        );

        let nat_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let target = TargetAddr::new("cgnat.example", 443);

        // Concurrent connections from same uncached CGNAT IP across TWO distinct users (60 & 75) + duplicate burst for user 60!
        let barrier = Arc::new(tokio::sync::Barrier::new(6));
        let mut tasks = Vec::new();
        for (idx, uid) in [60u32, 60, 60, 60, 75, 75].into_iter().enumerate() {
            let in_c = Arc::clone(&inbound);
            let bar_c = Arc::clone(&barrier);
            let dst = target.clone();
            tasks.push(tokio::spawn(async move {
                let outbound = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
                    server_addr: TargetAddr::new("127.0.0.1", 8388),
                    method,
                    password: format!("cgnat-pass-{uid}"),
                })
                .unwrap();
                let (cli_raw, srv_raw) = tokio::io::duplex(32 * 1024);
                let writes = Arc::new(AtomicUsize::new(0));
                let counted = WriteCountingTransport {
                    inner: cli_raw,
                    writes: Arc::clone(&writes),
                };
                bar_c.wait().await;
                let srv = async {
                    let meta = ConnectionMeta::new(
                        SocketAddr::new(nat_ip, 60000 + idx as u16),
                        "tcp",
                    );
                    match in_c.handle_stream(Box::new(srv_raw), meta).await.unwrap() {
                        InboundOutcome::Stream { mut stream, meta } => {
                            assert_eq!(meta.user_id, Some(uid));
                            let mut buf = [0u8; 5];
                            stream.read_exact(&mut buf).await.unwrap();
                            assert_eq!(&buf, b"burst");
                            stream.write_all(b"ok").await.unwrap();
                            stream.shutdown().await.unwrap();
                        }
                        _ => panic!("expected authenticated stream for uid {uid}"),
                    }
                };
                let cli = async {
                    let mut s = outbound
                        .handshake_stream(Box::new(counted), &dst)
                        .await
                        .unwrap();
                    assert_eq!(writes.load(Ordering::SeqCst), 0);
                    s.write_all(b"burst").await.unwrap();
                    s.flush().await.unwrap();
                    assert_eq!(
                        writes.load(Ordering::SeqCst),
                        1,
                        "Classic AEAD DeferredWriteStream must coalesce salt+addr+payload into 1 write"
                    );
                    let mut r = Vec::new();
                    s.read_to_end(&mut r).await.unwrap();
                    assert_eq!(&r, b"ok");
                };
                tokio::join!(srv, cli);
            }));
        }

        for t in tasks {
            t.await.unwrap();
        }

        // Both CGNAT users (60 and 75) MUST now coexist in `IpUserCache::get_hints(nat_ip)`!
        let hints = ip_cache.get_hints(nat_ip);
        assert!(hints.contains(&60), "hints={hints:?} missing uid 60");
        assert!(hints.contains(&75), "hints={hints:?} missing uid 75");
    }

    #[tokio::test]
    async fn test_ss2022_multi_device_concurrent_udp_and_post_auth_replay_no_self_ban() {
        let method = ShadowsocksMethod::from_name("2022-blake3-aes-128-gcm").unwrap();
        let i_psk_b64 = STANDARD.encode([0x31u8; 16]);
        let u_psk_b64 = STANDARD.encode([0x72u8; 16]);
        let wrong_u_psk_b64 = STANDARD.encode([0x99u8; 16]);

        let inbound = ShadowsocksInbound::new(
            ShadowsocksInboundConfig {
                method,
                server_psk: Some(i_psk_b64.clone()),
                invalid_access: BanConfig {
                    enable: true,
                    max_fails: 1,
                    window: Duration::from_secs(60),
                    ban_duration: Duration::from_secs(600),
                },
                ip_cache: None,
            },
            &[ss_user(777, &u_psk_b64)],
        )
        .unwrap();

        // Two distinct devices / local sockets belonging to the SAME user `uid = 777` behind the SAME NAT IP!
        let dev_a = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 9300),
            method,
            password: format!("{i_psk_b64}:{u_psk_b64}"),
        })
        .unwrap();
        let dev_b = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 9300),
            method,
            password: format!("{i_psk_b64}:{u_psk_b64}"),
        })
        .unwrap();

        let shared_nat_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        let peer_a = SocketAddr::new(shared_nat_ip, 41001);
        let peer_b = SocketAddr::new(shared_nat_ip, 41002);
        let dst = TargetAddr::new("1.1.1.1", 53);

        // Device A sends first, then Device B sends (which updates fallback `uid_last_session` to Device B's session!)
        let pkt_a1 = dev_a.encode_udp_packet(&dst, b"dev-a-query-1").unwrap();
        let pkt_b1 = dev_b.encode_udp_packet(&dst, b"dev-b-query-1").unwrap();

        let (uid_a, addr_a, plain_a) = inbound
            .decrypt_udp_packet_from_peer(pkt_a1.clone(), peer_a, shared_nat_ip)
            .await
            .unwrap();
        assert_eq!(uid_a, 777);
        assert_eq!(addr_a, dst);
        assert_eq!(&plain_a[..], b"dev-a-query-1");

        let (uid_b, addr_b, plain_b) = inbound
            .decrypt_udp_packet_from_peer(pkt_b1, peer_b, shared_nat_ip)
            .await
            .unwrap();
        assert_eq!(uid_b, 777);
        assert_eq!(addr_b, dst);
        assert_eq!(&plain_b[..], b"dev-b-query-1");
        assert_eq!(inbound.ss2022_peer_udp_session_count(), 2);

        // Server replies to Device A AFTER Device B spoke: `encrypt_udp_packet_to_peer` MUST echo Device A's session ID!
        let reply_a = inbound
            .encrypt_udp_packet_to_peer(777, peer_a, &dst, b"reply-for-dev-a")
            .unwrap();
        let (ra_addr, ra_plain) = dev_a
            .decode_udp_packet(&reply_a)
            .expect("Device A must decrypt its own session reply without session_id mismatch");
        assert_eq!(ra_addr, dst);
        assert_eq!(&ra_plain[..], b"reply-for-dev-a");

        let reply_b = inbound
            .encrypt_udp_packet_to_peer(777, peer_b, &dst, b"reply-for-dev-b")
            .unwrap();
        let (rb_addr, rb_plain) = dev_b
            .decode_udp_packet(&reply_b)
            .expect("Device B must decrypt its own session reply");
        assert_eq!(rb_addr, dst);
        assert_eq!(&rb_plain[..], b"reply-for-dev-b");

        // Post-auth replay / duplicate packets (> max_fails=1) MUST be rejected WITHOUT self-banning `shared_nat_ip`!
        for _ in 0..5 {
            let err = inbound
                .decrypt_udp_packet_from_peer(pkt_a1.clone(), peer_a, shared_nat_ip)
                .await
                .expect_err("replayed SS2022 UDP packet must be rejected");
            assert_eq!(err.to_string(), "shadowsocks salt replayed");
        }

        // Next fresh packet from `shared_nat_ip` STILL succeeds (not self-banned)!
        let pkt_a2 = dev_a.encode_udp_packet(&dst, b"dev-a-query-2").unwrap();
        let (_, _, plain_a2) = inbound
            .decrypt_udp_packet_from_peer(pkt_a2, peer_a, shared_nat_ip)
            .await
            .expect("authenticated user must NOT self-ban on duplicate UDP packets");
        assert_eq!(&plain_a2[..], b"dev-a-query-2");

        // Spoofed UDP bad packets must NOT ban the source IP; TCP wrong-password attempts (`> max_fails=1`) DO ban it!
        let attacker = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 9300),
            method,
            password: format!("{i_psk_b64}:{wrong_u_psk_b64}"),
        })
        .unwrap();
        let attacker_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
        let attacker_peer = SocketAddr::new(attacker_ip, 50000);
        for _ in 0..2 {
            let bad = attacker.encode_udp_packet(&dst, b"probe").unwrap();
            let _ = inbound
                .decrypt_udp_packet_from_peer(bad, attacker_peer, attacker_ip)
                .await
                .unwrap_err();
        }
        assert!(
            inbound
                .decrypt_udp_packet_from_peer(
                    dev_a.encode_udp_packet(&dst, b"still-unbanned").unwrap(),
                    attacker_peer,
                    attacker_ip,
                )
                .await
                .is_ok(),
            "spoofed SS2022 UDP bad packets must not ban IP"
        );
        for _ in 0..2 {
            let (bad_cli, bad_srv) = tokio::io::duplex(16 * 1024);
            let srv_fut = async {
                let meta = ConnectionMeta::new(attacker_peer, "tcp");
                let _ = inbound.handle_stream(Box::new(bad_srv), meta).await;
            };
            let cli_fut = async {
                let mut s = attacker
                    .handshake_stream(Box::new(bad_cli), &TargetAddr::new("example.com", 443))
                    .await
                    .unwrap();
                let _ = s.write_all(b"bad-ss2022").await;
                let _ = s.shutdown().await;
            };
            tokio::join!(srv_fut, cli_fut);
        }
        let ban_err = inbound
            .decrypt_udp_packet_from_peer(
                dev_a.encode_udp_packet(&dst, b"after-ban").unwrap(),
                attacker_peer,
                attacker_ip,
            )
            .await
            .unwrap_err();
        assert_eq!(ban_err.to_string(), ERR_SS_IP_FORBIDDEN);

        // Idle eviction cleans up `peer_uid_last_session` entries as well!
        tokio::time::sleep(Duration::from_millis(25)).await;
        inbound.evict_expired_udp_sessions(Duration::from_millis(15));
        assert_eq!(inbound.ss2022_udp_session_counts(), (0, 0));
        assert_eq!(inbound.ss2022_peer_udp_session_count(), 0);
    }

    #[tokio::test]
    async fn test_shadowsocks_outbound_udp_lower_connector_and_lazy_salt_poll_read() {
        use crate::{BoxDatagram, BoxFuture, BoxStream, OutboundConnector};

        struct MockLowerDatagram {
            inbound: Arc<ShadowsocksInbound>,
            wire_peer: SocketAddr,
            expected_server: TargetAddr,
            replies: tokio::sync::Mutex<Vec<Bytes>>,
        }

        impl AsyncDatagram for MockLowerDatagram {
            fn send_to<'a>(
                &'a self,
                payload: &'a [u8],
                target: &'a TargetAddr,
            ) -> BoxFuture<'a, io::Result<usize>> {
                Box::pin(async move {
                    assert_eq!(target, &self.expected_server);
                    let (uid, inner_dst, plain) = self
                        .inbound
                        .decrypt_udp_packet_from_peer(
                            Bytes::copy_from_slice(payload),
                            self.wire_peer,
                            self.wire_peer.ip(),
                        )
                        .await
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    let mut echoed = b"via-lower:".to_vec();
                    echoed.extend_from_slice(&plain);
                    let resp = self
                        .inbound
                        .encrypt_udp_packet_to_peer(uid, self.wire_peer, &inner_dst, &echoed)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    self.replies.lock().await.push(resp);
                    Ok(payload.len())
                })
            }

            fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
                Box::pin(async move {
                    let pkt = self
                        .replies
                        .lock()
                        .await
                        .pop()
                        .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "empty"))?;
                    Ok((pkt, self.expected_server.clone()))
                })
            }
        }

        struct MockLowerConnector {
            inbound: Arc<ShadowsocksInbound>,
            expected_server: TargetAddr,
            datagram_calls: AtomicUsize,
        }

        impl OutboundConnector for MockLowerConnector {
            fn protocol_name(&self) -> &'static str {
                "mock-direct"
            }

            fn connect_stream<'a>(
                &'a self,
                _target: &'a TargetAddr,
                _meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, Result<BoxStream>> {
                Box::pin(async { anyhow::bail!("unused in datagram test") })
            }

            fn connect_datagram<'a>(
                &'a self,
                meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, Result<BoxDatagram>> {
                let calls = self.datagram_calls.fetch_add(1, Ordering::SeqCst) + 1;
                let wire_peer = SocketAddr::new(meta.peer_addr.ip(), 55_000 + calls as u16);
                let inbound = Arc::clone(&self.inbound);
                let expected_server = self.expected_server.clone();
                Box::pin(async move {
                    Ok(Box::new(MockLowerDatagram {
                        inbound,
                        wire_peer,
                        expected_server,
                        replies: tokio::sync::Mutex::new(Vec::new()),
                    }) as BoxDatagram)
                })
            }
        }

        let method = ShadowsocksMethod::from_name("aes-256-gcm").unwrap();
        let inbound = Arc::new(
            ShadowsocksInbound::new(
                ShadowsocksInboundConfig {
                    method,
                    server_psk: None,
                    invalid_access: BanConfig::default(),
                    ip_cache: None,
                },
                &[ss_user(88, "lower-udp-pass")],
            )
            .unwrap(),
        );
        let server_addr = TargetAddr::new("ss-node.internal", 8388);
        let lower = Arc::new(MockLowerConnector {
            inbound: Arc::clone(&inbound),
            expected_server: server_addr.clone(),
            datagram_calls: AtomicUsize::new(0),
        });
        let outbound = ShadowsocksOutbound::with_lower(
            ShadowsocksOutboundConfig {
                server_addr,
                method,
                password: "lower-udp-pass".to_string(),
            },
            lower.clone(),
        )
        .unwrap();

        // 1. Outbound UDP MUST delegate through `lower.connect_datagram(&meta)`!
        let meta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)), 12345),
            "udp",
        );
        let dgram = outbound.connect_datagram(&meta).await.unwrap();
        assert_eq!(lower.datagram_calls.load(Ordering::SeqCst), 1);

        let dns_dst = TargetAddr::new("8.8.8.8", 53);
        dgram.send_to(b"lower-ping", &dns_dst).await.unwrap();
        let (reply, from_addr) = dgram.recv_from().await.unwrap();
        assert_eq!(from_addr, dns_dst);
        assert_eq!(&reply[..], b"via-lower:lower-ping");

        // 2. Lazy salt flush (`P2-1`): polling `poll_read` on tick 0 MUST NOT flush a bare salt!
        let (cli_raw, srv_raw) = tokio::io::duplex(32 * 1024);
        let cli_writes = Arc::new(AtomicUsize::new(0));
        let srv_writes = Arc::new(AtomicUsize::new(0));
        let counted_cli = WriteCountingTransport {
            inner: cli_raw,
            writes: Arc::clone(&cli_writes),
        };
        let counted_srv = WriteCountingTransport {
            inner: srv_raw,
            writes: Arc::clone(&srv_writes),
        };

        let dst = TargetAddr::new("lazy-salt.example", 443);
        let mut client_stream = outbound
            .handshake_stream(Box::new(counted_cli), &dst)
            .await
            .unwrap();

        // Explicitly poll `poll_read` on `client_stream` before any write: MUST return Pending with 0 underlying writes!
        std::future::poll_fn(|cx| {
            let mut probe = [0u8; 16];
            let mut rbuf = ReadBuf::new(&mut probe);
            assert!(matches!(
                Pin::new(&mut client_stream).poll_read(cx, &mut rbuf),
                Poll::Pending
            ));
            Poll::Ready(())
        })
        .await;
        assert_eq!(
            cli_writes.load(Ordering::SeqCst),
            0,
            "SsStream::poll_read must NOT flush a bare salt before first write"
        );

        let srv_fut = async {
            let smeta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 43210),
                "tcp",
            );
            let InboundOutcome::Stream { mut stream, .. } =
                inbound.handle_stream(Box::new(counted_srv), smeta).await.unwrap()
            else {
                panic!("expected stream");
            };
            let mut got = [0u8; 10];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"first-body");
            // Server already called `poll_read` without writing: server write count must STILL be 0!
            assert_eq!(
                srv_writes.load(Ordering::SeqCst),
                0,
                "Server SsStream::poll_read must NOT flush bare server_salt before first server write"
            );
            stream.write_all(b"srv-resp").await.unwrap();
            stream.shutdown().await.unwrap();
            assert_eq!(srv_writes.load(Ordering::SeqCst), 1);
        };
        let cli_fut = async {
            client_stream.write_all(b"first-body").await.unwrap();
            client_stream.flush().await.unwrap();
            assert_eq!(
                cli_writes.load(Ordering::SeqCst),
                1,
                "client salt + TargetAddr + payload must still coalesce into 1 write"
            );
            let mut resp = Vec::new();
            client_stream.read_to_end(&mut resp).await.unwrap();
            assert_eq!(&resp, b"srv-resp");
        };
        tokio::join!(srv_fut, cli_fut);
    }

    #[tokio::test]
    async fn test_ss2022_uuid_plaintext_upsk_and_per_session_outbound_udp_session_id() {
        use crate::{BoxDatagram, BoxFuture, BoxStream, OutboundConnector};

        // 1. `#7`: UUID / plaintext `uPSK` fallback for both AES-128 (16B) and AES-256 (32B),
        //    while skipping too-short invalid credentials.
        for (cipher_name, key_len) in [
            ("2022-blake3-aes-128-gcm", 16usize),
            ("2022-blake3-aes-256-gcm", 32usize),
        ] {
            let method = ShadowsocksMethod::from_name(cipher_name).unwrap();
            let i_psk_b64 = STANDARD.encode(vec![0x3Au8; key_len]);
            let panel_uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
            let hex_no_dash = "e10adc3949ba59abbe56e057f20f883e";
            let short_invalid = "too-short";

            let inbound = Arc::new(
                ShadowsocksInbound::new(
                    ShadowsocksInboundConfig {
                        method,
                        server_psk: Some(i_psk_b64.clone()),
                        invalid_access: BanConfig::default(),
                        ip_cache: None,
                    },
                    &[
                        ss_user(501, panel_uuid),
                        ss_user(502, hex_no_dash),
                        ss_user(503, short_invalid),
                    ],
                )
                .unwrap(),
            );

            for (expected_uid, raw_secret) in [(501u32, panel_uuid), (502u32, hex_no_dash)] {
                let client_upsk_b64 = STANDARD.encode(&raw_secret.as_bytes()[..key_len]);
                let outbound = ShadowsocksOutbound::new(ShadowsocksOutboundConfig {
                    server_addr: TargetAddr::new("127.0.0.1", 9400),
                    method,
                    password: format!("{i_psk_b64}:{client_upsk_b64}"),
                })
                .unwrap();

                let (cli_io, srv_io) = tokio::io::duplex(32 * 1024);
                let dst = TargetAddr::new("uuid-ss2022.example", 443);
                let in_c = Arc::clone(&inbound);
                let srv = async move {
                    let meta = ConnectionMeta::new(
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1)), 50000),
                        "tcp",
                    );
                    match in_c.handle_stream(Box::new(srv_io), meta).await.unwrap() {
                        InboundOutcome::Stream { mut stream, meta } => {
                            assert_eq!(meta.user_id, Some(expected_uid));
                            let mut buf = [0u8; 7];
                            stream.read_exact(&mut buf).await.unwrap();
                            assert_eq!(&buf, b"uuid-ok");
                            stream.write_all(b"pong22").await.unwrap();
                            stream.shutdown().await.unwrap();
                        }
                        _ => panic!("expected SS2022 stream"),
                    }
                };
                let cli = async move {
                    let mut s = outbound
                        .handshake_stream(Box::new(cli_io), &dst)
                        .await
                        .unwrap();
                    s.write_all(b"uuid-ok").await.unwrap();
                    s.flush().await.unwrap();
                    let mut resp = Vec::new();
                    s.read_to_end(&mut resp).await.unwrap();
                    assert_eq!(&resp, b"pong22");
                };
                tokio::join!(srv, cli);
            }
        }

        // 2. `#73`: Concurrent `connect_datagram` calls on ONE `ShadowsocksOutbound` instance
        //    must generate independent random `client_session_id`s without cross-stream interference.
        struct SessionMockDatagram {
            inbound: Arc<ShadowsocksInbound>,
            wire_peer: SocketAddr,
            expected_server: TargetAddr,
            replies: tokio::sync::Mutex<Vec<Bytes>>,
        }

        impl AsyncDatagram for SessionMockDatagram {
            fn send_to<'a>(
                &'a self,
                payload: &'a [u8],
                target: &'a TargetAddr,
            ) -> BoxFuture<'a, io::Result<usize>> {
                Box::pin(async move {
                    assert_eq!(target, &self.expected_server);
                    let (uid, inner_dst, plain) = self
                        .inbound
                        .decrypt_udp_packet_from_peer(
                            Bytes::copy_from_slice(payload),
                            self.wire_peer,
                            self.wire_peer.ip(),
                        )
                        .await
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    let resp = self
                        .inbound
                        .encrypt_udp_packet_to_peer(uid, self.wire_peer, &inner_dst, &plain)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    self.replies.lock().await.push(resp);
                    Ok(payload.len())
                })
            }

            fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
                Box::pin(async move {
                    let pkt = self
                        .replies
                        .lock()
                        .await
                        .pop()
                        .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "empty"))?;
                    Ok((pkt, self.expected_server.clone()))
                })
            }
        }

        struct SessionMockConnector {
            inbound: Arc<ShadowsocksInbound>,
            expected_server: TargetAddr,
            seq: AtomicUsize,
        }

        impl OutboundConnector for SessionMockConnector {
            fn protocol_name(&self) -> &'static str {
                "session-mock"
            }

            fn connect_stream<'a>(
                &'a self,
                _target: &'a TargetAddr,
                _meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, Result<BoxStream>> {
                Box::pin(async { anyhow::bail!("unused") })
            }

            fn connect_datagram<'a>(
                &'a self,
                meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, Result<BoxDatagram>> {
                let n = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
                let wire_peer = SocketAddr::new(meta.peer_addr.ip(), 45_000 + n as u16);
                let inbound = Arc::clone(&self.inbound);
                let expected_server = self.expected_server.clone();
                Box::pin(async move {
                    Ok(Box::new(SessionMockDatagram {
                        inbound,
                        wire_peer,
                        expected_server,
                        replies: tokio::sync::Mutex::new(Vec::new()),
                    }) as BoxDatagram)
                })
            }
        }

        let method = ShadowsocksMethod::from_name("2022-blake3-aes-128-gcm").unwrap();
        let i_psk = STANDARD.encode([0x44u8; 16]);
        let u_psk = STANDARD.encode([0x88u8; 16]);
        let inbound = Arc::new(
            ShadowsocksInbound::new(
                ShadowsocksInboundConfig {
                    method,
                    server_psk: Some(i_psk.clone()),
                    invalid_access: BanConfig::default(),
                    ip_cache: None,
                },
                &[ss_user(901, &u_psk)],
            )
            .unwrap(),
        );
        let server_addr = TargetAddr::new("ss2022-up.internal", 9388);
        let lower = Arc::new(SessionMockConnector {
            inbound: Arc::clone(&inbound),
            expected_server: server_addr.clone(),
            seq: AtomicUsize::new(0),
        });
        let outbound = ShadowsocksOutbound::with_lower(
            ShadowsocksOutboundConfig {
                server_addr,
                method,
                password: format!("{i_psk}:{u_psk}"),
            },
            lower,
        )
        .unwrap();

        let meta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7)), 30000),
            "udp",
        );
        let sess_a = outbound.connect_datagram(&meta).await.unwrap();
        let sess_b = outbound.connect_datagram(&meta).await.unwrap();

        let dst_a = TargetAddr::new("1.1.1.1", 53);
        let dst_b = TargetAddr::new("8.8.8.8", 53);
        sess_a.send_to(b"query-from-a", &dst_a).await.unwrap();
        sess_b.send_to(b"query-from-b", &dst_b).await.unwrap();

        // Inbound MUST see 2 distinct SS2022 `client_session_id`s in `udp_sessions`!
        assert_eq!(inbound.ss2022_udp_session_counts().0, 2);
        assert_eq!(inbound.ss2022_peer_udp_session_count(), 2);

        let (rep_a, from_a) = sess_a.recv_from().await.unwrap();
        assert_eq!(from_a, dst_a);
        assert_eq!(&rep_a[..], b"query-from-a");

        let (rep_b, from_b) = sess_b.recv_from().await.unwrap();
        assert_eq!(from_b, dst_b);
        assert_eq!(&rep_b[..], b"query-from-b");
    }
}
