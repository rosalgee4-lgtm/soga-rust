pub mod addr;
pub mod body;
pub mod header;
pub mod inbound;
pub mod outbound;
pub mod stream;

use aes::Aes128;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use anyhow::{Result, bail};
use md5::{Digest as Md5Digest, Md5};

pub use self::addr::{decode_vmess_addr_slice, encode_vmess_addr, read_vmess_addr};
pub use self::body::{VmessBodyCodec, VmessMaskGenerator};
pub use self::header::{
    VmessRequestHeader, create_auth_id, decode_aead_request_header, decode_aead_response_header,
    encode_aead_request_header, encode_aead_response_header, vmess_kdf, vmess_kdf_12, vmess_kdf_16,
};
pub use self::inbound::md5_auth::{Md5AuthMatch, Md5AuthTable};
pub use self::inbound::{VmessInbound, VmessInboundConfig};
pub use self::outbound::{VmessOutbound, VmessOutboundConfig};
pub use self::stream::{VmessStream, VmessUdpDatagram};

pub const VMESS_VERSION: u8 = 1;

pub const VMESS_CMD_KEY_UUID_SUFFIX: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
pub const VMESS_ALTER_ID_UUID_SUFFIX: &[u8] = b"16167dc8-16b6-4e6d-b8bb-65dd68113a81";

pub const KDF_SALT_CONST_VMESS_AEAD_KDF: &[u8] = b"VMess AEAD KDF";
pub const KDF_SALT_CONST_AUTH_ID_ENCRYPTION_KEY: &[u8] = b"AES Auth ID Encryption";
pub const KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_KEY: &[u8] =
    b"VMess Header AEAD Key_Length";
pub const KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_LENGTH_AEAD_IV: &[u8] =
    b"VMess Header AEAD Nonce_Length";
pub const KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_KEY: &[u8] = b"VMess Header AEAD Key";
pub const KDF_SALT_CONST_VMESS_HEADER_PAYLOAD_AEAD_IV: &[u8] = b"VMess Header AEAD Nonce";
pub const KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
pub const KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
pub const KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY: &[u8] = b"AEAD Resp Header Key";
pub const KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV: &[u8] = b"AEAD Resp Header IV";

pub const OPT_CHUNK_STREAM: u8 = 0x01;
pub const OPT_CONNECTION_REUSE: u8 = 0x02;
pub const OPT_CHUNK_MASKING: u8 = 0x04;
pub const OPT_GLOBAL_PADDING: u8 = 0x08;
pub const OPT_AUTHENTICATED_LENGTH: u8 = 0x10;

pub const DEFAULT_AUTH_TIME_SKEW_SECS: i64 = 120;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum VmessSecurity {
    Aes128Cfb = 1,
    Auto = 2,
    Aes128Gcm = 3,
    ChaCha20Poly1305 = 4,
    None = 5,
    Zero = 6,
}

impl VmessSecurity {
    pub fn from_byte(b: u8) -> Result<Self> {
        match b & 0x0F {
            1 => Ok(Self::Aes128Cfb),
            2 => Ok(Self::Auto),
            3 => Ok(Self::Aes128Gcm),
            4 => Ok(Self::ChaCha20Poly1305),
            5 => Ok(Self::None),
            other => bail!("unsupported vmess security code: {other}"),
        }
    }

    pub fn from_name(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "aes-128-cfb" => Ok(Self::Aes128Cfb),
            "" | "auto" | "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" | "chacha20-ietf-poly1305" => Ok(Self::ChaCha20Poly1305),
            "none" => Ok(Self::None),
            "zero" => Ok(Self::Zero),
            other => bail!("unsupported vmess security method: {other}"),
        }
    }

    #[inline]
    pub const fn resolved(self) -> Self {
        match self {
            Self::Auto => Self::Aes128Gcm,
            other => other,
        }
    }

    #[inline]
    pub const fn as_byte(self) -> u8 {
        match self.resolved() {
            // In VMess wire headers, `"zero"` sends security code `5` (`None`) paired with `options = 0`
            // (`OPT_CHUNK_STREAM` cleared); security byte `6` is not a valid VMess wire code.
            Self::Zero => Self::None as u8,
            other => other as u8,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum VmessCommand {
    Tcp = 1,
    Udp = 2,
    Mux = 3,
}

impl VmessCommand {
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            1 => Ok(Self::Tcp),
            2 => Ok(Self::Udp),
            3 => Ok(Self::Mux),
            other => bail!("unknown vmess command {other}"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum VmessAuthMode {
    #[default]
    Auto,
    Aead,
    Md5,
}

impl VmessAuthMode {
    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "aead" => Self::Aead,
            "md5" => Self::Md5,
            _ => Self::Auto,
        }
    }

    #[inline]
    pub const fn allows_aead(self) -> bool {
        matches!(self, Self::Auto | Self::Aead)
    }

    #[inline]
    pub const fn allows_md5(self) -> bool {
        matches!(self, Self::Auto | Self::Md5)
    }
}

/// Derives `CmdKey = MD5(UUID || "c48619fe-8f02-49e0-b9e9-edf763e17e21")`.
pub fn cmd_key_from_uuid(uuid: &[u8; 16]) -> [u8; 16] {
    let mut md5 = Md5::new();
    Md5Digest::update(&mut md5, uuid);
    Md5Digest::update(&mut md5, VMESS_CMD_KEY_UUID_SUFFIX);
    let digest = md5.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

/// Derives the next VMess AlterID UUID: `MD5(prev_uuid || "16167dc8-16b6-4e6d-b8bb-65dd68113a81")`.
pub fn next_alter_uuid(prev_uuid: &[u8; 16]) -> [u8; 16] {
    let mut md5 = Md5::new();
    Md5Digest::update(&mut md5, prev_uuid);
    Md5Digest::update(&mut md5, VMESS_ALTER_ID_UUID_SUFFIX);
    let digest = md5.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

/// Standard IEEE 802.3 CRC32 (`poly = `) used by VMess AuthID integrity checks.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Standard 32-bit FNV-1a checksum used in VMess request headers and legacy CFB chunks.
pub fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    for &byte in data {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Precomputed per-user VMess authentication entry holding pre-expanded AES-128 round keys.
#[derive(Clone)]
pub struct VmessUserEntry {
    pub uid: u32,
    pub uuid: [u8; 16],
    pub cmd_key: [u8; 16],
    auth_id_cipher: Aes128,
}

impl std::fmt::Debug for VmessUserEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessUserEntry")
            .field("uid", &self.uid)
            .field("uuid", &self.uuid)
            .finish_non_exhaustive()
    }
}

impl VmessUserEntry {
    pub fn new(uid: u32, uuid: [u8; 16]) -> Self {
        let cmd_key = cmd_key_from_uuid(&uuid);
        let auth_key = vmess_kdf_16(&cmd_key, &[KDF_SALT_CONST_AUTH_ID_ENCRYPTION_KEY]);
        let auth_id_cipher =
            Aes128::new_from_slice(&auth_key).expect("16-byte AES-128 AuthID key");
        Self {
            uid,
            uuid,
            cmd_key,
            auth_id_cipher,
        }
    }

    /// Single-block AES-128-ECB trial decryption + timestamp window + CRC32 verification.
    #[inline]
    pub fn verify_auth_id(
        &self,
        e_auid: &[u8; 16],
        now_unix: i64,
        max_skew_secs: i64,
    ) -> Option<i64> {
        let mut block = aes::Block::clone_from_slice(e_auid);
        self.auth_id_cipher.decrypt_block(&mut block);
        let plain: &[u8] = block.as_slice();
        let ts = i64::from_be_bytes(plain[0..8].try_into().ok()?);
        if max_skew_secs < 0 || now_unix.abs_diff(ts) > (max_skew_secs as u64) {
            return None;
        }
        let expected_crc = crc32_ieee(&plain[0..12]);
        let actual_crc = u32::from_be_bytes(plain[12..16].try_into().ok()?);
        if expected_crc == actual_crc {
            Some(ts)
        } else {
            None
        }
    }

    pub fn encrypt_auth_id(&self, timestamp: i64, rand4: [u8; 4]) -> [u8; 16] {
        let mut plain = [0u8; 16];
        plain[0..8].copy_from_slice(&timestamp.to_be_bytes());
        plain[8..12].copy_from_slice(&rand4);
        let crc = crc32_ieee(&plain[0..12]);
        plain[12..16].copy_from_slice(&crc.to_be_bytes());
        let mut block = aes::Block::clone_from_slice(&plain);
        self.auth_id_cipher.encrypt_block(&mut block);
        let mut out = [0u8; 16];
        out.copy_from_slice(block.as_slice());
        out
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use bytes::BytesMut;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use uuid::Uuid;

    use super::*;
    use crate::{
        ConnectionMeta, InboundOutcome, InboundProtocolHandler, PanelCredential, ProxyUser,
        TargetAddr,
    };

    fn test_user(uid: u32, uuid_str: &str) -> ProxyUser {
        ProxyUser {
            id: uid,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Uuid(uuid_str.to_string()),
        }
    }

    #[tokio::test]
    async fn test_vmess_aead_tcp_roundtrip_all_ciphers() {
        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();
        let inbound = VmessInbound::new(
            VmessInboundConfig {
                auth_mode: VmessAuthMode::Aead,
                ..Default::default()
            },
            &[test_user(42, uuid_str)],
        );

        for (security, masking, padding) in [
            (VmessSecurity::Aes128Gcm, true, false),
            (VmessSecurity::ChaCha20Poly1305, true, true),
            (VmessSecurity::Aes128Cfb, false, false),
            (VmessSecurity::None, true, false),
        ] {
            let outbound = VmessOutbound::new(VmessOutboundConfig {
                server_addr: TargetAddr::new("127.0.0.1", 10086),
                uuid: uuid_bytes,
                security,
                chunk_masking: masking,
                global_padding: padding,
                authenticated_length: false,
            });

            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let target = TargetAddr::new("example.com", 443);

            let server_fut = async {
                let meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 54321),
                    "tcp",
                );
                let outcome = inbound
                    .handle_stream(Box::new(server_io), meta)
                    .await
                    .unwrap();
                match outcome {
                    InboundOutcome::Stream { mut stream, meta } => {
                        assert_eq!(meta.user_id, Some(42));
                        assert_eq!(meta.target.as_ref(), Some(&target));
                        let mut req = vec![0u8; 29];
                        stream.read_exact(&mut req).await.unwrap();
                        assert_eq!(&req, b"hello over vmess aead tunnel!");
                        stream.write_all(b"vmess server response payload").await.unwrap();
                        stream.shutdown().await.unwrap();
                    }
                    _ => panic!("expected InboundOutcome::Stream"),
                }
            };

            let client_fut = async {
                let mut stream = outbound
                    .handshake_stream(Box::new(client_io), &target)
                    .await
                    .unwrap();
                stream.write_all(b"hello over vmess aead tunnel!").await.unwrap();
                stream.flush().await.unwrap();
                let mut resp = Vec::new();
                stream.read_to_end(&mut resp).await.unwrap();
                assert_eq!(&resp, b"vmess server response payload");
            };

            tokio::join!(server_fut, client_fut);
        }
    }

    #[tokio::test]
    async fn test_vmess_md5_flat_vec_table_and_legacy_handshake() {
        let u1_str = "23ad6b10-8d1a-40f7-8ad0-e3e35cd38297";
        let u2_str = "a3482e88-686a-4a58-8126-99c9df64b7bf";
        let u2_uuid = *Uuid::parse_str(u2_str).unwrap().as_bytes();
        let users = vec![test_user(101, u1_str), test_user(202, u2_str)];

        let now = header::unix_timestamp_secs();
        let table = Md5AuthTable::build(&users, now - 120, now + 121, 4);
        assert_eq!(table.entry_count(), 2 * 241 * 5);

        // Derived alterId = 3 for user 202 at timestamp = now - 17
        let mut alter3_uuid = u2_uuid;
        for _ in 0..3 {
            alter3_uuid = next_alter_uuid(&alter3_uuid);
        }
        let ts = (now - 17) as u64;
        let auth_mac = soga_crypto::aead::hmac_md5(&alter3_uuid, &ts.to_be_bytes());
        let matched = table.lookup(&auth_mac).expect("MD5 table must find alterId=3");
        assert_eq!(matched.uid, 202);
        assert_eq!(matched.alter_index, 3);
        assert_eq!(matched.timestamp, ts);
        assert_eq!(matched.base_uuid, u2_uuid);

        // Full legacy MD5 stream roundtrip against VmessInbound in Auto mode
        let inbound = VmessInbound::new(
            VmessInboundConfig {
                auth_mode: VmessAuthMode::Auto,
                max_alter_id: 4,
                ..Default::default()
            },
            &users,
        );
        let (mut client_io, server_io) = tokio::io::duplex(32 * 1024);
        let target = TargetAddr::new("1.1.1.1", 53);

        let body_iv = [0x11u8; 16];
        let body_key = [0x22u8; 16];
        let resp_auth_v = 0x7Au8;
        let req_hdr = VmessRequestHeader {
            version: VMESS_VERSION,
            body_iv,
            body_key,
            resp_auth_v,
            options: OPT_CHUNK_STREAM | OPT_CHUNK_MASKING,
            security: VmessSecurity::Aes128Gcm,
            command: VmessCommand::Tcp,
            target: target.clone(),
            is_aead: false,
        };
        let cmd_key = cmd_key_from_uuid(&u2_uuid);
        let wire_hdr = header::encode_legacy_md5_request_header(
            &alter3_uuid,
            &cmd_key,
            &req_hdr,
            now as u64,
        )
        .unwrap();

        let server_task = tokio::spawn(async move {
            let meta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9)), 40000),
                "tcp",
            );
            match inbound.handle_stream(Box::new(server_io), meta).await.unwrap() {
                InboundOutcome::Stream { mut stream, meta } => {
                    assert_eq!(meta.user_id, Some(202));
                    assert_eq!(meta.target, Some(TargetAddr::new("1.1.1.1", 53)));
                    let mut buf = [0u8; 11];
                    stream.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"legacy-ping");
                    stream.write_all(b"legacy-pong").await.unwrap();
                    stream.shutdown().await.unwrap();
                }
                _ => panic!("expected legacy MD5 stream outcome"),
            }
        });

        client_io.write_all(&wire_hdr).await.unwrap();
        let mut client_vmess = VmessStream::new_client_from_parts(
            client_io,
            &req_hdr,
        )
        .unwrap();
        client_vmess.write_all(b"legacy-ping").await.unwrap();
        client_vmess.flush().await.unwrap();
        let mut reply = Vec::new();
        client_vmess.read_to_end(&mut reply).await.unwrap();
        assert_eq!(&reply, b"legacy-pong");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_vmess_fallback_preserves_all_preread_bytes() {
        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let fallback_target = TargetAddr::new("127.0.0.1", 8080);
        let inbound = VmessInbound::new(
            VmessInboundConfig {
                auth_mode: VmessAuthMode::Aead,
                fallback: Some(fallback_target.clone()),
                ..Default::default()
            },
            &[test_user(1, uuid_str)],
        );

        let (mut client_io, server_io) = tokio::io::duplex(4096);
        let http_probe = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
        client_io.write_all(http_probe).await.unwrap();
        drop(client_io);

        let meta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345),
            "tcp",
        );
        match inbound.handle_stream(Box::new(server_io), meta).await.unwrap() {
            InboundOutcome::Fallback {
                mut stream,
                fallback_target: fb,
                meta,
            } => {
                assert!(meta.is_fallback);
                assert_eq!(fb, fallback_target);
                let mut recovered = Vec::new();
                stream.read_to_end(&mut recovered).await.unwrap();
                assert_eq!(&recovered, http_probe);
            }
            _ => panic!("expected Fallback outcome"),
        }
    }

    #[tokio::test]
    async fn test_vmess_udp_datagram_roundtrip() {
        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();
        let inbound = VmessInbound::new(
            VmessInboundConfig::default(),
            &[test_user(7, uuid_str)],
        );
        let outbound = VmessOutbound::new(VmessOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 10086),
            uuid: uuid_bytes,
            security: VmessSecurity::Aes128Gcm,
            chunk_masking: true,
            global_padding: false,
            authenticated_length: false,
        });

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let dns_target = TargetAddr::new("8.8.8.8", 53);

        let server_fut = async {
            let meta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 23456),
                "tcp",
            );
            match inbound.handle_stream(Box::new(server_io), meta).await.unwrap() {
                InboundOutcome::Datagram { datagram, meta } => {
                    assert_eq!(meta.user_id, Some(7));
                    let (pkt, dst) = datagram.recv_from().await.unwrap();
                    assert_eq!(dst, dns_target);
                    assert_eq!(&pkt[..], b"dns-query-packet");
                    datagram.send_to(b"dns-response-packet", &dst).await.unwrap();
                }
                _ => panic!("expected Datagram outcome"),
            }
        };

        let client_fut = async {
            let dgram = outbound
                .handshake_datagram(Box::new(client_io), &dns_target)
                .await
                .unwrap();
            dgram.send_to(b"dns-query-packet", &dns_target).await.unwrap();
            let (resp, src) = dgram.recv_from().await.unwrap();
            assert_eq!(src, dns_target);
            assert_eq!(&resp[..], b"dns-response-packet");
        };

        tokio::join!(server_fut, client_fut);
    }

    #[test]
    fn test_vmess_auth_len_kdf() {
        // binary derives the AuthenticatedLength cipher key via
        // `vmess_kdf_16(body_key, &["auth_len"])` ( ->) and reuses
        // `body_iv[0..12]` directly (counter in bytes `[0..2]`, `body_iv[2..12]` in `[2..12]`)
        // with no `"len_iv"` derivation ().
        let body_key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let body_iv: [u8; 16] = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ];
        let payload = b"auth-len-interop";
        let options = OPT_CHUNK_STREAM | OPT_AUTHENTICATED_LENGTH;

        for security in [VmessSecurity::Aes128Gcm, VmessSecurity::ChaCha20Poly1305] {
            let mut enc = VmessBodyCodec::new(security, options, &body_key, &body_iv, false).unwrap();
            let mut wire = BytesMut::new();
            enc.encode_chunk(payload, &mut wire).unwrap();

            // Independently decrypt the 18-byte length prefix using algorithm.
            let expected_len_key16 = vmess_kdf_16(&body_key, &[b"auth_len"]);
            let mut len_nonce = [0u8; 12];
            len_nonce[0..2].copy_from_slice(&0u16.to_be_bytes());
            len_nonce[2..12].copy_from_slice(&body_iv[2..12]);
            let len_cipher = match security {
                VmessSecurity::Aes128Gcm => soga_crypto::aead::AeadCipher::new(
                    soga_crypto::aead::AeadCipherKind::Aes128Gcm,
                    &expected_len_key16,
                )
                .unwrap(),
                VmessSecurity::ChaCha20Poly1305 => {
                    let k32 = body::derive_vmess_chacha20_key(&expected_len_key16);
                    soga_crypto::aead::AeadCipher::new(
                        soga_crypto::aead::AeadCipherKind::ChaCha20Poly1305,
                        &k32,
                    )
                    .unwrap()
                }
                _ => unreachable!(),
            };
            let plain_len = len_cipher.open(&len_nonce, &[], &wire[..18]).unwrap();
            assert_eq!(u16::from_be_bytes([plain_len[0], plain_len[1]]) as usize, payload.len());

            // Also ensure roundtrip through VmessBodyCodec decoder matches plaintext.
            let mut dec = VmessBodyCodec::new(security, options, &body_key, &body_iv, true).unwrap();
            let decoded = dec.decode_chunk(&mut wire).unwrap().unwrap();
            assert_eq!(&decoded[..], payload);

            // Verify server->client response direction uses `(req_body_key, req_body_iv)` for
            // `authenticated_length` while encrypting payload under `(resp_key, resp_iv)`!
            let req = VmessRequestHeader {
                version: VMESS_VERSION,
                body_iv,
                body_key,
                resp_auth_v: 0x55,
                options: OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING | OPT_AUTHENTICATED_LENGTH,
                security,
                command: VmessCommand::Tcp,
                target: TargetAddr::new("example.com", 443),
                is_aead: true,
            };
            let (resp_key, resp_iv) = req.response_keys();
            let mut resp_enc = VmessBodyCodec::with_auth_len_keys(
                security,
                req.options,
                &resp_key,
                &resp_iv,
                &body_key,
                &body_iv,
                false,
            )
            .unwrap();
            let mut resp_wire = BytesMut::new();
            resp_enc.encode_chunk(b"downlink-auth-len", &mut resp_wire).unwrap();

            // Length prefix MUST decrypt with `len_cipher` keyed from `req.body_key` & `req.body_iv`, NOT `resp_key`/`resp_iv`!
            let mut mask_gen = VmessMaskGenerator::new(&resp_iv);
            let expected_pad = (mask_gen.next_u16() % 64) as usize;
            let _ = mask_gen.next_u16();
            let resp_plain_len = len_cipher.open(&len_nonce, &[], &resp_wire[..18]).unwrap();
            assert_eq!(
                u16::from_be_bytes([resp_plain_len[0], resp_plain_len[1]]) as usize,
                b"downlink-auth-len".len() + expected_pad
            );

            let mut resp_dec = VmessBodyCodec::with_auth_len_keys(
                security,
                req.options,
                &resp_key,
                &resp_iv,
                &body_key,
                &body_iv,
                true,
            )
            .unwrap();
            let got_resp = resp_dec.decode_chunk(&mut resp_wire).unwrap().unwrap();
            assert_eq!(&got_resp[..], b"downlink-auth-len");
        }
    }

    #[tokio::test]
    async fn test_vmess_cmd_mux_omits_port_and_addr_and_sets_mux_cool_0() {
        let req = VmessRequestHeader {
            version: VMESS_VERSION,
            body_iv: [0xA1; 16],
            body_key: [0xB2; 16],
            resp_auth_v: 0xC3,
            options: OPT_CHUNK_STREAM | OPT_CHUNK_MASKING,
            security: VmessSecurity::Aes128Gcm,
            command: VmessCommand::Mux,
            target: TargetAddr::new("ignored.example", 9999),
            is_aead: true,
        };
        let plain = req.encode_command_plaintext().unwrap();
        let pad_len = (plain[35] >> 4) as usize;
        // Must be strictly `38 + pad_len + 4` (`42..=57` bytes, zero port/address bytes)!
        assert_eq!(plain.len(), 38 + pad_len + 4);
        assert!((42..=57).contains(&plain.len()));

        let decoded = VmessRequestHeader::decode_command_plaintext(&plain, true).unwrap();
        assert_eq!(decoded.command, VmessCommand::Mux);
        assert_eq!(decoded.target, TargetAddr::new("v1.mux.cool", 0));

        // Legacy MD5 request header with `VmessCommand::Mux` must also encode/decode without port or address!
        let uuid = [0x44u8; 16];
        let cmd_key = cmd_key_from_uuid(&uuid);
        let ts = 1_700_000_000u64;
        let legacy_wire = header::encode_legacy_md5_request_header(&uuid, &cmd_key, &req, ts).unwrap();
        let mut slice_reader = &legacy_wire[16..];
        let legacy_dec = header::decode_legacy_md5_request_header(&cmd_key, ts, &mut slice_reader)
            .await
            .unwrap();
        assert_eq!(legacy_dec.command, VmessCommand::Mux);
        assert_eq!(legacy_dec.target, TargetAddr::new("v1.mux.cool", 0));
    }

    #[tokio::test]
    async fn test_vmess_aead_ban_tracker_and_cmd_mux_demux() {
        use std::time::Duration;
        use bytes::Bytes;
        use crate::candidates::BanConfig;
        use crate::mux::MuxFrame;

        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();
        let fb_target = TargetAddr::new("127.0.0.1", 8081);

        let inbound = VmessInbound::new(
            VmessInboundConfig {
                auth_mode: VmessAuthMode::Aead,
                fallback: Some(fb_target.clone()),
                invalid_access: BanConfig {
                    enable: true,
                    max_fails: 2,
                    window: Duration::from_secs(60),
                    ban_duration: Duration::from_secs(600),
                },
                ..Default::default()
            },
            &[test_user(55, uuid_str)],
        );

        // 1. Valid AEAD authentication clears prior failure count!
        let good_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        {
            let (mut cli, srv) = tokio::io::duplex(4096);
            cli.write_all(b"invalid-vmess-16-bytes-probe!!").await.unwrap();
            drop(cli);
            let meta = ConnectionMeta::new(SocketAddr::new(good_ip, 50001), "tcp");
            let _ = inbound.handle_stream(Box::new(srv), meta).await.unwrap();
            assert!(!inbound.is_ip_banned(good_ip));
        }

        // Valid VMess CMD_MUX connection from `good_ip` must clear the 1 failure AND yield `MultiplexedSessions`!
        {
            let (mut cli_raw, srv_raw) = tokio::io::duplex(64 * 1024);
            let sub_target = TargetAddr::new("mux.vmess.example", 443);
            let req_hdr = VmessRequestHeader {
                version: VMESS_VERSION,
                body_iv: [0x31; 16],
                body_key: [0x42; 16],
                resp_auth_v: 0x53,
                options: OPT_CHUNK_STREAM | OPT_CHUNK_MASKING,
                security: VmessSecurity::Aes128Gcm,
                command: VmessCommand::Mux,
                target: TargetAddr::new("v1.mux.cool", 666),
                is_aead: true,
            };
            let cmd_key = cmd_key_from_uuid(&uuid_bytes);
            let wire_hdr = encode_aead_request_header(&cmd_key, &req_hdr, header::unix_timestamp_secs()).unwrap();

            let srv_fut = async {
                let meta = ConnectionMeta::new(SocketAddr::new(good_ip, 50002), "tcp");
                match inbound.handle_stream(Box::new(srv_raw), meta).await.unwrap() {
                    InboundOutcome::MultiplexedSessions { mut sessions } => {
                        match sessions.recv().await.expect("expected mux sub-session") {
                            InboundOutcome::Stream { mut stream, meta } => {
                                assert_eq!(meta.user_id, Some(55));
                                assert_eq!(meta.target.as_ref(), Some(&sub_target));
                                let mut buf = [0u8; 13];
                                stream.read_exact(&mut buf).await.unwrap();
                                assert_eq!(&buf, b"vmess-mux-req");
                                stream.write_all(b"vmess-mux-rsp").await.unwrap();
                                stream.shutdown().await.unwrap();
                            }
                            _ => panic!("expected child Stream"),
                        }
                    }
                    _ => panic!("expected MultiplexedSessions for VmessCommand::Mux"),
                }
            };

            let cli_fut = async {
                cli_raw.write_all(&wire_hdr).await.unwrap();
                let mut vmess_cli = VmessStream::new_client_from_parts(cli_raw, &req_hdr).unwrap();
                let mut mux_buf = BytesMut::new();
                MuxFrame::new_tcp(7, sub_target.clone(), Bytes::from_static(b"vmess-mux-req"))
                    .encode(&mut mux_buf)
                    .unwrap();
                vmess_cli.write_all(&mux_buf).await.unwrap();
                vmess_cli.flush().await.unwrap();

                let resp_frame = MuxFrame::read_from(&mut vmess_cli)
                    .await
                    .unwrap()
                    .expect("expected mux response frame");
                assert_eq!(resp_frame.session_id, 7);
                assert_eq!(&resp_frame.payload[..], b"vmess-mux-rsp");
            };

            tokio::join!(srv_fut, cli_fut);
        }

        // Because the valid connection cleared `good_ip`'s failure history, 2 more failures still won't ban (`count == 2 <= max_fails`), 3rd bans!
        for i in 0..2 {
            let (mut cli, srv) = tokio::io::duplex(4096);
            cli.write_all(format!("bad-probe-number-{i:04}-padding!!").as_bytes())
                .await
                .unwrap();
            drop(cli);
            let meta = ConnectionMeta::new(SocketAddr::new(good_ip, 50100 + i), "tcp");
            let _ = inbound.handle_stream(Box::new(srv), meta).await.unwrap();
            assert!(!inbound.is_ip_banned(good_ip));
        }

        // 3rd consecutive failure (`count > max_fails == 2`) bans `good_ip`!
        {
            let (mut cli, srv) = tokio::io::duplex(4096);
            cli.write_all(b"third-bad-probe-triggers-ip-ban!").await.unwrap();
            drop(cli);
            let meta = ConnectionMeta::new(SocketAddr::new(good_ip, 50200), "tcp");
            let _ = inbound.handle_stream(Box::new(srv), meta).await.unwrap();
            assert!(inbound.is_ip_banned(good_ip));
        }

        // Once banned in `VmessAuthMode::Aead`, even a VALID user's AEAD header from `good_ip` skips AEAD scanning and goes straight to Fallback!
        {
            let req_hdr = VmessRequestHeader {
                version: VMESS_VERSION,
                body_iv: [0x77; 16],
                body_key: [0x88; 16],
                resp_auth_v: 0x99,
                options: OPT_CHUNK_STREAM,
                security: VmessSecurity::Aes128Gcm,
                command: VmessCommand::Tcp,
                target: TargetAddr::new("example.com", 443),
                is_aead: true,
            };
            let cmd_key = cmd_key_from_uuid(&uuid_bytes);
            let valid_wire =
                encode_aead_request_header(&cmd_key, &req_hdr, header::unix_timestamp_secs())
                    .unwrap();
            let (mut cli, srv) = tokio::io::duplex(8192);
            cli.write_all(&valid_wire).await.unwrap();
            drop(cli);

            let meta = ConnectionMeta::new(SocketAddr::new(good_ip, 50300), "tcp");
            match inbound.handle_stream(Box::new(srv), meta).await.unwrap() {
                InboundOutcome::Fallback {
                    mut stream,
                    fallback_target,
                    meta,
                } => {
                    assert!(meta.is_fallback);
                    assert_eq!(fallback_target, fb_target);
                    let mut all = Vec::new();
                    stream.read_to_end(&mut all).await.unwrap();
                    assert_eq!(all, valid_wire);
                }
                _ => panic!("banned IP must bypass AEAD scan and route directly to fail_or_fallback"),
            }
        }
    }

    #[tokio::test]
    async fn test_vmess_inbound_ip_user_cache_cgnat_mru_and_outbound_deferred_write() {
        use std::io;
        use std::pin::Pin;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll};
        use std::time::Duration;
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
        use crate::ip_cache::IpUserCache;

        struct WriteCounter<S> {
            inner: S,
            writes: Arc<AtomicUsize>,
        }

        impl<S: AsyncRead + Unpin> AsyncRead for WriteCounter<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for WriteCounter<S> {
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

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        // Build 128 users and share a persistent `Arc<IpUserCache>` with `VmessInbound`
        let mut users = Vec::with_capacity(128);
        let mut uuids = Vec::with_capacity(128);
        for uid in 1..=128u32 {
            let u = Uuid::from_u128(0x1000_0000_0000_0000_0000_0000_0000_0000u128 + u128::from(uid));
            uuids.push(*u.as_bytes());
            users.push(test_user(uid, &u.to_string()));
        }

        let shared_cache = Arc::new(IpUserCache::new(Duration::from_secs(3600)));
        let inbound = Arc::new(VmessInbound::new(
            VmessInboundConfig {
                auth_mode: VmessAuthMode::Aead,
                ip_cache: Some(Arc::clone(&shared_cache)),
                ..Default::default()
            },
            &users,
        ));

        let cgnat_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200));
        let target = TargetAddr::new("coalesce.vmess.example", 443);

        // Connect two different users (`uid = 40` and `uid = 115`) from the SAME CGNAT IP
        // AND verify VmessOutbound coalesces `[AEAD Request Header || First Encrypted Body Chunk]` into ONE write!
        for &uid in &[40u32, 115u32, 40u32] {
            let uuid_bytes = uuids[(uid - 1) as usize];
            let outbound = VmessOutbound::new(VmessOutboundConfig {
                server_addr: TargetAddr::new("127.0.0.1", 10086),
                uuid: uuid_bytes,
                security: VmessSecurity::Aes128Gcm,
                chunk_masking: true,
                global_padding: true,
                authenticated_length: true,
            });

            let (client_raw, server_raw) = tokio::io::duplex(32 * 1024);
            let writes = Arc::new(AtomicUsize::new(0));
            let counted = WriteCounter {
                inner: client_raw,
                writes: Arc::clone(&writes),
            };

            let mut cli_stream = outbound
                .handshake_stream(Box::new(counted), &target)
                .await
                .unwrap();
            assert_eq!(
                writes.load(Ordering::SeqCst),
                0,
                "VmessOutbound must defer writing AEAD request header until first body chunk or 100ms timer"
            );

            cli_stream.write_all(b"vmess-first-frame").await.unwrap();
            cli_stream.flush().await.unwrap();
            assert_eq!(
                writes.load(Ordering::SeqCst),
                1,
                "VMess AEAD request header and first encrypted body chunk must coalesce into 1 write syscall"
            );

            let in_clone = Arc::clone(&inbound);
            let target_clone = target.clone();
            let srv_res = in_clone
                .handle_stream(
                    Box::new(server_raw),
                    ConnectionMeta::new(SocketAddr::new(cgnat_ip, 45000 + uid as u16), "tcp"),
                )
                .await
                .unwrap();

            match srv_res {
                InboundOutcome::Stream { mut stream, meta } => {
                    assert_eq!(meta.user_id, Some(uid));
                    assert_eq!(meta.target.as_ref(), Some(&target_clone));
                    let mut got = [0u8; 17];
                    stream.read_exact(&mut got).await.unwrap();
                    assert_eq!(&got, b"vmess-first-frame");
                    stream.write_all(b"ok").await.unwrap();
                    stream.shutdown().await.unwrap();
                }
                _ => panic!("expected VMess Stream"),
            }

            let mut ack = [0u8; 2];
            cli_stream.read_exact(&mut ack).await.unwrap();
            assert_eq!(&ack, b"ok");
        }

        // Verify shared `IpUserCache` retained BOTH CGNAT UIDs with MRU promotion (`[40, 115]`)!
        assert_eq!(shared_cache.get_hints(cgnat_ip).as_slice(), &[40, 115]);

        // Verify concurrent 16-connection uncached burst from same NAT IP (`uid=80` & `uid=120`) succeeds via Singleflight + fallback
        let burst_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 222));
        let barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut tasks = Vec::new();
        for idx in 0..8u16 {
            let uid: u32 = if idx % 2 == 0 { 80 } else { 120 };
            let uuid_bytes = uuids[(uid - 1) as usize];
            let in_c = Arc::clone(&inbound);
            let bar_c = Arc::clone(&barrier);
            let tgt_c = target.clone();
            tasks.push(tokio::spawn(async move {
                let outbound = VmessOutbound::new(VmessOutboundConfig {
                    server_addr: TargetAddr::new("127.0.0.1", 10086),
                    uuid: uuid_bytes,
                    security: VmessSecurity::Aes128Gcm,
                    chunk_masking: false,
                    global_padding: false,
                    authenticated_length: false,
                });
                let (c_io, s_io) = tokio::io::duplex(16 * 1024);
                bar_c.wait().await;
                let mut cli = outbound.handshake_stream(Box::new(c_io), &tgt_c).await.unwrap();
                cli.write_all(b"burst").await.unwrap();
                cli.flush().await.unwrap();
                match in_c
                    .handle_stream(
                        Box::new(s_io),
                        ConnectionMeta::new(SocketAddr::new(burst_ip, 55000 + idx), "tcp"),
                    )
                    .await
                    .unwrap()
                {
                    InboundOutcome::Stream { meta, .. } => assert_eq!(meta.user_id, Some(uid)),
                    _ => panic!("expected VMess Stream in concurrent burst"),
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let burst_hints = shared_cache.get_hints(burst_ip);
        assert!(burst_hints.contains(&80) && burst_hints.contains(&120));
    }

    #[test]
    fn test_vmess_verify_auth_id_extreme_i64_timestamps_and_alter_id_builder() {
        let uuid_bytes = *Uuid::parse_str("b831381d-6324-4d53-ad4f-8cda48b30811")
            .unwrap()
            .as_bytes();
        let entry = VmessUserEntry::new(9, uuid_bytes);

        // Extreme signed timestamps (`i64::MIN`, `i64::MAX`) must never panic with signed overflow!
        for extreme_ts in [i64::MIN, i64::MIN + 1, -1_000_000_000_000, i64::MAX] {
            let e_auid = entry.encrypt_auth_id(extreme_ts, [1, 2, 3, 4]);
            assert_eq!(entry.verify_auth_id(&e_auid, 1_700_000_000, 120), None);
        }
        let valid_auid = entry.encrypt_auth_id(1_700_000_000, [5, 6, 7, 8]);
        assert_eq!(entry.verify_auth_id(&valid_auid, 1_700_000_000, -1), None);
        assert_eq!(
            entry.verify_auth_id(&valid_auid, 1_700_000_050, 120),
            Some(1_700_000_000)
        );

        let outbound = VmessOutbound::new(VmessOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 10086),
            uuid: uuid_bytes,
            security: VmessSecurity::Aes128Gcm,
            chunk_masking: true,
            global_padding: false,
            authenticated_length: false,
        });
        assert_eq!(outbound.alter_id(), 0);
        let outbound_aid = outbound.with_alter_id(64);
        assert_eq!(outbound_aid.alter_id(), 64);
    }

    #[tokio::test]
    async fn test_vmess_server_speaks_first_and_cancelled_scan_never_records_ban_fail() {
        use std::time::Duration;
        use crate::candidates::BanConfig;

        let mut users = Vec::with_capacity(120);
        let mut uuids = Vec::with_capacity(120);
        for uid in 1..=120u32 {
            let u = Uuid::from_u128(0x2200_0000_0000_0000_0000_0000_0000_0000u128 + u128::from(uid));
            uuids.push(*u.as_bytes());
            users.push(test_user(uid, &u.to_string()));
        }

        // `max_fails = 0` means even ONE `record_fail` immediately bans the client IP!
        let inbound = VmessInbound::new(
            VmessInboundConfig {
                auth_mode: VmessAuthMode::Aead,
                invalid_access: BanConfig {
                    enable: true,
                    max_fails: 0,
                    window: Duration::from_secs(60),
                    ban_duration: Duration::from_secs(600),
                },
                ..Default::default()
            },
            &users,
        );

        // 1. Server-speaks-first over VmessOutbound (client calls `read_exact` immediately without `write`!)
        let client_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 91));
        let outbound = VmessOutbound::new(VmessOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 10086),
            uuid: uuids[0],
            security: VmessSecurity::Aes128Gcm,
            chunk_masking: true,
            global_padding: false,
            authenticated_length: true,
        })
        .with_alter_id(16);

        let (c_io, s_io) = tokio::io::duplex(32 * 1024);
        let target = TargetAddr::new("smtp.example.com", 25);
        let srv_fut = async {
            let meta = ConnectionMeta::new(SocketAddr::new(client_ip, 49000), "tcp");
            match inbound.handle_stream(Box::new(s_io), meta).await.unwrap() {
                InboundOutcome::Stream { mut stream, meta } => {
                    assert_eq!(meta.user_id, Some(1));
                    stream.write_all(b"220 smtp ready\r\n").await.unwrap();
                    stream.flush().await.unwrap();
                    let mut quit = [0u8; 6];
                    stream.read_exact(&mut quit).await.unwrap();
                    assert_eq!(&quit, b"QUIT\r\n");
                }
                _ => panic!("expected VMess Stream"),
            }
        };
        let cli_fut = async {
            let mut s = outbound.handshake_stream(Box::new(c_io), &target).await.unwrap();
            let mut greeting = [0u8; 16];
            s.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"220 smtp ready\r\n");
            s.write_all(b"QUIT\r\n").await.unwrap();
            s.flush().await.unwrap();
        };
        tokio::join!(srv_fut, cli_fut);
        assert!(!inbound.is_ip_banned(client_ip));

        // 2. Cancelled `handle_stream` future MUST NOT record_fail or ban `cancel_ip`!
        let cancel_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 92));
        let (mut cli_bad, srv_bad) = tokio::io::duplex(4096);
        cli_bad.write_all(&[0xEEu8; 16]).await.unwrap();
        let fut = inbound.handle_stream(
            Box::new(srv_bad),
            ConnectionMeta::new(SocketAddr::new(cancel_ip, 49001), "tcp"),
        );
        drop(fut);
        tokio::task::yield_now().await;
        assert!(
            !inbound.is_ip_banned(cancel_ip),
            "cancelled VMess scan must never call ban_tracker.record_fail"
        );
    }

    #[tokio::test]
    async fn test_vmess_reduce_memory_shrinks_md5_window_and_preserves_nonzero_alter_id() {
        let uuid_str = "a3482e88-686a-4a58-8126-99c9df64b7bf";
        let base_uuid = *Uuid::parse_str(uuid_str).unwrap().as_bytes();
        let cmd_key = cmd_key_from_uuid(&base_uuid);

        // Derive non-zero `alterId = 6` UUID to verify `reduce_memory` does NOT zero `max_alter_id`!
        let mut alter6_uuid = base_uuid;
        for _ in 0..6 {
            alter6_uuid = next_alter_uuid(&alter6_uuid);
        }

        let inbound = VmessInbound::new(
            VmessInboundConfig {
                auth_mode: VmessAuthMode::Md5,
                max_alter_id: 8,
                reduce_memory: true,
                ..Default::default()
            },
            &[test_user(303, uuid_str)],
        );

        let now = header::unix_timestamp_secs();
        let req_hdr = VmessRequestHeader {
            version: VMESS_VERSION,
            body_iv: [0x21u8; 16],
            body_key: [0x32u8; 16],
            resp_auth_v: 0x43u8,
            options: OPT_CHUNK_STREAM | OPT_CHUNK_MASKING,
            security: VmessSecurity::Aes128Gcm,
            command: VmessCommand::Tcp,
            target: TargetAddr::new("reduce-mem.vmess.test", 443),
            is_aead: false,
        };

        // 1. Within reduced window (`now - 18s`) AND using `alterId = 6` -> MUST succeed!
        {
            let wire_hdr = header::encode_legacy_md5_request_header(
                &alter6_uuid,
                &cmd_key,
                &req_hdr,
                (now - 18) as u64,
            )
            .unwrap();
            let (mut cli_io, srv_io) = tokio::io::duplex(16 * 1024);
            cli_io.write_all(&wire_hdr).await.unwrap();
            let mut vmess_cli = VmessStream::new_client_from_parts(cli_io, &req_hdr).unwrap();

            let ((), ()) = tokio::join!(
                async {
                    vmess_cli.write_all(b"aid6-ok").await.unwrap();
                    vmess_cli.flush().await.unwrap();
                    let mut r = Vec::new();
                    vmess_cli.read_to_end(&mut r).await.unwrap();
                    assert_eq!(&r, b"aid6-ack");
                },
                async {
                    let meta = ConnectionMeta::new("10.66.0.1:41000".parse().unwrap(), "tcp");
                    match inbound.handle_stream(Box::new(srv_io), meta).await.unwrap() {
                        InboundOutcome::Stream { mut stream, meta } => {
                            assert_eq!(meta.user_id, Some(303));
                            let mut b = [0u8; 7];
                            stream.read_exact(&mut b).await.unwrap();
                            assert_eq!(&b, b"aid6-ok");
                            stream.write_all(b"aid6-ack").await.unwrap();
                            stream.shutdown().await.unwrap();
                        }
                        _ => panic!("expected legacy MD5 alterId=6 stream within reduced window"),
                    }
                }
            );
        }

        // 2. Timestamp skew `-60s` (valid under normal `70s`/`120s` window, outside `reduce_memory30s` window) -> MUST be rejected!
        {
            let skewed_wire = header::encode_legacy_md5_request_header(
                &alter6_uuid,
                &cmd_key,
                &req_hdr,
                (now - 60) as u64,
            )
            .unwrap();
            let (mut cli_io, srv_io) = tokio::io::duplex(16 * 1024);
            cli_io.write_all(&skewed_wire).await.unwrap();
            drop(cli_io);

            let meta = ConnectionMeta::new("10.66.0.2:41001".parse().unwrap(), "tcp");
            let outcome = inbound.handle_stream(Box::new(srv_io), meta).await.unwrap();
            assert!(
                matches!(outcome, InboundOutcome::Drained),
                "timestamp skew -60s must be rejected when reduce_memory=true"
            );
        }
    }

    #[tokio::test]
    async fn test_vmess_outbound_xudp_multi_target_datagram_roundtrip() {
        use std::sync::Arc;
        use parking_lot::Mutex;
        use crate::{BoxDatagram, BoxFuture, BoxStream, OutboundConnector};

        struct DuplexLower {
            slot: Mutex<Option<BoxStream>>,
        }

        impl OutboundConnector for DuplexLower {
            fn protocol_name(&self) -> &'static str {
                "duplex-vmess"
            }

            fn connect_stream<'a>(
                &'a self,
                _target: &'a TargetAddr,
                _meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, anyhow::Result<BoxStream>> {
                let s = self.slot.lock().take().expect("single stream");
                Box::pin(async move { Ok(s) })
            }

            fn connect_datagram<'a>(
                &'a self,
                _meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, anyhow::Result<BoxDatagram>> {
                Box::pin(async { anyhow::bail!("unused") })
            }
        }

        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();
        let inbound = VmessInbound::new(
            VmessInboundConfig::default(),
            &[test_user(88, uuid_str)],
        );

        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let lower = Arc::new(DuplexLower {
            slot: Mutex::new(Some(Box::new(c_io))),
        });
        let outbound = VmessOutbound::with_lower(
            VmessOutboundConfig {
                server_addr: TargetAddr::new("127.0.0.1", 10086),
                uuid: uuid_bytes,
                security: VmessSecurity::Aes128Gcm,
                chunk_masking: true,
                global_padding: true,
                authenticated_length: false,
            },
            lower,
        );
        assert!(!outbound.xudp());
        let outbound = outbound.with_xudp(true);
        assert!(outbound.xudp());

        let dst1 = TargetAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        let dst2 = TargetAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)), 5353);
        let dst1_srv = dst1.clone();
        let dst2_srv = dst2.clone();

        let srv_fut = async {
            let meta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 56000),
                "tcp",
            );
            match inbound.handle_stream(Box::new(s_io), meta).await.unwrap() {
                InboundOutcome::MultiplexedSessions { mut sessions } => {
                    match sessions.recv().await.expect("expected VMess XUDP session") {
                        InboundOutcome::Datagram { datagram, meta } => {
                            assert_eq!(meta.user_id, Some(88));
                            let (p1, a1) = datagram.recv_from().await.unwrap();
                            assert_eq!(a1, dst1_srv);
                            assert_eq!(&p1[..], b"vmess-xudp-1");

                            let (p2, a2) = datagram.recv_from().await.unwrap();
                            assert_eq!(a2, dst2_srv);
                            assert_eq!(&p2[..], b"vmess-xudp-2");

                            datagram.send_to(b"vmess-ack-2", &dst2_srv).await.unwrap();
                            datagram.send_to(b"vmess-ack-1", &dst1_srv).await.unwrap();
                        }
                        _ => panic!("expected Datagram from VMess Mux.Cool"),
                    }
                }
                _ => panic!("expected MultiplexedSessions for VmessOutbound with_xudp(true)"),
            }
        };

        let cli_fut = async {
            let meta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 56001),
                "udp",
            );
            let dgram = outbound.connect_datagram(&meta).await.unwrap();
            dgram.send_to(b"vmess-xudp-1", &dst1).await.unwrap();
            dgram.send_to(b"vmess-xudp-2", &dst2).await.unwrap();

            let (r2, from2) = dgram.recv_from().await.unwrap();
            assert_eq!(from2, dst2);
            assert_eq!(&r2[..], b"vmess-ack-2");

            let (r1, from1) = dgram.recv_from().await.unwrap();
            assert_eq!(from1, dst1);
            assert_eq!(&r1[..], b"vmess-ack-1");
        };

        tokio::join!(srv_fut, cli_fut);
    }

    #[tokio::test]
    async fn test_vmess_udp_select_cancel_safety_empty_and_large_16256_packets() {
        use crate::AsyncDatagram;

        assert_eq!(body::VMESS_MAX_CHUNK_PAYLOAD, 16_256);

        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();
        let inbound = VmessInbound::new(
            VmessInboundConfig::default(),
            &[test_user(66, uuid_str)],
        );
        let outbound = VmessOutbound::new(VmessOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 10086),
            uuid: uuid_bytes,
            security: VmessSecurity::Aes128Gcm,
            chunk_masking: true,
            global_padding: true,
            authenticated_length: true,
        });

        let dst = TargetAddr::new("8.8.8.8", 53);
        let pkt_12k: Vec<u8> = (0..12_000).map(|i| ((i * 29 + 3) & 0xFF) as u8).collect();
        let pkt_max: Vec<u8> = (0..16_256).map(|i| ((i * 71 + 11) & 0xFF) as u8).collect();
        let pkt_oversize = vec![0xEEu8; 20_000];

        // 1. E2E session resilience: cancelling `recv_from()` before first response (`client_resp_pending`),
        //    0-byte empty packets, 12 KiB / 16,256B packets, and >16,256B oversized packets drop cleanly without EOF!
        {
            let (c_io, s_io) = tokio::io::duplex(256 * 1024);
            let p12_srv = pkt_12k.clone();
            let pmax_srv = pkt_max.clone();
            let pmax_reply = pkt_max.clone();
            let dst_srv = dst.clone();

            let srv_fut = async {
                let meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 57000),
                    "tcp",
                );
                let InboundOutcome::Datagram { datagram, meta } =
                    inbound.handle_stream(Box::new(s_io), meta).await.unwrap()
                else {
                    panic!("expected VMess Datagram");
                };
                assert_eq!(meta.user_id, Some(66));

                let (g1, a1) = datagram.recv_from().await.unwrap();
                assert_eq!(a1, dst_srv);
                assert_eq!(&g1[..], &p12_srv[..]);

                let (g2, a2) = datagram.recv_from().await.unwrap();
                assert_eq!(a2, dst_srv);
                assert_eq!(&g2[..], &pmax_srv[..]);

                // Server also sends empty + oversized packets (must return Ok(0) without closing stream!)
                assert_eq!(datagram.send_to(b"", &dst_srv).await.unwrap(), 0);
                assert_eq!(datagram.send_to(&vec![0x99; 16_257], &dst_srv).await.unwrap(), 0);

                assert_eq!(
                    datagram.send_to(&pmax_reply, &dst_srv).await.unwrap(),
                    16_256
                );
                assert_eq!(
                    datagram.send_to(b"still-alive-after-16256", &dst_srv).await.unwrap(),
                    23
                );
            };

            let cli_fut = async {
                let dgram = outbound
                    .handshake_datagram(Box::new(c_io), &dst)
                    .await
                    .unwrap();

                // Cancel `recv_from()` multiple times BEFORE server has sent its AEAD response header!
                for _ in 0..3 {
                    tokio::select! {
                        biased;
                        res = dgram.recv_from() => panic!("unexpected early response: {res:?}"),
                        _ = tokio::task::yield_now() => {}
                    }
                }

                // Empty packet & oversized packet must return Ok(0) without sending 0-length EOF chunk!
                assert_eq!(dgram.send_to(b"", &dst).await.unwrap(), 0);
                assert_eq!(dgram.send_to(&pkt_oversize, &dst).await.unwrap(), 0);

                assert_eq!(dgram.send_to(&pkt_12k, &dst).await.unwrap(), 12_000);
                // Cancel `recv_from()` again while second packet is sent!
                tokio::select! {
                    biased;
                    res = dgram.recv_from() => panic!("unexpected early response: {res:?}"),
                    _ = tokio::task::yield_now() => {}
                }
                assert_eq!(dgram.send_to(&pkt_max, &dst).await.unwrap(), 16_256);

                let (r1, ra1) = dgram.recv_from().await.unwrap();
                assert_eq!(ra1, dst);
                assert_eq!(&r1[..], &pkt_max[..]);

                let (r2, ra2) = dgram.recv_from().await.unwrap();
                assert_eq!(ra2, dst);
                assert_eq!(&r2[..], b"still-alive-after-16256");
            };

            tokio::join!(srv_fut, cli_fut);
        }

        // 2. 1-byte drip `tokio::select!` cancellation torture test across AEAD response header + body chunks!
        {
            let req = VmessRequestHeader {
                version: VMESS_VERSION,
                body_iv: [0x51u8; 16],
                body_key: [0x62u8; 16],
                resp_auth_v: 0x73,
                options: OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING,
                security: VmessSecurity::Aes128Gcm,
                command: VmessCommand::Udp,
                target: dst.clone(),
                is_aead: true,
            };
            let (srv_enc_io, mut srv_tap) = tokio::io::duplex(32 * 1024);
            let srv_dgram = VmessUdpDatagram::new_server(srv_enc_io, &req).unwrap();
            srv_dgram.send_to(b"drip-pkt-1", &dst).await.unwrap();
            srv_dgram.send_to(b"drip-pkt-2-longer", &dst).await.unwrap();
            drop(srv_dgram);

            let mut raw_srv_wire = Vec::new();
            srv_tap.read_to_end(&mut raw_srv_wire).await.unwrap();

            let (mut drip_w, drip_r) = tokio::io::duplex(32 * 1024);
            let cli_dgram = VmessUdpDatagram::new_client(drip_r, &req).unwrap();
            let mut got = Vec::new();
            for &byte in &raw_srv_wire {
                tokio::select! {
                    biased;
                    res = cli_dgram.recv_from() => {
                        got.push(res.unwrap());
                    }
                    _ = tokio::task::yield_now() => {}
                }
                drip_w.write_all(&[byte]).await.unwrap();
            }
            while got.len() < 2 {
                got.push(cli_dgram.recv_from().await.unwrap());
            }
            assert_eq!(&got[0].0[..], b"drip-pkt-1");
            assert_eq!(&got[1].0[..], b"drip-pkt-2-longer");
        }
    }
}
