pub mod aes128;
pub mod auth;
pub mod chain;
pub mod inbound;
pub mod outbound;
pub mod stream;

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Result, bail};
use soga_crypto::aead::AeadCipherKind;
use soga_crypto::stream::StreamCipherKind;

pub use self::auth::{SsrAuthData, SsrMacKind, derive_ssr_auth_aes128_key, md5_user_key};
pub use self::chain::AuthChainCodec;
pub use self::chain::padding::{AuthChainVariant, ChainPaddingShaper, XorShift128Plus};
pub use self::inbound::{SsrInbound, SsrInboundConfig, parse_ssr_protocol_param};
pub use self::outbound::{SsrOutbound, SsrOutboundConfig};
pub use self::stream::SsrStream;
use crate::ProxyUser;

/// ShadowsocksR outer cipher ():
/// - `None` (`"none"` / `"plain"`)
/// - `Stream(StreamCipherKind)` (all SSR stream ciphers)
/// - `Aead(AeadCipherKind)` (the 4 classic AEAD ciphers: `aes-128-gcm`, `aes-192-gcm`,
///   `aes-256-gcm`, `chacha20-ietf-poly1305`)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SsrCipher {
    None,
    Stream(StreamCipherKind),
    Aead(AeadCipherKind),
}

impl SsrCipher {
    pub fn from_name(name: &str) -> Result<Self> {
        let trimmed = name.trim();
        if trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("plain") {
            return Ok(Self::None);
        }
        if let Some(sc) = StreamCipherKind::from_name(trimmed) {
            return Ok(if sc.is_none() {
                Self::None
            } else {
                Self::Stream(sc)
            });
        }
        if !AeadCipherKind::is_ss2022_cipher_name(trimmed)
            && let Some(ac) = AeadCipherKind::from_name(trimmed)
        {
            match ac {
                AeadCipherKind::Aes128Gcm
                | AeadCipherKind::Aes192Gcm
                | AeadCipherKind::Aes256Gcm
                | AeadCipherKind::ChaCha20Poly1305 => return Ok(Self::Aead(ac)),
                AeadCipherKind::XChaCha20Poly1305 => {}
            }
        }
        bail!("unsupported ssr cipher: {trimmed}")
    }

    pub fn validate(self) -> Result<()> {
        if matches!(self, Self::Aead(AeadCipherKind::XChaCha20Poly1305)) {
            bail!("unsupported ssr cipher: xchacha20-ietf-poly1305");
        }
        Ok(())
    }

    #[inline]
    pub const fn is_none(self) -> bool {
        matches!(self, Self::None)
    }

    #[inline]
    pub const fn is_aead(self) -> bool {
        matches!(self, Self::Aead(_))
    }

    /// Derived master `node_key` byte length (: 16 bytes when cipher is `none` so
    /// inner `auth_aes128_*` / `auth_chain_*` key derivation still receives a 16-byte `node_key`).
    #[inline]
    pub const fn node_key_len(self) -> usize {
        match self {
            Self::None => 16,
            Self::Stream(sc) => {
                if sc.is_none() {
                    16
                } else {
                    sc.key_len()
                }
            }
            Self::Aead(ac) => ac.key_len(),
        }
    }

    /// Outer wire IV (stream) or random salt (AEAD) byte length.
    #[inline]
    pub const fn wire_iv_or_salt_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Stream(sc) => sc.iv_len(),
            Self::Aead(ac) => ac.salt_len(),
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Stream(sc) => sc.as_str(),
            Self::Aead(ac) => ac.as_str(),
        }
    }
}

impl From<StreamCipherKind> for SsrCipher {
    fn from(kind: StreamCipherKind) -> Self {
        if kind.is_none() {
            Self::None
        } else {
            Self::Stream(kind)
        }
    }
}

impl From<AeadCipherKind> for SsrCipher {
    fn from(kind: AeadCipherKind) -> Self {
        Self::Aead(kind)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SsrProtocol {
    Origin,
    AuthAes128Md5,
    AuthAes128Sha1,
    AuthChainA,
    AuthChainB,
    AuthChainC,
    AuthChainD,
    AuthChainE,
    AuthChainF,
}

impl SsrProtocol {
    pub fn from_name(name: &str) -> Result<Self> {
        let normalized = name
            .trim()
            .trim_end_matches("_compatible")
            .to_ascii_lowercase();
        match normalized.as_str() {
            "" | "origin" => Ok(Self::Origin),
            "auth_aes128_md5" => Ok(Self::AuthAes128Md5),
            "auth_aes128_sha1" => Ok(Self::AuthAes128Sha1),
            "auth_chain_a" => Ok(Self::AuthChainA),
            "auth_chain_b" => Ok(Self::AuthChainB),
            "auth_chain_c" => Ok(Self::AuthChainC),
            "auth_chain_d" => Ok(Self::AuthChainD),
            "auth_chain_e" => Ok(Self::AuthChainE),
            "auth_chain_f" => Ok(Self::AuthChainF),
            other => bail!("unsupported ssr protocol: {other}"),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Origin => "origin",
            Self::AuthAes128Md5 => "auth_aes128_md5",
            Self::AuthAes128Sha1 => "auth_aes128_sha1",
            Self::AuthChainA => "auth_chain_a",
            Self::AuthChainB => "auth_chain_b",
            Self::AuthChainC => "auth_chain_c",
            Self::AuthChainD => "auth_chain_d",
            Self::AuthChainE => "auth_chain_e",
            Self::AuthChainF => "auth_chain_f",
        }
    }

    #[inline]
    pub const fn aes128_mac_kind(self) -> Option<SsrMacKind> {
        match self {
            Self::AuthAes128Md5 => Some(SsrMacKind::Md5),
            Self::AuthAes128Sha1 => Some(SsrMacKind::Sha1),
            _ => None,
        }
    }

    #[inline]
    pub const fn chain_variant(self) -> Option<AuthChainVariant> {
        match self {
            Self::AuthChainA => Some(AuthChainVariant::ChainA),
            Self::AuthChainB => Some(AuthChainVariant::ChainB),
            Self::AuthChainC => Some(AuthChainVariant::ChainC),
            Self::AuthChainD => Some(AuthChainVariant::ChainD),
            Self::AuthChainE => Some(AuthChainVariant::ChainE),
            Self::AuthChainF => Some(AuthChainVariant::ChainF),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SsrUser {
    pub uid: u32,
    pub raw_password: String,
    pub md5_password: [u8; 16],
}

impl SsrUser {
    pub fn new(uid: u32, password: &str) -> Self {
        Self {
            uid,
            raw_password: password.to_string(),
            md5_password: md5_user_key(password),
        }
    }
}

/// Expands an SSR single-port `mu_regex` host template (`%5m`, `%id`, `%suffix`) into a lowercase hostname.
pub fn expand_ssr_mu_host(
    mu_regex: &str,
    mu_suffix: &str,
    uid: u32,
    md5_password: &[u8; 16],
) -> String {
    let md5_5 = format!(
        "{:02x}{:02x}{:x}",
        md5_password[0],
        md5_password[1],
        (md5_password[2] >> 4) & 0x0f
    );
    let id_str = uid.to_string();
    mu_regex
        .replace("%5m", &md5_5)
        .replace("%id", &id_str)
        .replace("%suffix", mu_suffix)
        .trim()
        .to_ascii_lowercase()
}

#[derive(Default)]
pub struct SsrUserSnapshot {
    pub users: Vec<Arc<SsrUser>>,
    pub by_uid: HashMap<u32, Arc<SsrUser>>,
    pub obfs_host_to_uid: HashMap<String, u32>,
}

impl SsrUserSnapshot {
    pub fn from_users(list: &[ProxyUser], prev: Option<&Self>) -> Self {
        Self::from_users_with_mu(list, false, "", "", prev)
    }

    pub fn from_users_with_mu(
        list: &[ProxyUser],
        single_port_mode: bool,
        mu_suffix: &str,
        mu_regex: &str,
        prev: Option<&Self>,
    ) -> Self {
        let mut users = Vec::with_capacity(list.len());
        let mut by_uid = HashMap::with_capacity(list.len());
        let mut obfs_host_to_uid = if single_port_mode {
            HashMap::with_capacity(list.len())
        } else {
            HashMap::new()
        };

        for u in list {
            let secret = u.credential.as_secret_str();
            let entry = if let Some(p) = prev
                && let Some(existing) = p.by_uid.get(&u.id)
                && existing.raw_password == secret
            {
                Arc::clone(existing)
            } else {
                Arc::new(SsrUser::new(u.id, secret))
            };
            if single_port_mode {
                let host = expand_ssr_mu_host(mu_regex, mu_suffix, u.id, &entry.md5_password);
                if !host.is_empty() {
                    obfs_host_to_uid.insert(host, u.id);
                }
            }
            by_uid.insert(u.id, Arc::clone(&entry));
            users.push(entry);
        }

        Self {
            users,
            by_uid,
            obfs_host_to_uid,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    use soga_crypto::stream::StreamCipherKind;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    use super::*;
    use crate::chain::InboundChain;
    use crate::transport::tunnel::TunnelDatagram;
    use crate::{
        AsyncDatagram, ConnectionMeta, InboundOutcome, InboundProtocolHandler, PanelCredential,
        ProxyUser, TargetAddr,
    };

    fn ssr_user(uid: u32, password: &str) -> ProxyUser {
        ProxyUser {
            id: uid,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password(password.to_string()),
        }
    }

    #[test]
    fn test_ssr_rejects_verify_deflate_and_inbound_origin() {
        for removed in ["verify_deflate", "verify_deflate_compatible"] {
            let err = SsrProtocol::from_name(removed)
                .expect_err("verify_deflate must not be supported");
            assert!(
                err.to_string().contains("unsupported ssr protocol"),
                "unexpected error for {removed}: {err}"
            );
        }

        // `SsrProtocol::Origin` remains parseable and usable by single-user `SsrOutbound`...
        assert_eq!(SsrProtocol::from_name("origin").unwrap(), SsrProtocol::Origin);
        let origin_out = SsrOutbound::new(SsrOutboundConfig::new(
            TargetAddr::new("127.0.0.1", 8389),
            StreamCipherKind::Aes128Ctr,
            "single-user-pass",
            SsrProtocol::Origin,
            0,
            "",
        ));
        let origin_dst = TargetAddr::new("1.1.1.1", 53);
        let origin_wire = origin_out.encode_udp_packet(&origin_dst, b"origin-udp").unwrap();
        let (dec_dst, dec_body) = origin_out.decode_udp_packet(&origin_wire).unwrap();
        assert_eq!(dec_dst, origin_dst);
        assert_eq!(&dec_body[..], b"origin-udp");

        // ...but `SsrInbound::new` MUST reject `Origin` because multi-user UID identification is impossible!
        let users = vec![ssr_user(101, "user-101-pass")];
        let err = match SsrInbound::new(
            SsrInboundConfig::new(
                StreamCipherKind::Aes128Ctr,
                "node-master-mukey",
                SsrProtocol::Origin,
            ),
            &users,
        ) {
            Ok(_) => panic!("SsrInbound::new must reject SsrProtocol::Origin"),
            Err(e) => e,
        };
        assert!(
            err.to_string()
                .contains("ssr protocol origin can not identify users"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn test_ssr_all_8_auth_protocols_multi_user_tcp_and_udp_roundtrip() {
        let users = vec![
            ssr_user(101, "user-101-pass"),
            ssr_user(202, "user-202-secret"),
            ssr_user(303, "user-303-key"),
        ];

        let test_cases = [
            (SsrProtocol::AuthAes128Md5, StreamCipherKind::Aes128Cfb),
            (SsrProtocol::AuthAes128Sha1, StreamCipherKind::ChaCha20Ietf),
            (SsrProtocol::AuthChainA, StreamCipherKind::None),
            (SsrProtocol::AuthChainB, StreamCipherKind::None),
            (SsrProtocol::AuthChainC, StreamCipherKind::Aes128Ctr),
            (SsrProtocol::AuthChainD, StreamCipherKind::None),
            (SsrProtocol::AuthChainE, StreamCipherKind::None),
            (SsrProtocol::AuthChainF, StreamCipherKind::Aes128Ctr),
        ];

        for (proto, cipher) in test_cases {
            let inbound = SsrInbound::new(
                SsrInboundConfig::new(cipher, "node-master-mukey", proto),
                &users,
            )
            .unwrap();
            let outbound = SsrOutbound::new(SsrOutboundConfig::new(
                TargetAddr::new("127.0.0.1", 8389),
                cipher,
                "node-master-mukey",
                proto,
                202,
                "user-202-secret",
            ));

            // 1. Multi-chunk TCP round-trip over `tokio::io::duplex`
            let (client_io, server_io) = tokio::io::duplex(128 * 1024);
            let target = TargetAddr::new("example.com", 443);
            let large_req: Vec<u8> = (0..12_345usize)
                .map(|i| ((i * 73 + (proto as usize)) & 0xFF) as u8)
                .collect();
            let large_req_srv = large_req.clone();

            let srv = async {
                let meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)), 51000),
                    "tcp",
                );
                match inbound.handle_stream(Box::new(server_io), meta).await.unwrap() {
                    InboundOutcome::Stream { mut stream, meta } => {
                        assert_eq!(
                            meta.user_id,
                            Some(202),
                            "protocol {} UID mismatch",
                            proto.as_str()
                        );
                        assert_eq!(meta.target.as_ref(), Some(&target));
                        let mut got = vec![0u8; large_req_srv.len()];
                        stream.read_exact(&mut got).await.unwrap();
                        assert_eq!(got, large_req_srv);

                        stream.write_all(b"ssr-server-downlink-1").await.unwrap();
                        stream.write_all(b"-and-downlink-2").await.unwrap();
                        stream.shutdown().await.unwrap();
                    }
                    _ => panic!("expected SSR Stream outcome for {}", proto.as_str()),
                }
            };

            let cli = async {
                let mut s = outbound
                    .handshake_stream(Box::new(client_io), &target)
                    .await
                    .unwrap();
                s.write_all(&large_req).await.unwrap();
                s.flush().await.unwrap();
                let mut resp = Vec::new();
                s.read_to_end(&mut resp).await.unwrap();
                assert_eq!(&resp, b"ssr-server-downlink-1-and-downlink-2");
            };

            tokio::join!(srv, cli);

            // 2. Single-port multi-user UDP round-trip
            let udp_dst = TargetAddr::new("8.8.4.4", 53);
            let wire_req = outbound
                .encode_udp_packet(&udp_dst, b"ssr-udp-payload")
                .unwrap();
            let (uid, got_dst, got_data) = inbound.decrypt_udp_packet(&wire_req).unwrap();
            assert_eq!(uid, 202);
            assert_eq!(got_dst, udp_dst);
            assert_eq!(&got_data[..], b"ssr-udp-payload");

            let wire_resp = inbound
                .encrypt_udp_packet(uid, &udp_dst, b"ssr-udp-response")
                .unwrap();
            let (c_dst, c_data) = outbound.decode_udp_packet(&wire_resp).unwrap();
            assert_eq!(c_dst, udp_dst);
            assert_eq!(&c_data[..], b"ssr-udp-response");
        }
    }

    #[tokio::test]
    async fn test_ssr_accept_tunnel_datagram_auth_and_cross_user_rejection() {
        let users = vec![
            ssr_user(202, "user-202-secret"),
            ssr_user(303, "user-303-key"),
        ];
        let inbound = SsrInbound::new(
            SsrInboundConfig::new(
                StreamCipherKind::Aes128Ctr,
                "node-master-mukey",
                SsrProtocol::AuthChainB,
            ),
            &users,
        )
        .unwrap();

        let out_202 = SsrOutbound::new(SsrOutboundConfig::new(
            TargetAddr::new("127.0.0.1", 8389),
            StreamCipherKind::Aes128Ctr,
            "node-master-mukey",
            SsrProtocol::AuthChainB,
            202,
            "user-202-secret",
        ));
        let out_303 = SsrOutbound::new(SsrOutboundConfig::new(
            TargetAddr::new("127.0.0.1", 8389),
            StreamCipherKind::Aes128Ctr,
            "node-master-mukey",
            SsrProtocol::AuthChainB,
            303,
            "user-303-key",
        ));

        let (cli_stream, srv_stream) = tokio::io::duplex(64 * 1024);
        let cli_tunnel = TunnelDatagram::new(Box::new(cli_stream));
        let srv_tunnel = TunnelDatagram::new(Box::new(srv_stream));

        let outer_target = TargetAddr::new("127.0.0.1", 8389);
        let dst1 = TargetAddr::new("1.1.1.1", 53);
        let dst2 = TargetAddr::new("9.9.9.9", 53);

        let cli_task = async {
            let p1 = out_202.encode_udp_packet(&dst1, b"ssr-tunnel-1").unwrap();
            cli_tunnel.send_to(&p1, &outer_target).await.unwrap();

            let (resp_wire, _) = cli_tunnel.recv_from().await.unwrap();
            let (r_addr, r_plain) = out_202.decode_udp_packet(&resp_wire).unwrap();
            assert_eq!(r_addr, dst1);
            assert_eq!(&r_plain[..], b"ssr-tunnel-ack");

            let p2 = out_202.encode_udp_packet(&dst2, b"ssr-tunnel-2").unwrap();
            cli_tunnel.send_to(&p2, &outer_target).await.unwrap();

            let p_other = out_303.encode_udp_packet(&dst1, b"cross-user-303").unwrap();
            cli_tunnel.send_to(&p_other, &outer_target).await.unwrap();
        };

        let srv_task = async {
            let meta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)), 52000),
                "tcp",
            );
            let outcome = inbound
                .accept_tunnel_datagram(Box::new(srv_tunnel), meta)
                .await
                .unwrap();
            let InboundOutcome::Datagram { datagram, meta } = outcome else {
                panic!("expected InboundOutcome::Datagram");
            };
            assert_eq!(meta.user_id, Some(202));
            assert_eq!(meta.network, "udp");
            assert_eq!(meta.target.as_ref(), Some(&dst1));

            let (plain1, target1) = datagram.recv_from().await.unwrap();
            assert_eq!(target1, dst1);
            assert_eq!(&plain1[..], b"ssr-tunnel-1");

            let sent = datagram.send_to(b"ssr-tunnel-ack", &dst1).await.unwrap();
            assert_eq!(sent, b"ssr-tunnel-ack".len());

            let (plain2, target2) = datagram.recv_from().await.unwrap();
            assert_eq!(target2, dst2);
            assert_eq!(&plain2[..], b"ssr-tunnel-2");

            let err = datagram
                .recv_from()
                .await
                .expect_err("cross-user SSR datagram must fail");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(err.to_string(), "ssr datagram from another user");
        };

        tokio::join!(cli_task, srv_task);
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
    async fn test_ssr_deferred_first_packet_coalescing_and_chain_drain_on_auth_failure() {
        let users = vec![ssr_user(202, "user-202-secret")];
        for proto in [SsrProtocol::AuthAes128Sha1, SsrProtocol::AuthChainA] {
            let inbound = Arc::new(
                SsrInbound::new(
                    SsrInboundConfig::new(StreamCipherKind::Aes128Ctr, "node-master-mukey", proto),
                    &users,
                )
                .unwrap(),
            );
            let chain = InboundChain::new(
                Vec::new(),
                Arc::clone(&inbound) as Arc<dyn InboundProtocolHandler>,
            );

            // 1. Valid client: `DeferredWriteStream` coalesces IV + SSR handshake + TargetAddr + first payload into 1 syscall!
            let good_out = SsrOutbound::new(SsrOutboundConfig::new(
                TargetAddr::new("127.0.0.1", 8389),
                StreamCipherKind::Aes128Ctr,
                "node-master-mukey",
                proto,
                202,
                "user-202-secret",
            ));
            let (cli_raw, srv_raw) = tokio::io::duplex(32 * 1024);
            let writes = Arc::new(AtomicUsize::new(0));
            let counted = WriteCountingTransport {
                inner: cli_raw,
                writes: Arc::clone(&writes),
            };
            let dst = TargetAddr::new("ssr-deferred.example", 443);

            let srv = async {
                let meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)), 54000),
                    "tcp",
                );
                match chain.accept(Box::new(srv_raw), meta).await.unwrap() {
                    InboundOutcome::Stream { mut stream, meta } => {
                        assert_eq!(meta.user_id, Some(202));
                        assert_eq!(meta.target.as_ref(), Some(&dst));
                        let mut buf = [0u8; 16];
                        stream.read_exact(&mut buf).await.unwrap();
                        assert_eq!(&buf, b"coalesced-ssr-hi");
                        stream.write_all(b"ssr-ok").await.unwrap();
                        stream.shutdown().await.unwrap();
                    }
                    _ => panic!("expected SSR Stream outcome"),
                }
            };
            let cli = async {
                let mut s = good_out
                    .handshake_stream(Box::new(counted), &dst)
                    .await
                    .unwrap();
                assert_eq!(writes.load(Ordering::SeqCst), 0);
                s.write_all(b"coalesced-ssr-hi").await.unwrap();
                s.flush().await.unwrap();
                assert_eq!(
                    writes.load(Ordering::SeqCst),
                    1,
                    "SSR {} DeferredWriteStream must coalesce IV+header+addr+payload into 1 write",
                    proto.as_str()
                );
                let mut resp = Vec::new();
                s.read_to_end(&mut resp).await.unwrap();
                assert_eq!(&resp, b"ssr-ok");
            };
            tokio::join!(srv, cli);

            // 2. Wrong password client: `SsrInbound` returns `AuthFailedWithStream` and `InboundChain` drains via `DrainStream`!
            let bad_out = SsrOutbound::new(SsrOutboundConfig::new(
                TargetAddr::new("127.0.0.1", 8389),
                StreamCipherKind::Aes128Ctr,
                "node-master-mukey",
                proto,
                202,
                "wrong-password-attacker",
            ));
            let (bad_cli, bad_srv) = tokio::io::duplex(16 * 1024);
            let (outcome, ()) = tokio::join!(
                async {
                    let meta = ConnectionMeta::new(
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2)), 54001),
                        "tcp",
                    );
                    chain.accept(Box::new(bad_srv), meta).await.unwrap()
                },
                async {
                    let mut s = bad_out
                        .handshake_stream(Box::new(bad_cli), &dst)
                        .await
                        .unwrap();
                    s.write_all(b"probing-payload").await.unwrap();
                    s.shutdown().await.unwrap();
                }
            );
            assert!(matches!(outcome, InboundOutcome::Drained));
        }
    }

    #[tokio::test]
    async fn test_ssr_single_port_mu_regex_origin_and_cid_limit_and_lower_udp_and_lazy_iv() {
        use bytes::Bytes;
        use crate::{BoxDatagram, BoxFuture, BoxStream, OutboundConnector};

        let users = vec![
            ssr_user(101, "alpha-secret-101"),
            ssr_user(202, "bravo-secret-202"),
        ];

        // 1. [A3]: `SsrProtocol::Origin` with `single_port_mode = true` MUST succeed and match `meta.obfs_host`!
        let origin_cfg = SsrInboundConfig::new(
            StreamCipherKind::Aes128Ctr,
            "node-single-port-key",
            SsrProtocol::Origin,
        )
        .with_single_port_mu(true, "microsoft.com", "%5m%id.%suffix");
        let origin_inbound = Arc::new(SsrInbound::new(origin_cfg, &users).unwrap());
        let origin_chain = InboundChain::new(
            Vec::new(),
            Arc::clone(&origin_inbound) as Arc<dyn InboundProtocolHandler>,
        );

        let u202_md5 = md5_user_key("bravo-secret-202");
        let expected_u202_host =
            expand_ssr_mu_host("%5m%id.%suffix", "microsoft.com", 202, &u202_md5);
        assert!(expected_u202_host.ends_with("202.microsoft.com"));
        assert_eq!(expected_u202_host.len(), 5 + 3 + ".microsoft.com".len());

        let origin_client = SsrOutbound::new(SsrOutboundConfig::new(
            TargetAddr::new("127.0.0.1", 8389),
            StreamCipherKind::Aes128Ctr,
            "node-single-port-key",
            SsrProtocol::Origin,
            0,
            "",
        ));

        let (cli_io, srv_io) = tokio::io::duplex(32 * 1024);
        let dst = TargetAddr::new("mu-origin.example", 443);
        let obfs_header_with_port = format!("  {}:443 ", expected_u202_host.to_ascii_uppercase());

        let srv_fut = async {
            let mut meta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 2)), 51111),
                "tcp",
            );
            meta.obfs_host = Some(obfs_header_with_port);
            match origin_chain.accept(Box::new(srv_io), meta).await.unwrap() {
                InboundOutcome::Stream { mut stream, meta } => {
                    assert_eq!(meta.user_id, Some(202));
                    assert_eq!(meta.ssr_client_id, None);
                    assert_eq!(meta.target.as_ref(), Some(&dst));
                    let mut req = [0u8; 12];
                    stream.read_exact(&mut req).await.unwrap();
                    assert_eq!(&req, b"origin-mu-hi");
                    stream.write_all(b"origin-mu-ok").await.unwrap();
                    stream.shutdown().await.unwrap();
                }
                _ => panic!("expected Origin single-port MU stream"),
            }
        };
        let cli_fut = async {
            let mut s = origin_client
                .handshake_stream(Box::new(cli_io), &dst)
                .await
                .unwrap();
            s.write_all(b"origin-mu-hi").await.unwrap();
            s.flush().await.unwrap();
            let mut r = Vec::new();
            s.read_to_end(&mut r).await.unwrap();
            assert_eq!(&r, b"origin-mu-ok");
        };
        tokio::join!(srv_fut, cli_fut);

        // Unmatched `obfs_host` on `Origin` MUST fail authentication and be drained!
        let (bad_cli, bad_srv) = tokio::io::duplex(16 * 1024);
        let (bad_out, ()) = tokio::join!(
            async {
                let mut meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 3)), 51112),
                    "tcp",
                );
                meta.obfs_host = Some("deadbeef999.microsoft.com".to_string());
                origin_chain.accept(Box::new(bad_srv), meta).await.unwrap()
            },
            async {
                let mut s = origin_client
                    .handshake_stream(Box::new(bad_cli), &dst)
                    .await
                    .unwrap();
                s.write_all(b"blocked").await.unwrap();
                s.shutdown().await.unwrap();
            }
        );
        assert!(matches!(bad_out, InboundOutcome::Drained));

        // Hot-reload `update_users` adds user 404 into `obfs_host_to_uid`!
        let mut updated_users = users.clone();
        updated_users.push(ssr_user(404, "delta-pass-404"));
        origin_inbound.update_users(&updated_users);
        let u404_host = expand_ssr_mu_host(
            "%5m%id.%suffix",
            "microsoft.com",
            404,
            &md5_user_key("delta-pass-404"),
        );
        let (c404, s404) = tokio::io::duplex(16 * 1024);
        tokio::join!(
            async {
                let mut meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 4)), 51113),
                    "tcp",
                );
                meta.obfs_host = Some(u404_host);
                match origin_inbound.handle_stream(Box::new(s404), meta).await.unwrap() {
                    InboundOutcome::Stream { mut stream, meta } => {
                        assert_eq!(meta.user_id, Some(404));
                        let mut b = [0u8; 3];
                        stream.read_exact(&mut b).await.unwrap();
                        assert_eq!(&b, b"404");
                        stream.shutdown().await.unwrap();
                    }
                    _ => panic!("expected hot-reloaded user 404 stream"),
                }
            },
            async {
                let mut s = origin_client
                    .handshake_stream(Box::new(c404), &dst)
                    .await
                    .unwrap();
                s.write_all(b"404").await.unwrap();
                s.shutdown().await.unwrap();
            }
        );

        // 2. [A4] & [P2-1]: `ssr_cid_limit` extracts 32-bit `client_id` across `auth_aes128_md5/sha1` and `auth_chain_a/b`,
        // AND `SsrStream::poll_read` NEVER flushes a bare 16-byte IV before first write!
        for proto in [
            SsrProtocol::AuthAes128Md5,
            SsrProtocol::AuthAes128Sha1,
            SsrProtocol::AuthChainA,
            SsrProtocol::AuthChainB,
        ] {
            for cid_enabled in [true, false] {
                let in_cfg = SsrInboundConfig::new(
                    StreamCipherKind::Aes128Ctr,
                    "node-master-mukey",
                    proto,
                )
                .with_cid_limit(cid_enabled);
                let inbound = SsrInbound::new(in_cfg, &users).unwrap();
                let outbound = SsrOutbound::new(SsrOutboundConfig::new(
                    TargetAddr::new("127.0.0.1", 8389),
                    StreamCipherKind::Aes128Ctr,
                    "node-master-mukey",
                    proto,
                    101,
                    "alpha-secret-101",
                ));
                let expected_cid = if cid_enabled {
                    Some(outbound.client_id())
                } else {
                    None
                };

                let (cli_raw, srv_raw) = tokio::io::duplex(32 * 1024);
                let cli_writes = Arc::new(AtomicUsize::new(0));
                let counted_cli = WriteCountingTransport {
                    inner: cli_raw,
                    writes: Arc::clone(&cli_writes),
                };

                let mut client_stream = outbound
                    .handshake_stream(Box::new(counted_cli), &dst)
                    .await
                    .unwrap();

                // Poll `poll_read` on tick 0 BEFORE any write: must NOT flush bare 16-byte IV!
                std::future::poll_fn(|cx| {
                    let mut tmp = [0u8; 8];
                    let mut rb = ReadBuf::new(&mut tmp);
                    assert!(matches!(
                        Pin::new(&mut client_stream).poll_read(cx, &mut rb),
                        Poll::Pending
                    ));
                    Poll::Ready(())
                })
                .await;
                assert_eq!(
                    cli_writes.load(Ordering::SeqCst),
                    0,
                    "SsrStream::poll_read ({}) must NOT flush bare IV before first write",
                    proto.as_str()
                );

                tokio::join!(
                    async {
                        let meta = ConnectionMeta::new(
                            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51200),
                            "tcp",
                        );
                        match inbound.handle_stream(Box::new(srv_raw), meta).await.unwrap() {
                            InboundOutcome::Stream { mut stream, meta } => {
                                assert_eq!(meta.user_id, Some(101));
                                assert_eq!(meta.ssr_client_id, expected_cid);
                                let mut b = [0u8; 7];
                                stream.read_exact(&mut b).await.unwrap();
                                assert_eq!(&b, b"cid-req");
                                stream.write_all(b"cid-ack").await.unwrap();
                                stream.shutdown().await.unwrap();
                            }
                            _ => panic!("expected SSR stream"),
                        }
                    },
                    async {
                        client_stream.write_all(b"cid-req").await.unwrap();
                        client_stream.flush().await.unwrap();
                        assert_eq!(cli_writes.load(Ordering::SeqCst), 1);
                        let mut r = Vec::new();
                        client_stream.read_to_end(&mut r).await.unwrap();
                        assert_eq!(&r, b"cid-ack");
                    }
                );
            }
        }

        // 3. [P1-12]: `SsrOutbound::with_lower(...).connect_datagram` delegates through `lower`!
        struct MockSsrLowerDatagram {
            inbound: Arc<SsrInbound>,
            server_addr: TargetAddr,
            replies: tokio::sync::Mutex<Vec<Bytes>>,
        }

        impl AsyncDatagram for MockSsrLowerDatagram {
            fn send_to<'a>(
                &'a self,
                payload: &'a [u8],
                target: &'a TargetAddr,
            ) -> BoxFuture<'a, io::Result<usize>> {
                Box::pin(async move {
                    assert_eq!(target, &self.server_addr);
                    let (uid, inner_dst, plain) = self
                        .inbound
                        .decrypt_udp_packet(payload)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    let resp = self
                        .inbound
                        .encrypt_udp_packet(uid, &inner_dst, &plain)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    self.replies.lock().await.push(resp);
                    Ok(payload.len())
                })
            }

            fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
                Box::pin(async move {
                    let pkt = self.replies.lock().await.pop().unwrap();
                    Ok((pkt, self.server_addr.clone()))
                })
            }
        }

        struct MockSsrLower {
            inbound: Arc<SsrInbound>,
            server_addr: TargetAddr,
            calls: AtomicUsize,
        }

        impl OutboundConnector for MockSsrLower {
            fn protocol_name(&self) -> &'static str {
                "mock-ssr-lower"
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
                _meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, Result<BoxDatagram>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let inbound = Arc::clone(&self.inbound);
                let server_addr = self.server_addr.clone();
                Box::pin(async move {
                    Ok(Box::new(MockSsrLowerDatagram {
                        inbound,
                        server_addr,
                        replies: tokio::sync::Mutex::new(Vec::new()),
                    }) as BoxDatagram)
                })
            }
        }

        let udp_in = Arc::new(
            SsrInbound::new(
                SsrInboundConfig::new(
                    StreamCipherKind::Aes128Ctr,
                    "node-master-mukey",
                    SsrProtocol::AuthChainA,
                ),
                &users,
            )
            .unwrap(),
        );
        let srv_addr = TargetAddr::new("ssr-udp-node.internal", 8389);
        let lower = Arc::new(MockSsrLower {
            inbound: udp_in,
            server_addr: srv_addr.clone(),
            calls: AtomicUsize::new(0),
        });
        let ssr_out_lower = SsrOutbound::with_lower(
            SsrOutboundConfig::new(
                srv_addr,
                StreamCipherKind::Aes128Ctr,
                "node-master-mukey",
                SsrProtocol::AuthChainA,
                202,
                "bravo-secret-202",
            ),
            lower.clone(),
        );
        let meta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51300),
            "udp",
        );
        let dgram = ssr_out_lower.connect_datagram(&meta).await.unwrap();
        assert_eq!(lower.calls.load(Ordering::SeqCst), 1);
        let udp_dst = TargetAddr::new("1.1.1.1", 53);
        dgram.send_to(b"ssr-lower-echo", &udp_dst).await.unwrap();
        let (echo_data, echo_addr) = dgram.recv_from().await.unwrap();
        assert_eq!(echo_addr, udp_dst);
        assert_eq!(&echo_data[..], b"ssr-lower-echo");
    }

    #[tokio::test]
    async fn test_ssr_aead_all_4_ciphers_tcp_udp_replay_and_origin_single_port_udp() {
        use soga_crypto::aead::AeadCipherKind;

        // 1. Exact 4 SSR AEAD ciphers accepted (), non-SSR AEADs rejected!
        for valid_name in [
            "aes-128-gcm",
            "aes-192-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
        ] {
            assert!(
                matches!(SsrCipher::from_name(valid_name), Ok(SsrCipher::Aead(_))),
                "expected SsrCipher::Aead for {valid_name}"
            );
        }
        assert!(SsrCipher::from_name("xchacha20-ietf-poly1305").is_err());
        assert!(SsrCipher::from_name("2022-blake3-aes-128-gcm").is_err());

        let users = vec![
            ssr_user(101, "aead-user-101-pass"),
            ssr_user(202, "aead-user-202-pass"),
        ];

        let aead_cases = [
            (AeadCipherKind::Aes128Gcm, SsrProtocol::AuthAes128Md5),
            (AeadCipherKind::Aes192Gcm, SsrProtocol::AuthAes128Sha1),
            (AeadCipherKind::Aes256Gcm, SsrProtocol::AuthChainA),
            (AeadCipherKind::ChaCha20Poly1305, SsrProtocol::AuthChainF),
        ];

        // > 40 KiB payload crossing multiple `0x3FFF` (16,383B) SSR AEAD frames in both directions!
        let large_c2s: Vec<u8> = (0..40_960usize)
            .map(|i| ((i * 53 + 17) & 0xFF) as u8)
            .collect();
        let large_s2c: Vec<u8> = (0..38_000usize)
            .map(|i| ((i * 97 + 211) & 0xFF) as u8)
            .collect();

        for (aead_kind, proto) in aead_cases {
            let cipher = SsrCipher::Aead(aead_kind);
            let inbound = Arc::new(
                SsrInbound::new(
                    SsrInboundConfig::new(cipher, "ssr-aead-node-mukey", proto),
                    &users,
                )
                .unwrap(),
            );
            let outbound = SsrOutbound::new(SsrOutboundConfig::new(
                TargetAddr::new("127.0.0.1", 8389),
                cipher,
                "ssr-aead-node-mukey",
                proto,
                202,
                "aead-user-202-pass",
            ));

            // Multi-frame TCP round-trip + 1-write `DeferredWriteStream` coalescing check!
            let (cli_raw, srv_raw) = tokio::io::duplex(256 * 1024);
            let writes = Arc::new(AtomicUsize::new(0));
            let counted_cli = WriteCountingTransport {
                inner: cli_raw,
                writes: Arc::clone(&writes),
            };
            let dst = TargetAddr::new("aead.ssr.example", 443);
            let dst_srv = dst.clone();
            let c2s_expected = large_c2s.clone();
            let s2c_expected = large_s2c.clone();
            let s2c_send = large_s2c.clone();
            let in_c = Arc::clone(&inbound);

            let srv_fut = async move {
                let meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1)), 52000),
                    "tcp",
                );
                match in_c.handle_stream(Box::new(srv_raw), meta).await.unwrap() {
                    InboundOutcome::Stream { mut stream, meta } => {
                        assert_eq!(meta.user_id, Some(202));
                        assert_eq!(meta.target.as_ref(), Some(&dst_srv));
                        let mut got = vec![0u8; c2s_expected.len()];
                        stream.read_exact(&mut got).await.unwrap();
                        assert_eq!(got, c2s_expected);

                        stream.write_all(&s2c_send).await.unwrap();
                        stream.shutdown().await.unwrap();
                    }
                    _ => panic!("expected SSR AEAD Stream for {:?}", aead_kind),
                }
            };
            let cli_fut = async {
                let mut s = outbound
                    .handshake_stream(Box::new(counted_cli), &dst)
                    .await
                    .unwrap();
                assert_eq!(writes.load(Ordering::SeqCst), 0);
                // First small write flushes salt + AEAD frame(SSR auth header + TargetAddr + "hi") in 1 syscall!
                s.write_all(&large_c2s[..64]).await.unwrap();
                s.flush().await.unwrap();
                assert_eq!(
                    writes.load(Ordering::SeqCst),
                    1,
                    "SSR AEAD {:?} + {} must coalesce salt + first AEAD frame into 1 write",
                    aead_kind,
                    proto.as_str()
                );
                s.write_all(&large_c2s[64..]).await.unwrap();
                s.flush().await.unwrap();

                let mut resp = Vec::new();
                s.read_to_end(&mut resp).await.unwrap();
                assert_eq!(resp, s2c_expected);
            };
            tokio::join!(srv_fut, cli_fut);

            // Multi-user AEAD UDP round-trip!
            let udp_dst = TargetAddr::new("1.0.0.1", 53);
            let udp_req = outbound
                .encode_udp_packet(&udp_dst, b"ssr-aead-udp-ping")
                .unwrap();
            let (uid, got_dst, got_body) = inbound.decrypt_udp_packet(&udp_req).unwrap();
            assert_eq!(uid, 202);
            assert_eq!(got_dst, udp_dst);
            assert_eq!(&got_body[..], b"ssr-aead-udp-ping");

            let udp_resp = inbound
                .encrypt_udp_packet(uid, &udp_dst, b"ssr-aead-udp-pong")
                .unwrap();
            let (dec_dst, dec_body) = outbound.decode_udp_packet(&udp_resp).unwrap();
            assert_eq!(dec_dst, udp_dst);
            assert_eq!(&dec_body[..], b"ssr-aead-udp-pong");
        }

        {
            let inbound = SsrInbound::new(
                SsrInboundConfig::new(
                    AeadCipherKind::Aes128Gcm,
                    "replay-test-mukey",
                    SsrProtocol::AuthChainA,
                ),
                &users,
            )
            .unwrap();
            let outbound = SsrOutbound::new(SsrOutboundConfig::new(
                TargetAddr::new("127.0.0.1", 8389),
                AeadCipherKind::Aes128Gcm,
                "replay-test-mukey",
                SsrProtocol::AuthChainA,
                101,
                "aead-user-101-pass",
            ));

            // Capture a genuine client wire flight.
            let (cli_cap, mut wire_tap) = tokio::io::duplex(16 * 1024);
            let dst = TargetAddr::new("replay.example", 443);
            let mut cli_s = outbound
                .handshake_stream(Box::new(cli_cap), &dst)
                .await
                .unwrap();
            cli_s.write_all(b"hello-1").await.unwrap();
            cli_s.shutdown().await.unwrap();
            drop(cli_s);
            let mut captured_wire = Vec::new();
            wire_tap.read_to_end(&mut captured_wire).await.unwrap();

            // First connection with `captured_wire` succeeds and records the AEAD salt.
            {
                let (mut replay_cli, replay_srv) = tokio::io::duplex(16 * 1024);
                replay_cli.write_all(&captured_wire).await.unwrap();
                drop(replay_cli);
                let meta = ConnectionMeta::new("10.88.0.1:41000".parse().unwrap(), "tcp");
                match inbound.handle_stream(Box::new(replay_srv), meta).await.unwrap() {
                    InboundOutcome::Stream { mut stream, meta } => {
                        assert_eq!(meta.user_id, Some(101));
                        let mut p = [0u8; 7];
                        stream.read_exact(&mut p).await.unwrap();
                        assert_eq!(&p, b"hello-1");
                    }
                    _ => panic!("first AEAD flight must authenticate"),
                }
            }

            // Replaying the exact same `captured_wire` MUST fail with `"ssr aead salt replayed"`!
            {
                let (mut replay_cli, replay_srv) = tokio::io::duplex(16 * 1024);
                replay_cli.write_all(&captured_wire).await.unwrap();
                drop(replay_cli);
                let meta = ConnectionMeta::new("10.88.0.1:41001".parse().unwrap(), "tcp");
                let Err(err) = inbound.handle_stream(Box::new(replay_srv), meta).await else {
                    panic!("replayed SSR AEAD salt must be rejected");
                };
                assert!(
                    err.to_string().contains("ssr aead salt replayed"),
                    "unexpected replay error: {err}"
                );
            }
        }

        // 3. `SsrProtocol::Origin` single-port (`ss_obfs_udp=true`) UDP over both Stream & AEAD ciphers:
        // decrypts with `node_key`, returns `user_id = None` (and `0` in legacy tuple), and sets `meta.skip_traffic_accounting = true`!
        for origin_cipher in [
            SsrCipher::Stream(StreamCipherKind::Aes128Ctr),
            SsrCipher::Aead(AeadCipherKind::Aes256Gcm),
        ] {
            let origin_in = SsrInbound::new(
                SsrInboundConfig::new(origin_cipher, "origin-single-port-key", SsrProtocol::Origin)
                    .with_single_port_mu(true, "cdn.example.com", "%5m%id.%suffix"),
                &users,
            )
            .unwrap();
            let origin_out = SsrOutbound::new(SsrOutboundConfig::new(
                TargetAddr::new("127.0.0.1", 8389),
                origin_cipher,
                "origin-single-port-key",
                SsrProtocol::Origin,
                0,
                "",
            ));

            let udp_dst = TargetAddr::new("9.9.9.9", 53);
            let wire = origin_out
                .encode_udp_packet(&udp_dst, b"origin-single-port-udp")
                .unwrap();

            let (opt_uid, dec_dst, dec_body) = origin_in.decrypt_udp_packet_opt(&wire).unwrap();
            assert_eq!(opt_uid, None);
            assert_eq!(dec_dst, udp_dst);
            assert_eq!(&dec_body[..], b"origin-single-port-udp");

            let (compat_uid, _, _) = origin_in.decrypt_udp_packet(&wire).unwrap();
            assert_eq!(compat_uid, 0);

            let resp_wire = origin_in
                .encrypt_udp_packet(0, &udp_dst, b"origin-udp-reply")
                .unwrap();
            let (r_dst, r_body) = origin_out.decode_udp_packet(&resp_wire).unwrap();
            assert_eq!(r_dst, udp_dst);
            assert_eq!(&r_body[..], b"origin-udp-reply");

            // `accept_tunnel_datagram` on `Origin` sets `meta.user_id = None` and `meta.skip_traffic_accounting = true`!
            let (cli_t, srv_t) = tokio::io::duplex(16 * 1024);
            let cli_td = TunnelDatagram::new(Box::new(cli_t));
            let srv_td = TunnelDatagram::new(Box::new(srv_t));
            let outer = TargetAddr::new("127.0.0.1", 8389);

            let ((), ()) = tokio::join!(
                async {
                    cli_td.send_to(&wire, &outer).await.unwrap();
                    let (rw, _) = cli_td.recv_from().await.unwrap();
                    let (a, b) = origin_out.decode_udp_packet(&rw).unwrap();
                    assert_eq!(a, udp_dst);
                    assert_eq!(&b[..], b"origin-tunnel-ack");
                },
                async {
                    let meta = ConnectionMeta::new("10.90.0.1:53000".parse().unwrap(), "udp");
                    let InboundOutcome::Datagram { datagram, meta } = origin_in
                        .accept_tunnel_datagram(Box::new(srv_td), meta)
                        .await
                        .unwrap()
                    else {
                        panic!("expected Datagram outcome for Origin single-port UDP");
                    };
                    assert_eq!(meta.user_id, None);
                    assert!(
                        meta.skip_traffic_accounting,
                        "Origin single-port UDP must set meta.skip_traffic_accounting = true (`*(meta + 168) = 1`)"
                    );
                    let (p, t) = datagram.recv_from().await.unwrap();
                    assert_eq!(t, udp_dst);
                    assert_eq!(&p[..], b"origin-single-port-udp");
                    datagram.send_to(b"origin-tunnel-ack", &udp_dst).await.unwrap();
                }
            );
        }
    }
}
