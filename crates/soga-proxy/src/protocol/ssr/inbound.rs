use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use arc_swap::ArcSwap;
use bytes::{Bytes, BytesMut};
use parking_lot::Mutex;
use rand::RngCore;
use soga_crypto::aead::{AEAD_TAG_LEN, AeadCipher, evp_bytes_to_key_md5, hkdf_sha1_ss_subkey};
use soga_crypto::replay::ShardedBloomReplayFilter;
use soga_crypto::stream::StreamCipher;
use tokio::io::AsyncReadExt;

use super::aes128::{
    AuthAes128Codec, decode_aes128_udp_server, encode_aes128_udp_server,
    try_decode_server_first_frame_with_fallback,
};
use super::chain::{
    SSR_CHAIN_DEFAULT_TCP_MSS, decode_chain_udp_server, encode_chain_udp_body,
    try_decode_chain_server_handshake_with_fallback,
};
use super::stream::{SsrAeadChannel, SsrInnerCodec, SsrOuterRead, SsrOuterWrite, SsrStream};
use super::{SsrCipher, SsrProtocol, SsrUser, SsrUserSnapshot};
use crate::buffer::{DEFAULT_BUFFER_SIZE, SlidingReadBuf};
use crate::chain::AuthFailedWithStream;
use crate::{
    AsyncDatagram, BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, InboundOutcome,
    InboundProtocolHandler, ProxyUser, TargetAddr,
};

#[derive(Clone, Debug)]
pub struct SsrInboundConfig {
    pub cipher: SsrCipher,
    pub node_password: String,
    pub protocol: SsrProtocol,
    pub tcp_mss: u16,
    pub chain_f_interval_secs: u64,
    pub single_port_mode: bool,
    pub mu_suffix: String,
    pub mu_regex: String,
    pub ssr_cid_limit: bool,
}

impl SsrInboundConfig {
    pub fn new(
        cipher: impl Into<SsrCipher>,
        node_password: impl Into<String>,
        protocol: SsrProtocol,
    ) -> Self {
        Self {
            cipher: cipher.into(),
            node_password: node_password.into(),
            protocol,
            tcp_mss: SSR_CHAIN_DEFAULT_TCP_MSS,
            chain_f_interval_secs: 86_400,
            single_port_mode: false,
            mu_suffix: "microsoft.com".to_string(),
            mu_regex: "%5m%id.%suffix".to_string(),
            ssr_cid_limit: true,
        }
    }

    pub fn with_single_port_mu(
        mut self,
        single_port_mode: bool,
        mu_suffix: impl Into<String>,
        mu_regex: impl Into<String>,
    ) -> Self {
        self.single_port_mode = single_port_mode;
        let suffix = mu_suffix.into();
        if !suffix.trim().is_empty() {
            self.mu_suffix = suffix;
        }
        let regex = mu_regex.into();
        if !regex.trim().is_empty() {
            self.mu_regex = regex;
        }
        self
    }

    pub fn with_cid_limit(mut self, ssr_cid_limit: bool) -> Self {
        self.ssr_cid_limit = ssr_cid_limit;
        self
    }
}

fn normalize_obfs_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let host_part = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split_once(']').map(|(h, _)| h).unwrap_or(trimmed)
    } else {
        trimmed.split_once(':').map(|(h, _)| h).unwrap_or(trimmed)
    };
    host_part.trim().to_ascii_lowercase()
}

struct SsrInboundCore {
    config: SsrInboundConfig,
    node_key: Vec<u8>,
    users: ArcSwap<SsrUserSnapshot>,
    replay_filter: ShardedBloomReplayFilter,
}

enum HandshakeOuterDecoder {
    Plain,
    Stream(StreamCipher),
    Aead {
        channel: SsrAeadChannel,
        wire: BytesMut,
    },
}

impl HandshakeOuterDecoder {
    async fn read_more_decrypted(
        &mut self,
        stream: &mut BoxStream,
        outer_decrypted: &mut BytesMut,
    ) -> Result<Option<()>> {
        let mut tmp = [0u8; 2048];
        match self {
            Self::Plain => {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Ok(None);
                }
                outer_decrypted.extend_from_slice(&tmp[..n]);
                Ok(Some(()))
            }
            Self::Stream(dec) => {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Ok(None);
                }
                dec.try_apply(&mut tmp[..n])?;
                outer_decrypted.extend_from_slice(&tmp[..n]);
                Ok(Some(()))
            }
            Self::Aead { channel, wire } => loop {
                match channel.decode_from_wire_bytes_mut(wire, outer_decrypted) {
                    Ok(true) => return Ok(Some(())),
                    Ok(false) => {}
                    Err(_) => return Ok(None),
                }
                if wire.len() > 0x9000 {
                    return Ok(None);
                }
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Ok(None);
                }
                wire.extend_from_slice(&tmp[..n]);
            },
        }
    }

    fn into_stream_outer_read(self) -> SsrOuterRead {
        match self {
            Self::Plain => SsrOuterRead::Plain,
            Self::Stream(dec) => SsrOuterRead::StreamReady(dec),
            Self::Aead { channel, wire } => {
                let mut wire_buf =
                    SlidingReadBuf::with_capacity(wire.len().max(DEFAULT_BUFFER_SIZE));
                if !wire.is_empty() {
                    wire_buf.extend_from_slice(&wire);
                }
                SsrOuterRead::AeadReady { channel, wire_buf }
            }
        }
    }
}

impl SsrInboundCore {
    async fn init_handshake_outer(
        &self,
        stream: &mut BoxStream,
    ) -> Result<Option<(Vec<u8>, Vec<u8>, HandshakeOuterDecoder, SsrOuterWrite)>> {
        match self.config.cipher {
            SsrCipher::None => Ok(Some((
                Vec::new(),
                Vec::new(),
                HandshakeOuterDecoder::Plain,
                SsrOuterWrite::Plain,
            ))),
            SsrCipher::Stream(kind) => {
                let iv_len = kind.iv_len();
                let mut client_iv = vec![0u8; iv_len];
                if iv_len > 0 && stream.read_exact(&mut client_iv).await.is_err() {
                    return Ok(None);
                }
                if iv_len >= 8 && self.replay_filter.check_readonly(&client_iv) {
                    return Ok(None);
                }
                let outer_dec = StreamCipher::new_decryptor(kind, &self.node_key, &client_iv)?;
                let mut server_iv = vec![0u8; iv_len];
                if iv_len > 0 {
                    rand::thread_rng().fill_bytes(&mut server_iv);
                }
                let outer_enc = StreamCipher::new_encryptor(kind, &self.node_key, &server_iv)?;
                Ok(Some((
                    client_iv,
                    server_iv,
                    HandshakeOuterDecoder::Stream(outer_dec),
                    SsrOuterWrite::Stream(outer_enc),
                )))
            }
            SsrCipher::Aead(kind) => {
                let salt_len = kind.salt_len();
                let mut client_salt = vec![0u8; salt_len];
                if stream.read_exact(&mut client_salt).await.is_err() {
                    return Ok(None);
                }
                if self.replay_filter.check_readonly(&client_salt) {
                    bail!("ssr aead salt replayed");
                }
                let read_ch =
                    SsrAeadChannel::from_master_and_salt(kind, &self.node_key, &client_salt)?;
                let mut server_salt = vec![0u8; salt_len];
                rand::thread_rng().fill_bytes(&mut server_salt);
                let write_ch =
                    SsrAeadChannel::from_master_and_salt(kind, &self.node_key, &server_salt)?;
                Ok(Some((
                    client_salt,
                    server_salt,
                    HandshakeOuterDecoder::Aead {
                        channel: read_ch,
                        wire: BytesMut::with_capacity(4096),
                    },
                    SsrOuterWrite::Aead(write_ch),
                )))
            }
        }
    }

    async fn negotiate_inbound(
        &self,
        stream: &mut BoxStream,
        obfs_host: Option<&str>,
    ) -> Result<
        Option<(
            Option<u32>,
            Option<u32>,
            TargetAddr,
            SsrOuterRead,
            SsrOuterWrite,
            Vec<u8>,
            SsrInnerCodec,
            BytesMut,
            BytesMut,
        )>,
    > {
        let snap = self.users.load_full();
        let matched_obfs_uid = if self.config.single_port_mode {
            obfs_host
                .map(normalize_obfs_host)
                .and_then(|h| snap.obfs_host_to_uid.get(&h).copied())
                .filter(|uid| snap.by_uid.contains_key(uid))
        } else {
            None
        };

        if self.config.protocol == SsrProtocol::Origin {
            if !self.config.single_port_mode {
                bail!("ssr protocol origin can not identify users");
            }
            let Some(uid) = matched_obfs_uid else {
                return Ok(None);
            };

            let Some((client_token, server_token, mut outer_dec, outer_enc)) =
                self.init_handshake_outer(stream).await?
            else {
                return Ok(None);
            };

            let mut outer_decrypted = BytesMut::with_capacity(1024);
            let target = loop {
                if let Ok((addr, consumed)) = TargetAddr::decode_socks5_slice(&outer_decrypted) {
                    let _ = outer_decrypted.split_to(consumed);
                    break addr;
                }
                if outer_decrypted.len() > 300 {
                    return Ok(None);
                }
                if outer_dec
                    .read_more_decrypted(stream, &mut outer_decrypted)
                    .await?
                    .is_none()
                {
                    return Ok(None);
                }
            };

            if client_token.len() >= 8 && !self.replay_filter.insert(&client_token) {
                bail!("ssr aead salt replayed");
            }

            return Ok(Some((
                Some(uid),
                None,
                target,
                outer_dec.into_stream_outer_read(),
                outer_enc,
                server_token,
                SsrInnerCodec::Origin,
                BytesMut::new(),
                outer_decrypted,
            )));
        }

        let Some((client_token, server_token, mut outer_dec, outer_enc)) =
            self.init_handshake_outer(stream).await?
        else {
            return Ok(None);
        };

        //  lines 120721-120724 &: inner SSR protocols receive `&[]` IV when outer cipher is `Aead` or `None`!
        let inner_client_iv: &[u8] = if matches!(self.config.cipher, SsrCipher::Stream(_)) {
            &client_token
        } else {
            &[]
        };
        let inner_server_iv: &[u8] = if matches!(self.config.cipher, SsrCipher::Stream(_)) {
            &server_token
        } else {
            &[]
        };

        let mut outer_decrypted = BytesMut::with_capacity(4096);

        match self.config.protocol {
            SsrProtocol::Origin => unreachable!("handled above"),
            SsrProtocol::AuthAes128Md5 | SsrProtocol::AuthAes128Sha1 => {
                let mac_kind = self.config.protocol.aes128_mac_kind().unwrap();
                let hs = loop {
                    if let Some(decoded) = try_decode_server_first_frame_with_fallback(
                        mac_kind,
                        inner_client_iv,
                        &self.node_key,
                        &snap.by_uid,
                        matched_obfs_uid,
                        &mut outer_decrypted,
                    )? {
                        break decoded;
                    }
                    if outer_decrypted.len() > 0x4500 {
                        return Ok(None);
                    }
                    if outer_dec
                        .read_more_decrypted(stream, &mut outer_decrypted)
                        .await?
                        .is_none()
                    {
                        return Ok(None);
                    }
                };

                let mut app_plain = hs.initial_payload;
                let mut codec = AuthAes128Codec::new(
                    mac_kind,
                    inner_client_iv,
                    inner_server_iv,
                    &hs.user_key,
                    1,
                    1,
                );

                let target = loop {
                    while let Some(chunk) = codec.decode_next_chunk(&mut outer_decrypted)? {
                        app_plain.extend_from_slice(&chunk);
                    }
                    if let Ok((addr, consumed)) = TargetAddr::decode_socks5_slice(&app_plain) {
                        let _ = app_plain.split_to(consumed);
                        break addr;
                    }
                    if app_plain.len() > 300 || outer_decrypted.len() > 0x5000 {
                        return Ok(None);
                    }
                    if outer_dec
                        .read_more_decrypted(stream, &mut outer_decrypted)
                        .await?
                        .is_none()
                    {
                        return Ok(None);
                    }
                };

                if client_token.len() >= 8 && !self.replay_filter.insert(&client_token) {
                    bail!("ssr aead salt replayed");
                }

                let cid = self.config.ssr_cid_limit.then_some(hs.client_id);
                Ok(Some((
                    Some(hs.uid),
                    cid,
                    target,
                    outer_dec.into_stream_outer_read(),
                    outer_enc,
                    server_token,
                    SsrInnerCodec::AuthAes128 {
                        codec,
                        user_key: hs.user_key,
                        client_needs_read_iv: false,
                    },
                    outer_decrypted,
                    app_plain,
                )))
            }
            other => {
                let variant = other.chain_variant().expect("auth_chain variant");
                let (uid, client_id, mut codec) = loop {
                    if let Some(triple) = try_decode_chain_server_handshake_with_fallback(
                        variant,
                        inner_client_iv,
                        &self.node_key,
                        &snap.by_uid,
                        matched_obfs_uid,
                        self.config.tcp_mss,
                        self.config.chain_f_interval_secs,
                        &mut outer_decrypted,
                    )? {
                        break triple;
                    }
                    if outer_decrypted.len() > 0x4500 {
                        return Ok(None);
                    }
                    if outer_dec
                        .read_more_decrypted(stream, &mut outer_decrypted)
                        .await?
                        .is_none()
                    {
                        return Ok(None);
                    }
                };

                let mut app_plain = BytesMut::with_capacity(1024);
                let target = loop {
                    while let Some(chunk) = codec.decode_next_chunk(&mut outer_decrypted)? {
                        app_plain.extend_from_slice(&chunk);
                    }
                    if let Ok((addr, consumed)) = TargetAddr::decode_socks5_slice(&app_plain) {
                        let _ = app_plain.split_to(consumed);
                        break addr;
                    }
                    if app_plain.len() > 300 || outer_decrypted.len() > 0x5000 {
                        return Ok(None);
                    }
                    if outer_dec
                        .read_more_decrypted(stream, &mut outer_decrypted)
                        .await?
                        .is_none()
                    {
                        return Ok(None);
                    }
                };

                if client_token.len() >= 8 && !self.replay_filter.insert(&client_token) {
                    bail!("ssr aead salt replayed");
                }

                let cid = self.config.ssr_cid_limit.then_some(client_id);
                Ok(Some((
                    Some(uid),
                    cid,
                    target,
                    outer_dec.into_stream_outer_read(),
                    outer_enc,
                    server_token,
                    SsrInnerCodec::AuthChain(Box::new(codec)),
                    outer_decrypted,
                    app_plain,
                )))
            }
        }
    }

    fn decrypt_outer_udp(&self, packet: &[u8]) -> Result<Vec<u8>> {
        match self.config.cipher {
            SsrCipher::None => {
                if packet.len() < 7 {
                    bail!("ssr udp packet too short");
                }
                Ok(packet.to_vec())
            }
            SsrCipher::Stream(kind) => {
                let iv_len = kind.iv_len();
                if packet.len() < iv_len + 7 {
                    bail!("ssr udp packet too short");
                }
                let iv = &packet[..iv_len];
                let mut body = packet[iv_len..].to_vec();
                let mut dec = StreamCipher::new_decryptor(kind, &self.node_key, iv)?;
                dec.try_apply(&mut body)?;
                Ok(body)
            }
            SsrCipher::Aead(kind) => {
                let salt_len = kind.salt_len();
                if packet.len() < salt_len + AEAD_TAG_LEN + 7 {
                    bail!("ssr udp packet too short");
                }
                let salt = &packet[..salt_len];
                let mut subkey = [0u8; 32];
                hkdf_sha1_ss_subkey(&self.node_key, salt, &mut subkey[..kind.key_len()]);
                let cipher = AeadCipher::new(kind, &subkey[..kind.key_len()])?;
                cipher.open(&[0u8; 12], &[], &packet[salt_len..])
            }
        }
    }

    fn encrypt_outer_udp(&self, mut inner_body: BytesMut) -> Result<Bytes> {
        match self.config.cipher {
            SsrCipher::None => Ok(inner_body.freeze()),
            SsrCipher::Stream(kind) => {
                let iv_len = kind.iv_len();
                let mut iv = vec![0u8; iv_len];
                if iv_len > 0 {
                    rand::thread_rng().fill_bytes(&mut iv);
                }
                let mut enc = StreamCipher::new_encryptor(kind, &self.node_key, &iv)?;
                enc.try_apply(&mut inner_body)?;

                let mut out = BytesMut::with_capacity(iv_len + inner_body.len());
                out.extend_from_slice(&iv);
                out.extend_from_slice(&inner_body);
                Ok(out.freeze())
            }
            SsrCipher::Aead(kind) => {
                let salt_len = kind.salt_len();
                let mut salt = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut salt[..salt_len]);
                let mut subkey = [0u8; 32];
                hkdf_sha1_ss_subkey(
                    &self.node_key,
                    &salt[..salt_len],
                    &mut subkey[..kind.key_len()],
                );
                let cipher = AeadCipher::new(kind, &subkey[..kind.key_len()])?;
                let tag =
                    cipher.seal_in_place_separate_tag(&[0u8; 12], &[], inner_body.as_mut())?;

                let mut out = BytesMut::with_capacity(salt_len + inner_body.len() + AEAD_TAG_LEN);
                out.extend_from_slice(&salt[..salt_len]);
                out.extend_from_slice(&inner_body);
                out.extend_from_slice(&tag);
                Ok(out.freeze())
            }
        }
    }

    /// Decrypts a server-received SSR UDP datagram, returning
    /// `(None, target, payload)` when `protocol == SsrProtocol::Origin` (obfs single-port UDP).
    fn decrypt_udp_packet_opt(&self, packet: &[u8]) -> Result<(Option<u32>, TargetAddr, Bytes)> {
        let body = self.decrypt_outer_udp(packet)?;
        let snap = self.users.load();
        match self.config.protocol {
            SsrProtocol::Origin => {
                let (addr, consumed) = TargetAddr::decode_socks5_slice(&body)?;
                Ok((None, addr, Bytes::copy_from_slice(&body[consumed..])))
            }
            SsrProtocol::AuthAes128Md5 | SsrProtocol::AuthAes128Sha1 => {
                let mac_kind = self.config.protocol.aes128_mac_kind().unwrap();
                let (uid, target, data) = decode_aes128_udp_server(mac_kind, &snap.by_uid, &body)?;
                Ok((Some(uid), target, data))
            }
            _ => {
                let (uid, target, data) =
                    decode_chain_udp_server(&self.node_key, &snap.by_uid, &body)?;
                Ok((Some(uid), target, data))
            }
        }
    }

    fn decrypt_udp_packet(&self, packet: &[u8]) -> Result<(u32, TargetAddr, Bytes)> {
        let (uid_opt, target, data) = self.decrypt_udp_packet_opt(packet)?;
        Ok((uid_opt.unwrap_or(0), target, data))
    }

    fn encrypt_udp_packet_opt(
        &self,
        uid: Option<u32>,
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<Bytes> {
        let snap = self.users.load();
        let inner_body = match self.config.protocol {
            SsrProtocol::Origin => {
                let mut b = BytesMut::with_capacity(32 + payload.len());
                target.encode_socks5(&mut b)?;
                b.extend_from_slice(payload);
                b
            }
            SsrProtocol::AuthAes128Md5 | SsrProtocol::AuthAes128Sha1 => {
                let mac_kind = self.config.protocol.aes128_mac_kind().unwrap();
                encode_aes128_udp_server(mac_kind, &self.node_key, target, payload)?
            }
            _ => {
                let uid = uid.ok_or_else(|| anyhow!("missing ssr user id for auth_chain udp"))?;
                let user = snap
                    .by_uid
                    .get(&uid)
                    .ok_or_else(|| anyhow!("no ssr user with id {uid}"))?;
                encode_chain_udp_body(
                    false,
                    &self.node_key,
                    uid,
                    user.raw_password.as_bytes(),
                    target,
                    payload,
                )?
            }
        };

        self.encrypt_outer_udp(inner_body)
    }

    fn encrypt_udp_packet(
        &self,
        uid: u32,
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<Bytes> {
        self.encrypt_udp_packet_opt(Some(uid), target, payload)
    }
}

/// Single-port multi-user ShadowsocksR inbound handler (`auth_aes128_md5`, `auth_aes128_sha1`,
/// and `auth_chain_a`..`auth_chain_f`).
pub struct SsrInbound {
    core: Arc<SsrInboundCore>,
}

impl SsrInbound {
    pub fn new(config: SsrInboundConfig, initial_users: &[ProxyUser]) -> Result<Self> {
        config.cipher.validate()?;
        if config.protocol == SsrProtocol::Origin && !config.single_port_mode {
            bail!("ssr protocol origin can not identify users");
        }
        let node_key = evp_bytes_to_key_md5(
            config.node_password.as_bytes(),
            config.cipher.node_key_len(),
        );
        let snap = SsrUserSnapshot::from_users_with_mu(
            initial_users,
            config.single_port_mode,
            &config.mu_suffix,
            &config.mu_regex,
            None,
        );
        Ok(Self {
            core: Arc::new(SsrInboundCore {
                config,
                node_key,
                users: ArcSwap::from_pointee(snap),
                replay_filter: ShardedBloomReplayFilter::with_capacity(65_536),
            }),
        })
    }

    /// Decrypts and authenticates a single-port multi-user SSR UDP datagram,
    /// returning `user_id = None` for `SsrProtocol::Origin` (where UDP traffic cannot be attributed to a user).
    pub fn decrypt_udp_packet_opt(&self, packet: &[u8]) -> Result<(Option<u32>, TargetAddr, Bytes)> {
        self.core.decrypt_udp_packet_opt(packet)
    }

    /// Decrypts and authenticates a single-port multi-user SSR UDP datagram.
    /// For `SsrProtocol::Origin`, returns `uid = 0` for backwards compatibility with callers expecting `u32`.
    pub fn decrypt_udp_packet(&self, packet: &[u8]) -> Result<(u32, TargetAddr, Bytes)> {
        self.core.decrypt_udp_packet(packet)
    }

    /// Encrypts a server->client SSR UDP response datagram for `uid` (`None` allowed for `Origin` / `AuthAes128*`).
    pub fn encrypt_udp_packet_opt(
        &self,
        uid: Option<u32>,
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<Bytes> {
        self.core.encrypt_udp_packet_opt(uid, target, payload)
    }

    /// Encrypts a server->client SSR UDP response datagram for `uid`.
    pub fn encrypt_udp_packet(
        &self,
        uid: u32,
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<Bytes> {
        self.core.encrypt_udp_packet(uid, target, payload)
    }
}

struct SsrTunnelDatagram {
    inner: BoxDatagram,
    core: Arc<SsrInboundCore>,
    authed_uid: Option<u32>,
    first_packet: Mutex<Option<(Bytes, TargetAddr)>>,
}

impl AsyncDatagram for SsrTunnelDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let encrypted = self
                .core
                .encrypt_udp_packet_opt(self.authed_uid, target, payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            self.inner.send_to(&encrypted, target).await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            if let Some(first) = self.first_packet.lock().take() {
                return Ok(first);
            }
            let (wire, _outer_target) = self.inner.recv_from().await?;
            let (pkt_uid, target, plain) = self
                .core
                .decrypt_udp_packet_opt(&wire)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if pkt_uid != self.authed_uid {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ssr datagram from another user",
                ));
            }
            Ok((plain, target))
        })
    }
}

impl InboundProtocolHandler for SsrInbound {
    fn protocol_name(&self) -> &'static str {
        "ssr"
    }

    fn handle_stream<'a>(
        &'a self,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundOutcome>> {
        Box::pin(async move {
            match self
                .core
                .negotiate_inbound(&mut stream, meta.obfs_host.as_deref())
                .await
            {
                Ok(Some((
                    uid,
                    ssr_cid,
                    target,
                    outer_dec,
                    outer_enc,
                    server_prefix,
                    protocol_codec,
                    leftover_outer,
                    initial_plain,
                ))) => {
                    meta.user_id = uid;
                    if let Some(cid) = ssr_cid {
                        meta.ssr_client_id = Some(cid);
                    }
                    meta.target = Some(target);
                    let ssr_stream = SsrStream::new_server_outer(
                        stream,
                        outer_dec,
                        outer_enc,
                        &server_prefix,
                        protocol_codec,
                        leftover_outer,
                        initial_plain,
                    );
                    Ok(InboundOutcome::Stream {
                        stream: Box::new(ssr_stream),
                        meta,
                    })
                }
                Ok(None) => Err(AuthFailedWithStream::into_anyhow(
                    stream,
                    "ssr authentication failed",
                )),
                Err(err) => Err(AuthFailedWithStream::into_anyhow(stream, err.to_string())),
            }
        })
    }

    fn accept_tunnel_datagram<'a>(
        &'a self,
        inner: BoxDatagram,
        mut meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundOutcome>> {
        Box::pin(async move {
            let (first_wire, _outer_target) = inner.recv_from().await?;
            let (authed_uid, first_target, first_plain) =
                self.core.decrypt_udp_packet_opt(&first_wire)?;

            meta.user_id = authed_uid;
            if self.core.config.single_port_mode || authed_uid.is_none() {
                meta.skip_traffic_accounting = true;
            }
            meta.network = "udp";
            meta.target = Some(first_target.clone());

            let wrapped = SsrTunnelDatagram {
                inner,
                core: Arc::clone(&self.core),
                authed_uid,
                first_packet: Mutex::new(Some((first_plain, first_target))),
            };
            Ok(InboundOutcome::Datagram {
                datagram: Box::new(wrapped),
                meta,
            })
        })
    }

    fn update_users(&self, users: &[ProxyUser]) {
        let prev = self.core.users.load_full();
        let next = SsrUserSnapshot::from_users_with_mu(
            users,
            self.core.config.single_port_mode,
            &self.core.config.mu_suffix,
            &self.core.config.mu_regex,
            Some(&prev),
        );
        self.core.users.store(Arc::new(next));
    }
}

/// Convenience helper parsing `<uid>:<user_passwd>` single-port SSR `protocol_param`.
pub fn parse_ssr_protocol_param(param: &str) -> Option<(u32, &str)> {
    let (id_str, pass) = param.trim().split_once(':')?;
    let uid: u32 = id_str.trim().parse().ok()?;
    Some((uid, pass.trim()))
}

pub fn lookup_ssr_user<'a>(
    map: &'a HashMap<u32, Arc<SsrUser>>,
    uid: u32,
) -> Option<&'a Arc<SsrUser>> {
    map.get(&uid)
}
