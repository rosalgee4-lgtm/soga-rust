use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
use rand::RngCore;
use smallvec::SmallVec;
use soga_crypto::aead::{AEAD_TAG_LEN, AeadCipher, evp_bytes_to_key_md5, hkdf_sha1_ss_subkey};
use soga_crypto::stream::StreamCipher;
use tokio::net::{TcpStream, UdpSocket};

use super::{SsrCipher, SsrProtocol};
use super::aes128::{
    AuthAes128Codec, decode_aes128_udp_client, encode_aes128_udp_client,
};
use super::auth::aes128_user_key;
use super::chain::{
    SSR_CHAIN_DEFAULT_OVERHEAD, SSR_CHAIN_DEFAULT_TCP_MSS, decode_chain_udp_client,
    encode_chain_client_handshake_with_key, encode_chain_udp_body,
};
use super::stream::{PendingAes128ClientFirst, SsrAeadChannel, SsrInnerCodec, SsrOuterWrite, SsrStream};
use crate::buffer::PooledBuf;
use crate::deferred::DeferredWriteStream;
use crate::{
    AsyncDatagram, BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, OutboundConnector,
    TargetAddr,
};

#[derive(Clone, Debug)]
pub struct SsrOutboundConfig {
    pub server_addr: TargetAddr,
    pub cipher: SsrCipher,
    pub node_password: String,
    pub protocol: SsrProtocol,
    pub uid: u32,
    pub user_password: String,
    pub has_protocol_param: bool,
    pub client_overhead: u16,
    pub tcp_mss: u16,
    pub chain_f_interval_secs: u64,
}

impl SsrOutboundConfig {
    pub fn new(
        server_addr: TargetAddr,
        cipher: impl Into<SsrCipher>,
        node_password: impl Into<String>,
        protocol: SsrProtocol,
        uid: u32,
        user_password: impl Into<String>,
    ) -> Self {
        Self {
            server_addr,
            cipher: cipher.into(),
            node_password: node_password.into(),
            protocol,
            uid,
            user_password: user_password.into(),
            has_protocol_param: true,
            client_overhead: SSR_CHAIN_DEFAULT_OVERHEAD,
            tcp_mss: SSR_CHAIN_DEFAULT_TCP_MSS,
            chain_f_interval_secs: 86_400,
        }
    }

    /// Constructs an SSR outbound configuration when `protocol_param` is omitted (`""`):
    /// uses a random 32-bit `uid` and derives `user_key` directly from `node_key`
    /// (`EVP_BytesToKey_MD5(node_password, cipher_key_len)`).
    pub fn new_without_protocol_param(
        server_addr: TargetAddr,
        cipher: impl Into<SsrCipher>,
        node_password: impl Into<String>,
        protocol: SsrProtocol,
    ) -> Self {
        Self {
            server_addr,
            cipher: cipher.into(),
            node_password: node_password.into(),
            protocol,
            uid: rand::random::<u32>(),
            user_password: String::new(),
            has_protocol_param: false,
            client_overhead: SSR_CHAIN_DEFAULT_OVERHEAD,
            tcp_mss: SSR_CHAIN_DEFAULT_TCP_MSS,
            chain_f_interval_secs: 86_400,
        }
    }

    pub fn with_client_overhead(mut self, client_overhead: u16) -> Self {
        self.client_overhead = client_overhead;
        self
    }
}

struct SsrOutboundState {
    config: SsrOutboundConfig,
    node_key: Vec<u8>,
    client_id: u32,
    connection_counter: AtomicU32,
}

impl SsrOutboundState {
    fn next_connection_id(&self) -> u32 {
        let cid = self.connection_counter.fetch_add(1, Ordering::Relaxed);
        if cid > 0xFF_0000 {
            self.connection_counter.store(1, Ordering::Relaxed);
            1
        } else {
            cid
        }
    }
}

/// Complete single-port multi-user ShadowsocksR outbound client ( TCP / UDP).
pub struct SsrOutbound {
    state: Arc<SsrOutboundState>,
    lower: Option<Arc<dyn OutboundConnector>>,
}

impl SsrOutbound {
    pub fn new(config: SsrOutboundConfig) -> Self {
        Self::build(config, None)
    }

    pub fn with_lower(config: SsrOutboundConfig, lower: Arc<dyn OutboundConnector>) -> Self {
        Self::build(config, Some(lower))
    }

    pub fn client_id(&self) -> u32 {
        self.state.client_id
    }

    fn build(config: SsrOutboundConfig, lower: Option<Arc<dyn OutboundConnector>>) -> Self {
        let node_key = evp_bytes_to_key_md5(
            config.node_password.as_bytes(),
            config.cipher.node_key_len(),
        );
        Self {
            state: Arc::new(SsrOutboundState {
                config,
                node_key,
                client_id: rand::random::<u32>(),
                connection_counter: AtomicU32::new(1),
            }),
            lower,
        }
    }

    async fn dial_transport(&self, meta: &ConnectionMeta) -> Result<BoxStream> {
        if let Some(lower) = &self.lower {
            lower
                .connect_stream(&self.state.config.server_addr, meta)
                .await
        } else {
            let tcp = TcpStream::connect(self.state.config.server_addr.to_string()).await?;
            let _ = tcp.set_nodelay(true);
            Ok(Box::new(tcp))
        }
    }

    /// Wraps an already-connected transport `BoxStream` into a `DeferredWriteStream<SsrStream>`,
    /// coalescing the initial client IV/salt + SSR handshake header + `SOCKS5 TargetAddr` with the first application write within `100ms`.
    pub async fn handshake_stream(
        &self,
        transport: BoxStream,
        target: &TargetAddr,
    ) -> Result<BoxStream> {
        let cfg = &self.state.config;
        cfg.cipher.validate()?;

        let token_len = cfg.cipher.wire_iv_or_salt_len();
        let mut client_token = vec![0u8; token_len];
        if token_len > 0 {
            rand::thread_rng().fill_bytes(&mut client_token);
        }

        let outer_write = match cfg.cipher {
            SsrCipher::None => SsrOuterWrite::Plain,
            SsrCipher::Stream(kind) => SsrOuterWrite::Stream(StreamCipher::new_encryptor(
                kind,
                &self.state.node_key,
                &client_token,
            )?),
            SsrCipher::Aead(kind) => SsrOuterWrite::Aead(SsrAeadChannel::from_master_and_salt(
                kind,
                &self.state.node_key,
                &client_token,
            )?),
        };

        //  lines 131018-131024: inner SSR protocols receive `&[]` IV when outer cipher is `Aead` or `None`!
        let inner_client_iv: &[u8] = if matches!(cfg.cipher, SsrCipher::Stream(_)) {
            &client_token
        } else {
            &[]
        };

        let mut addr_plain = BytesMut::with_capacity(32);
        target.encode_socks5(&mut addr_plain)?;

        let mut initial_wire_prefix = BytesMut::with_capacity(token_len);
        initial_wire_prefix.extend_from_slice(&client_token);

        let (protocol_codec, pending_inner_prefix, pending_aes128) = match cfg.protocol {
            SsrProtocol::Origin => (SsrInnerCodec::Origin, None, None),
            SsrProtocol::AuthAes128Md5 | SsrProtocol::AuthAes128Sha1 => {
                let mac_kind = cfg.protocol.aes128_mac_kind().unwrap();
                let conn_id = self.state.next_connection_id();
                let user_key: SmallVec<[u8; 32]> = if cfg.has_protocol_param {
                    SmallVec::from_slice(&aes128_user_key(mac_kind, &cfg.user_password))
                } else {
                    SmallVec::from_slice(&self.state.node_key)
                };
                let codec = AuthAes128Codec::new(
                    mac_kind,
                    &[],
                    inner_client_iv,
                    &user_key,
                    1,
                    1,
                );
                let pending = PendingAes128ClientFirst {
                    mac_kind,
                    client_iv: inner_client_iv.to_vec(),
                    node_key: self.state.node_key.clone(),
                    uid: cfg.uid,
                    user_key: user_key.clone(),
                    client_id: self.state.client_id,
                    conn_id,
                };
                (
                    SsrInnerCodec::AuthAes128 {
                        codec,
                        user_key,
                        client_needs_read_iv: true,
                    },
                    None,
                    Some(pending),
                )
            }
            other => {
                let variant = other.chain_variant().expect("auth_chain variant");
                let conn_id = self.state.next_connection_id();
                let chain_user_key: &[u8] = if cfg.has_protocol_param {
                    cfg.user_password.as_bytes()
                } else {
                    &self.state.node_key
                };
                let (chain_hdr36, codec) = encode_chain_client_handshake_with_key(
                    variant,
                    inner_client_iv,
                    &self.state.node_key,
                    cfg.uid,
                    chain_user_key,
                    self.state.client_id,
                    conn_id,
                    cfg.client_overhead,
                    cfg.tcp_mss,
                    cfg.chain_f_interval_secs,
                    &[],
                )?;
                (
                    SsrInnerCodec::AuthChain(Box::new(codec)),
                    Some(chain_hdr36),
                    None,
                )
            }
        };

        let outer_key_vec = if cfg.cipher.is_none() {
            Vec::new()
        } else {
            self.state.node_key.clone()
        };
        let stream = SsrStream::new_client_outer(
            transport,
            cfg.cipher,
            outer_key_vec,
            outer_write,
            protocol_codec,
            initial_wire_prefix,
            pending_inner_prefix,
            pending_aes128,
        )?;
        Ok(Box::new(DeferredWriteStream::new(
            stream,
            addr_plain.freeze(),
        )))
    }

    pub fn encode_udp_packet(&self, target: &TargetAddr, payload: &[u8]) -> Result<Bytes> {
        encode_ssr_outbound_udp(&self.state, target, payload)
    }

    pub fn decode_udp_packet(&self, packet: &[u8]) -> Result<(TargetAddr, Bytes)> {
        decode_ssr_outbound_udp(&self.state, packet)
    }
}

fn encode_ssr_outbound_udp(
    state: &SsrOutboundState,
    target: &TargetAddr,
    payload: &[u8],
) -> Result<Bytes> {
    let cfg = &state.config;
    cfg.cipher.validate()?;
    let mut inner = match cfg.protocol {
        SsrProtocol::Origin => {
            let mut b = BytesMut::with_capacity(32 + payload.len());
            target.encode_socks5(&mut b)?;
            b.extend_from_slice(payload);
            b
        }
        SsrProtocol::AuthAes128Md5 | SsrProtocol::AuthAes128Sha1 => {
            let mac_kind = cfg.protocol.aes128_mac_kind().unwrap();
            let user_key: SmallVec<[u8; 32]> = if cfg.has_protocol_param {
                SmallVec::from_slice(&aes128_user_key(mac_kind, &cfg.user_password))
            } else {
                SmallVec::from_slice(&state.node_key)
            };
            encode_aes128_udp_client(mac_kind, cfg.uid, &user_key, target, payload)?
        }
        _ => {
            let chain_user_key: &[u8] = if cfg.has_protocol_param {
                cfg.user_password.as_bytes()
            } else {
                &state.node_key
            };
            encode_chain_udp_body(
                true,
                &state.node_key,
                cfg.uid,
                chain_user_key,
                target,
                payload,
            )?
        }
    };

    match cfg.cipher {
        SsrCipher::None => Ok(inner.freeze()),
        SsrCipher::Stream(kind) => {
            let iv_len = kind.iv_len();
            let mut iv = vec![0u8; iv_len];
            if iv_len > 0 {
                rand::thread_rng().fill_bytes(&mut iv);
            }
            let mut enc = StreamCipher::new_encryptor(kind, &state.node_key, &iv)?;
            enc.try_apply(&mut inner)?;

            let mut out = BytesMut::with_capacity(iv_len + inner.len());
            out.extend_from_slice(&iv);
            out.extend_from_slice(&inner);
            Ok(out.freeze())
        }
        SsrCipher::Aead(kind) => {
            let salt_len = kind.salt_len();
            let mut salt = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut salt[..salt_len]);
            let mut subkey = [0u8; 32];
            hkdf_sha1_ss_subkey(
                &state.node_key,
                &salt[..salt_len],
                &mut subkey[..kind.key_len()],
            );
            let cipher = AeadCipher::new(kind, &subkey[..kind.key_len()])?;
            let tag = cipher.seal_in_place_separate_tag(&[0u8; 12], &[], inner.as_mut())?;

            let mut out = BytesMut::with_capacity(salt_len + inner.len() + AEAD_TAG_LEN);
            out.extend_from_slice(&salt[..salt_len]);
            out.extend_from_slice(&inner);
            out.extend_from_slice(&tag);
            Ok(out.freeze())
        }
    }
}

fn decode_ssr_outbound_udp(
    state: &SsrOutboundState,
    packet: &[u8],
) -> Result<(TargetAddr, Bytes)> {
    let cfg = &state.config;
    cfg.cipher.validate()?;
    let body = match cfg.cipher {
        SsrCipher::None => {
            if packet.len() < 7 {
                anyhow::bail!("ssr udp response too short");
            }
            packet.to_vec()
        }
        SsrCipher::Stream(kind) => {
            let iv_len = kind.iv_len();
            if packet.len() < iv_len + 7 {
                anyhow::bail!("ssr udp response too short");
            }
            let iv = &packet[..iv_len];
            let mut b = packet[iv_len..].to_vec();
            let mut dec = StreamCipher::new_decryptor(kind, &state.node_key, iv)?;
            dec.try_apply(&mut b)?;
            b
        }
        SsrCipher::Aead(kind) => {
            let salt_len = kind.salt_len();
            if packet.len() < salt_len + AEAD_TAG_LEN + 7 {
                anyhow::bail!("ssr udp response too short");
            }
            let salt = &packet[..salt_len];
            let mut subkey = [0u8; 32];
            hkdf_sha1_ss_subkey(&state.node_key, salt, &mut subkey[..kind.key_len()]);
            let cipher = AeadCipher::new(kind, &subkey[..kind.key_len()])?;
            cipher.open(&[0u8; 12], &[], &packet[salt_len..])?
        }
    };

    match cfg.protocol {
        SsrProtocol::Origin => {
            let (addr, consumed) = TargetAddr::decode_socks5_slice(&body)?;
            Ok((addr, Bytes::copy_from_slice(&body[consumed..])))
        }
        SsrProtocol::AuthAes128Md5 | SsrProtocol::AuthAes128Sha1 => {
            let mac_kind = cfg.protocol.aes128_mac_kind().unwrap();
            decode_aes128_udp_client(mac_kind, &state.node_key, &body)
        }
        _ => {
            let chain_user_key: &[u8] = if cfg.has_protocol_param {
                cfg.user_password.as_bytes()
            } else {
                &state.node_key
            };
            decode_chain_udp_client(&state.node_key, chain_user_key, &body)
        }
    }
}

struct SsrUdpSocketDatagram {
    socket: UdpSocket,
    state: Arc<SsrOutboundState>,
}

impl AsyncDatagram for SsrUdpSocketDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let pkt = encode_ssr_outbound_udp(&self.state, target, payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            self.socket.send(&pkt).await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let mut buf = PooledBuf::acquire_zeroed(65_536);
            loop {
                let n = self.socket.recv(&mut buf).await?;
                if let Ok((addr, data)) = decode_ssr_outbound_udp(&self.state, &buf[..n]) {
                    return Ok((data, addr));
                }
            }
        })
    }
}

struct SsrLowerDatagram {
    inner: BoxDatagram,
    state: Arc<SsrOutboundState>,
}

impl AsyncDatagram for SsrLowerDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let pkt = encode_ssr_outbound_udp(&self.state, target, payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            self.inner
                .send_to(&pkt, &self.state.config.server_addr)
                .await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            loop {
                let (wire, _from) = self.inner.recv_from().await?;
                if let Ok((addr, data)) = decode_ssr_outbound_udp(&self.state, &wire) {
                    return Ok((data, addr));
                }
            }
        })
    }
}

impl OutboundConnector for SsrOutbound {
    fn protocol_name(&self) -> &'static str {
        "ssr"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let transport = self.dial_transport(meta).await?;
            self.handshake_stream(transport, target).await
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            if let Some(lower) = &self.lower {
                let inner = lower.connect_datagram(meta).await?;
                return Ok(Box::new(SsrLowerDatagram {
                    inner,
                    state: Arc::clone(&self.state),
                }) as BoxDatagram);
            }

            let remote_addrs: Vec<SocketAddr> =
                tokio::net::lookup_host(self.state.config.server_addr.to_string())
                    .await?
                    .collect();
            let remote = *remote_addrs
                .first()
                .ok_or_else(|| anyhow!("failed to resolve ssr udp server"))?;
            let bind_addr = if remote.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let socket = UdpSocket::bind(bind_addr).await?;
            socket.connect(remote).await?;
            Ok(Box::new(SsrUdpSocketDatagram {
                socket,
                state: Arc::clone(&self.state),
            }) as BoxDatagram)
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::protocol::ssr::inbound::{SsrInbound, SsrInboundConfig};
    use crate::{InboundOutcome, InboundProtocolHandler, PanelCredential, ProxyUser};

    #[tokio::test]
    async fn test_ssr_outbound_without_protocol_param_aes128_and_chain() {
        let node_pw = "single-port-node-secret";
        let cipher = SsrCipher::from_name("aes-128-cfb").unwrap();
        let target = TargetAddr::new("ssr-single.example", 443);

        for protocol in [SsrProtocol::AuthAes128Md5, SsrProtocol::AuthChainD] {
            let mut in_cfg = SsrInboundConfig::new(cipher, node_pw, protocol);
            in_cfg.single_port_mode = true;
            in_cfg.mu_regex = "%id.%suffix".to_string();
            in_cfg.mu_suffix = "microsoft.com".to_string();
            let inbound = SsrInbound::new(
                in_cfg,
                &[ProxyUser {
                    id: 7,
                    speed_limit_bps: 0,
                    device_limit: 0,
                    tcp_limit: 0,
                    credential: PanelCredential::Password("unused-in-single-key-mode".to_string()),
                }],
            )
            .unwrap();

            let out_cfg = SsrOutboundConfig::new_without_protocol_param(
                TargetAddr::new("127.0.0.1", 8388),
                cipher,
                node_pw,
                protocol,
            );
            let outbound = SsrOutbound::new(out_cfg);

            let (cli_io, srv_io) = tokio::io::duplex(32 * 1024);
            let srv_task = tokio::spawn(async move {
                let mut meta = ConnectionMeta::new("127.0.0.1:41000".parse().unwrap(), "tcp");
                meta.obfs_host = Some("7.microsoft.com".to_string());
                let InboundOutcome::Stream {
                    mut stream,
                    meta: got_meta,
                } = inbound.handle_stream(Box::new(srv_io), meta).await.unwrap()
                else {
                    panic!("expected stream outcome");
                };
                assert_eq!(got_meta.target.as_ref().unwrap().port, 443);
                let mut buf = [0u8; 11];
                stream.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"hello-ssr-1");
                stream.write_all(b"reply-ssr-2").await.unwrap();
                stream.flush().await.unwrap();
            });

            let mut cli_stream = outbound
                .handshake_stream(Box::new(cli_io), &target)
                .await
                .unwrap();
            cli_stream.write_all(b"hello-ssr-1").await.unwrap();
            cli_stream.flush().await.unwrap();
            let mut resp = [0u8; 11];
            cli_stream.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"reply-ssr-2");
            srv_task.await.unwrap();
        }
    }
}
