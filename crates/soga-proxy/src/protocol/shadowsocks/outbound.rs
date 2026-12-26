use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Result, anyhow, bail};
use bytes::{BufMut, Bytes, BytesMut};
use rand::RngCore;
use soga_crypto::aead::{
    AEAD_TAG_LEN, AeadCipher, AeadCipherKind, blake3_ss2022_identity_subkey,
    blake3_ss2022_session_subkey, evp_bytes_to_key_md5,
};
use tokio::net::{TcpStream, UdpSocket};

use super::inbound::aead::encrypt_aead_udp_packet;
use super::stream::SsStream;
use super::{
    ShadowsocksMethod, aes_ecb_decrypt_block, aes_ecb_encrypt_block, decode_ss2022_psk_chain,
    is_ss2022_timestamp_valid, ss2022_user_hash, unix_now_secs_u64,
};
use crate::buffer::PooledBuf;
use crate::deferred::DeferredWriteStream;
use crate::{
    AsyncDatagram, BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, OutboundConnector,
    TargetAddr,
};

#[derive(Clone, Debug)]
pub struct ShadowsocksOutboundConfig {
    pub server_addr: TargetAddr,
    pub method: ShadowsocksMethod,
    /// Password or `:`-delimited SS2022 PSK chain (`iPSK:uPSK`).
    pub password: String,
}

enum OutboundKeys {
    Aead {
        kind: AeadCipherKind,
        master_key: Vec<u8>,
    },
    Aead2022 {
        kind: AeadCipherKind,
        /// Identity PSKs (`0..n-1`) followed by user PSK (`last`).
        psk_chain: Arc<[Vec<u8>]>,
        udp_client_session_id: u64,
        udp_packet_counter: AtomicU64,
    },
}

/// Complete Shadowsocks (Classic AEAD + SIP022 SS2022 + EIH) outbound client.
pub struct ShadowsocksOutbound {
    config: ShadowsocksOutboundConfig,
    keys: Arc<OutboundKeys>,
    lower: Option<Arc<dyn OutboundConnector>>,
}

impl ShadowsocksOutbound {
    pub fn new(config: ShadowsocksOutboundConfig) -> Result<Self> {
        Self::build(config, None)
    }

    pub fn with_lower(
        config: ShadowsocksOutboundConfig,
        lower: Arc<dyn OutboundConnector>,
    ) -> Result<Self> {
        Self::build(config, Some(lower))
    }

    fn build(
        config: ShadowsocksOutboundConfig,
        lower: Option<Arc<dyn OutboundConnector>>,
    ) -> Result<Self> {
        let keys = match config.method {
            ShadowsocksMethod::Aead(kind) => {
                let master_key = evp_bytes_to_key_md5(config.password.as_bytes(), kind.key_len());
                OutboundKeys::Aead { kind, master_key }
            }
            ShadowsocksMethod::Aead2022(kind) => {
                let psk_chain = decode_ss2022_psk_chain(&config.password, kind.key_len())?;
                if psk_chain.len() > 1 && !config.method.supports_ss2022_eih() {
                    bail!("cipher {} does not support EIH multi-PSK chains", kind);
                }
                OutboundKeys::Aead2022 {
                    kind,
                    psk_chain: psk_chain.into(),
                    udp_client_session_id: rand::random::<u64>(),
                    udp_packet_counter: AtomicU64::new(0),
                }
            }
        };

        Ok(Self {
            config,
            keys: Arc::new(keys),
            lower,
        })
    }

    async fn dial_transport(&self, meta: &ConnectionMeta) -> Result<BoxStream> {
        if let Some(lower) = &self.lower {
            lower.connect_stream(&self.config.server_addr, meta).await
        } else {
            let tcp = TcpStream::connect(self.config.server_addr.to_string()).await?;
            let _ = tcp.set_nodelay(true);
            Ok(Box::new(tcp))
        }
    }

    /// Wraps an already-connected transport `BoxStream` into a `DeferredWriteStream<SsStream>`,
    /// coalescing the initial salt/header + `SOCKS5 TargetAddr` with the first application write within `100ms`.
    pub async fn handshake_stream(
        &self,
        transport: BoxStream,
        target: &TargetAddr,
    ) -> Result<BoxStream> {
        match self.keys.as_ref() {
            OutboundKeys::Aead { kind, master_key } => {
                let mut salt = vec![0u8; kind.salt_len()];
                rand::thread_rng().fill_bytes(&mut salt);
                let mut addr_buf = BytesMut::with_capacity(32);
                target.encode_socks5(&mut addr_buf)?;

                let s = SsStream::new_aead_client_deferred(
                    transport,
                    *kind,
                    master_key.clone(),
                    &salt,
                )?;
                Ok(Box::new(DeferredWriteStream::new(s, addr_buf.freeze())))
            }
            OutboundKeys::Aead2022 {
                kind, psk_chain, ..
            } => {
                let salt_len = kind.salt_len();
                let mut request_salt = vec![0u8; salt_len];
                rand::thread_rng().fill_bytes(&mut request_salt);

                // Build EIH chain for `psk_chain[0..len-1]`
                let mut eih_bytes = BytesMut::with_capacity((psk_chain.len() - 1) * 16);
                for window in psk_chain.windows(2) {
                    let cur_ipsk = &window[0];
                    let next_psk = &window[1];
                    let mut id_subkey = vec![0u8; kind.key_len()];
                    blake3_ss2022_identity_subkey(cur_ipsk, &request_salt, &mut id_subkey);
                    let mut block = ss2022_user_hash(next_psk);
                    aes_ecb_encrypt_block(&id_subkey, &mut block)?;
                    eih_bytes.extend_from_slice(&block);
                }

                let u_psk = psk_chain.last().expect("non-empty psk_chain").clone();

                // Variable header prefix: `[SOCKS5 TargetAddr][PadLen: u16 BE][RandomPadding]`
                let pad_len = (rand::random::<u16>() % 128) + 16;
                let mut var_hdr_prefix = BytesMut::with_capacity(32 + 2 + pad_len as usize);
                target.encode_socks5(&mut var_hdr_prefix)?;
                var_hdr_prefix.put_u16(pad_len);
                let pad_start = var_hdr_prefix.len();
                var_hdr_prefix.resize(pad_start + pad_len as usize, 0);
                rand::thread_rng().fill_bytes(&mut var_hdr_prefix[pad_start..]);

                let s = SsStream::new_ss2022_client_deferred(
                    transport,
                    *kind,
                    u_psk,
                    request_salt,
                    eih_bytes.freeze(),
                )?;
                Ok(Box::new(DeferredWriteStream::new(
                    s,
                    var_hdr_prefix.freeze(),
                )))
            }
        }
    }

    /// Encodes a client->server Shadowsocks UDP packet (AEAD or SS2022 / EIH).
    pub fn encode_udp_packet(&self, target: &TargetAddr, payload: &[u8]) -> Result<Bytes> {
        encode_outbound_udp_packet(&self.keys, target, payload)
    }

    /// Decodes a server->client Shadowsocks UDP response packet.
    pub fn decode_udp_packet(&self, packet: &[u8]) -> Result<(TargetAddr, Bytes)> {
        decode_outbound_udp_packet(&self.keys, packet)
    }

    /// Creates per-session UDP keys with a fresh random `client_session_id` and zeroed packet counter
    /// for SS2022 so concurrent UDP sessions never share a fixed session ID.
    fn session_udp_keys(&self) -> Arc<OutboundKeys> {
        match self.keys.as_ref() {
            OutboundKeys::Aead { .. } => Arc::clone(&self.keys),
            OutboundKeys::Aead2022 {
                kind, psk_chain, ..
            } => Arc::new(OutboundKeys::Aead2022 {
                kind: *kind,
                psk_chain: Arc::clone(psk_chain),
                udp_client_session_id: rand::random::<u64>(),
                udp_packet_counter: AtomicU64::new(0),
            }),
        }
    }
}

fn encode_outbound_udp_packet(
    keys: &OutboundKeys,
    target: &TargetAddr,
    payload: &[u8],
) -> Result<Bytes> {
    match keys {
        OutboundKeys::Aead { kind, master_key } => {
            encrypt_aead_udp_packet(*kind, master_key, target, payload)
        }
        OutboundKeys::Aead2022 {
            kind,
            psk_chain,
            udp_client_session_id,
            udp_packet_counter,
        } => {
            let pkt_id = udp_packet_counter.fetch_add(1, Ordering::Relaxed);
            let now_secs = unix_now_secs_u64();
            let u_psk = psk_chain.last().expect("non-empty psk_chain");

            if *kind == AeadCipherKind::ChaCha20Poly1305 {
                let mut nonce24 = [0u8; 24];
                rand::thread_rng().fill_bytes(&mut nonce24);
                let pad_len: u16 = if payload.len() < 900 {
                    (rand::random::<u16>() % 32) + 1
                } else {
                    0
                };
                let mut body = BytesMut::with_capacity(48 + pad_len as usize + payload.len());
                body.put_u64(*udp_client_session_id);
                body.put_u64(pkt_id);
                body.put_u8(0x00);
                body.put_u64(now_secs);
                body.put_u16(pad_len);
                let p_off = body.len();
                body.resize(p_off + pad_len as usize, 0);
                rand::thread_rng().fill_bytes(&mut body[p_off..]);
                target.encode_socks5(&mut body)?;
                body.extend_from_slice(payload);

                let xcipher = AeadCipher::new(AeadCipherKind::XChaCha20Poly1305, u_psk)?;
                let mut out = BytesMut::with_capacity(24 + body.len() + AEAD_TAG_LEN);
                out.extend_from_slice(&nonce24);
                out.extend_from_slice(&body);
                let tag = xcipher.seal_in_place_separate_tag(&nonce24, &[], &mut out[24..])?;
                out.extend_from_slice(&tag);
                return Ok(out.freeze());
            }

            let mut sep_plain = [0u8; 16];
            sep_plain[0..8].copy_from_slice(&udp_client_session_id.to_be_bytes());
            sep_plain[8..16].copy_from_slice(&pkt_id.to_be_bytes());

            let first_psk = &psk_chain[0];
            let mut enc_sep = sep_plain;
            aes_ecb_encrypt_block(first_psk, &mut enc_sep)?;

            let mut out = BytesMut::with_capacity(16 * psk_chain.len() + 64 + payload.len());
            out.extend_from_slice(&enc_sep);

            // Optional UDP EIH blocks: `AES_ECB_Enc(cur_ipsk, BLAKE3(next_psk)[0..16] ^ sep_plain)`
            for window in psk_chain.windows(2) {
                let cur_ipsk = &window[0];
                let next_psk = &window[1];
                let mut eih = ss2022_user_hash(next_psk);
                for i in 0..16 {
                    eih[i] ^= sep_plain[i];
                }
                aes_ecb_encrypt_block(cur_ipsk, &mut eih)?;
                out.extend_from_slice(&eih);
            }

            let mut subkey = vec![0u8; kind.key_len()];
            blake3_ss2022_session_subkey(u_psk, &sep_plain[0..8], &mut subkey);
            let cipher = AeadCipher::new(*kind, &subkey)?;
            let nonce = &sep_plain[4..16];

            let pad_len: u16 = if payload.len() < 900 {
                (rand::random::<u16>() % 32) + 1
            } else {
                0
            };
            let body_start = out.len();
            out.put_u8(0x00);
            out.put_u64(now_secs);
            out.put_u16(pad_len);
            let p_off = out.len();
            out.resize(p_off + pad_len as usize, 0);
            rand::thread_rng().fill_bytes(&mut out[p_off..]);
            target.encode_socks5(&mut out)?;
            out.extend_from_slice(payload);

            let tag = cipher.seal_in_place_separate_tag(nonce, &[], &mut out[body_start..])?;
            out.extend_from_slice(&tag);
            Ok(out.freeze())
        }
    }
}

fn decode_outbound_udp_packet(keys: &OutboundKeys, packet: &[u8]) -> Result<(TargetAddr, Bytes)> {
    match keys {
        OutboundKeys::Aead { kind, master_key } => {
            let salt_len = kind.salt_len();
            if packet.len() < salt_len + 7 + AEAD_TAG_LEN {
                bail!("shadowsocks aead udp response too short");
            }
            let mut subkey = vec![0u8; kind.key_len()];
            soga_crypto::aead::hkdf_sha1_ss_subkey(master_key, &packet[..salt_len], &mut subkey);
            let cipher = AeadCipher::new(*kind, &subkey)?;
            let zero_nonce = vec![0u8; kind.nonce_len()];
            let plain = cipher.open(&zero_nonce, &[], &packet[salt_len..])?;
            let (addr, consumed) = TargetAddr::decode_socks5_slice(&plain)?;
            Ok((addr, Bytes::copy_from_slice(&plain[consumed..])))
        }
        OutboundKeys::Aead2022 {
            kind,
            psk_chain,
            udp_client_session_id,
            ..
        } => {
            let u_psk = psk_chain.last().expect("non-empty psk_chain");
            let now_secs = unix_now_secs_u64();

            let body = if *kind == AeadCipherKind::ChaCha20Poly1305 {
                if packet.len() < 24 + 16 + 19 + 7 + AEAD_TAG_LEN {
                    bail!("ss2022 chacha20 udp response too short");
                }
                let xcipher = AeadCipher::new(AeadCipherKind::XChaCha20Poly1305, u_psk)?;
                let plain = xcipher.open(&packet[..24], &[], &packet[24..])?;
                plain[16..].to_vec()
            } else {
                if packet.len() < 16 + 19 + 7 + AEAD_TAG_LEN {
                    bail!("ss2022 udp response too short");
                }
                let mut sep: [u8; 16] = packet[..16].try_into().unwrap();
                aes_ecb_decrypt_block(u_psk, &mut sep)?;
                let mut subkey = vec![0u8; kind.key_len()];
                blake3_ss2022_session_subkey(u_psk, &sep[..8], &mut subkey);
                let cipher = AeadCipher::new(*kind, &subkey)?;
                cipher.open(&sep[4..16], &[], &packet[16..])?
            };

            if body.len() < 19 || body[0] != 0x01 {
                bail!("invalid shadowsocks 2022 response header");
            }
            let ts = u64::from_be_bytes(body[1..9].try_into().unwrap());
            if !is_ss2022_timestamp_valid(ts, now_secs) {
                bail!("ss2022 server udp timestamp out of range");
            }
            let echoed_client_sid = u64::from_be_bytes(body[9..17].try_into().unwrap());
            if echoed_client_sid != *udp_client_session_id {
                bail!("ss2022 server udp client_session_id mismatch");
            }
            let pad_len = u16::from_be_bytes([body[17], body[18]]) as usize;
            if body.len() < 19 + pad_len + 7 {
                bail!("ss2022 server udp padding overflow");
            }
            let rest = &body[19 + pad_len..];
            let (addr, consumed) = TargetAddr::decode_socks5_slice(rest)?;
            Ok((addr, Bytes::copy_from_slice(&rest[consumed..])))
        }
    }
}

struct SsUdpSocketDatagram {
    socket: UdpSocket,
    keys: Arc<OutboundKeys>,
}

impl AsyncDatagram for SsUdpSocketDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let pkt = encode_outbound_udp_packet(&self.keys, target, payload)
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
                if let Ok((addr, data)) = decode_outbound_udp_packet(&self.keys, &buf[..n]) {
                    return Ok((data, addr));
                }
            }
        })
    }
}

struct SsLowerDatagram {
    inner: BoxDatagram,
    server_addr: TargetAddr,
    keys: Arc<OutboundKeys>,
}

impl AsyncDatagram for SsLowerDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let pkt = encode_outbound_udp_packet(&self.keys, target, payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            self.inner.send_to(&pkt, &self.server_addr).await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            loop {
                let (wire, _from) = self.inner.recv_from().await?;
                if let Ok((addr, data)) = decode_outbound_udp_packet(&self.keys, &wire) {
                    return Ok((data, addr));
                }
            }
        })
    }
}

impl OutboundConnector for ShadowsocksOutbound {
    fn protocol_name(&self) -> &'static str {
        "shadowsocks"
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
            let session_keys = self.session_udp_keys();
            if let Some(lower) = &self.lower {
                let inner = lower.connect_datagram(meta).await?;
                return Ok(Box::new(SsLowerDatagram {
                    inner,
                    server_addr: self.config.server_addr.clone(),
                    keys: session_keys,
                }) as BoxDatagram);
            }

            let remote_addrs: Vec<SocketAddr> =
                tokio::net::lookup_host(self.config.server_addr.to_string())
                    .await?
                    .collect();
            let remote = *remote_addrs
                .first()
                .ok_or_else(|| anyhow!("failed to resolve shadowsocks udp server"))?;
            let bind_addr = if remote.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let socket = UdpSocket::bind(bind_addr).await?;
            socket.connect(remote).await?;
            Ok(Box::new(SsUdpSocketDatagram {
                socket,
                keys: session_keys,
            }) as BoxDatagram)
        })
    }
}
