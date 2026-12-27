use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use anyhow::Result;
use bytes::{Buf, BytesMut};
use smallvec::SmallVec;
use soga_crypto::aead::{
    AEAD_TAG_LEN, AeadCipher, AeadCipherKind, hkdf_sha1_ss_subkey, increment_nonce_le,
};
use soga_crypto::stream::{StreamCipher, StreamCipherKind};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::SsrCipher;
use super::aes128::{
    AuthAes128Codec, SSR_AES128_MAX_CHUNK_PAYLOAD, encode_client_first_frame_with_key,
};
use super::auth::SsrMacKind;
use super::chain::AuthChainCodec;
use crate::buffer::{DEFAULT_BUFFER_SIZE, SlidingReadBuf};

pub(crate) const SSR_AEAD_MAX_CHUNK_LEN: usize = 0x3FFF;

pub enum SsrInnerCodec {
    Origin,
    AuthAes128 {
        codec: AuthAes128Codec,
        user_key: SmallVec<[u8; 32]>,
        client_needs_read_iv: bool,
    },
    AuthChain(Box<AuthChainCodec>),
}

impl SsrInnerCodec {
    fn on_peer_iv_received(&mut self, peer_iv: &[u8]) {
        if let Self::AuthAes128 {
            codec,
            user_key,
            client_needs_read_iv,
        } = self
            && *client_needs_read_iv
        {
            codec.set_read_iv(peer_iv, user_key);
            *client_needs_read_iv = false;
        }
    }

    fn encode_payload(&mut self, plain: &[u8], dst: &mut BytesMut) -> Result<()> {
        match self {
            Self::Origin => {
                dst.extend_from_slice(plain);
                Ok(())
            }
            Self::AuthAes128 { codec, .. } => codec.encode_payload(plain, dst),
            Self::AuthChain(codec) => codec.encode_payload(plain, dst),
        }
    }

    #[inline]
    fn has_partial_frame(&self) -> bool {
        match self {
            Self::Origin => false,
            Self::AuthAes128 { codec, .. } => codec.has_partial_frame(),
            Self::AuthChain(codec) => codec.has_partial_frame(),
        }
    }

    fn decode_next_sliding(
        &mut self,
        outer_decrypted: &mut SlidingReadBuf,
        app_plain: &mut SlidingReadBuf,
    ) -> Result<bool> {
        match self {
            Self::Origin => {
                if outer_decrypted.is_empty() {
                    Ok(false)
                } else {
                    let n = outer_decrypted.len();
                    app_plain.extend_from_slice(outer_decrypted.as_slice());
                    outer_decrypted.consume(n);
                    Ok(true)
                }
            }
            Self::AuthAes128 { codec, .. } => {
                codec.decode_next_from_sliding(outer_decrypted, app_plain)
            }
            Self::AuthChain(codec) => codec.decode_next_from_sliding(outer_decrypted, app_plain),
        }
    }
}

pub(crate) struct PendingAes128ClientFirst {
    pub mac_kind: SsrMacKind,
    pub client_iv: Vec<u8>,
    pub node_key: Vec<u8>,
    pub uid: u32,
    pub user_key: SmallVec<[u8; 32]>,
    pub client_id: u32,
    pub conn_id: u32,
}

/// Classic Shadowsocks AEAD framing channel used by SSR AEAD (, `[2B BE len + 16B tag][body + 16B tag]`).
pub struct SsrAeadChannel {
    cipher: AeadCipher,
    nonce: [u8; 12],
    pending_payload_len: Option<usize>,
}

impl SsrAeadChannel {
    pub fn from_master_and_salt(
        kind: AeadCipherKind,
        master_key: &[u8],
        salt: &[u8],
    ) -> Result<Self> {
        let mut subkey = [0u8; 32];
        hkdf_sha1_ss_subkey(master_key, salt, &mut subkey[..kind.key_len()]);
        let cipher = AeadCipher::new(kind, &subkey[..kind.key_len()])?;
        Ok(Self {
            cipher,
            nonce: [0u8; 12],
            pending_payload_len: None,
        })
    }

    pub fn encode_chunks(&mut self, mut plaintext: &[u8], out: &mut BytesMut) -> Result<()> {
        while !plaintext.is_empty() {
            let take = plaintext.len().min(SSR_AEAD_MAX_CHUNK_LEN);
            let mut len_bytes = (take as u16).to_be_bytes();
            let len_tag =
                self.cipher
                    .seal_in_place_separate_tag(&self.nonce, &[], &mut len_bytes)?;
            increment_nonce_le(&mut self.nonce);
            out.extend_from_slice(&len_bytes);
            out.extend_from_slice(&len_tag);

            let start = out.len();
            out.extend_from_slice(&plaintext[..take]);
            let body_tag =
                self.cipher
                    .seal_in_place_separate_tag(&self.nonce, &[], &mut out[start..])?;
            increment_nonce_le(&mut self.nonce);
            out.extend_from_slice(&body_tag);

            plaintext = &plaintext[take..];
        }
        Ok(())
    }

    pub fn decode_from_wire_sliding(
        &mut self,
        wire: &mut SlidingReadBuf,
        dst: &mut SlidingReadBuf,
    ) -> Result<bool> {
        let mut decoded_any = false;
        loop {
            let payload_len = match self.pending_payload_len {
                Some(len) => len,
                None => {
                    let len_frame = 2 + AEAD_TAG_LEN;
                    if wire.len() < len_frame {
                        break;
                    }
                    let plain_len =
                        self.cipher
                            .open_in_place(&self.nonce, &[], &mut wire.as_mut_slice()[..len_frame])?;
                    increment_nonce_le(&mut self.nonce);
                    let raw_u16 = u16::from_be_bytes([plain_len[0], plain_len[1]]);
                    let len = (raw_u16 & 0x3FFF) as usize;
                    wire.consume(len_frame);
                    self.pending_payload_len = Some(len);
                    len
                }
            };

            let body_frame = payload_len + AEAD_TAG_LEN;
            if wire.len() < body_frame {
                break;
            }
            self.pending_payload_len = None;
            let plain =
                self.cipher
                    .open_in_place(&self.nonce, &[], &mut wire.as_mut_slice()[..body_frame])?;
            increment_nonce_le(&mut self.nonce);
            if !plain.is_empty() {
                dst.extend_from_slice(plain);
            }
            wire.consume(body_frame);
            decoded_any = true;
        }
        Ok(decoded_any)
    }

    pub fn decode_from_wire_bytes_mut(
        &mut self,
        wire: &mut BytesMut,
        dst: &mut BytesMut,
    ) -> Result<bool> {
        let mut decoded_any = false;
        loop {
            let payload_len = match self.pending_payload_len {
                Some(len) => len,
                None => {
                    let len_frame = 2 + AEAD_TAG_LEN;
                    if wire.len() < len_frame {
                        break;
                    }
                    let plain_len =
                        self.cipher
                            .open_in_place(&self.nonce, &[], &mut wire[..len_frame])?;
                    increment_nonce_le(&mut self.nonce);
                    let raw_u16 = u16::from_be_bytes([plain_len[0], plain_len[1]]);
                    let len = (raw_u16 & 0x3FFF) as usize;
                    wire.advance(len_frame);
                    self.pending_payload_len = Some(len);
                    len
                }
            };

            let body_frame = payload_len + AEAD_TAG_LEN;
            if wire.len() < body_frame {
                break;
            }
            self.pending_payload_len = None;
            let plain = self
                .cipher
                .open_in_place(&self.nonce, &[], &mut wire[..body_frame])?;
            increment_nonce_le(&mut self.nonce);
            if !plain.is_empty() {
                dst.extend_from_slice(plain);
            }
            wire.advance(body_frame);
            decoded_any = true;
        }
        Ok(decoded_any)
    }

    #[inline]
    pub fn has_partial_frame(&self, wire_len: usize) -> bool {
        self.pending_payload_len.is_some() || wire_len > 0
    }
}

pub enum SsrOuterRead {
    Plain,
    StreamReady(StreamCipher),
    StreamWaitIv {
        kind: StreamCipherKind,
        node_key: Vec<u8>,
    },
    AeadReady {
        channel: SsrAeadChannel,
        wire_buf: SlidingReadBuf,
    },
    AeadWaitSalt {
        kind: AeadCipherKind,
        node_key: Vec<u8>,
        wire_buf: SlidingReadBuf,
    },
}

impl SsrOuterRead {
    #[inline]
    fn has_partial_wire(&self) -> bool {
        match self {
            Self::Plain | Self::StreamReady(_) => false,
            Self::StreamWaitIv { .. } => false,
            Self::AeadReady { channel, wire_buf } => channel.has_partial_frame(wire_buf.len()),
            Self::AeadWaitSalt { wire_buf, .. } => !wire_buf.is_empty(),
        }
    }
}

pub enum SsrOuterWrite {
    Plain,
    Stream(StreamCipher),
    Aead(SsrAeadChannel),
}

/// Unified ShadowsocksR duplex stream combining outer
/// `StreamCipher` or `SsrAeadChannel` and inner `SsrInnerCodec` over zero-allocation [`SlidingReadBuf`] buffers.
pub struct SsrStream<S> {
    inner: S,
    outer_read: SsrOuterRead,
    outer_write: SsrOuterWrite,
    protocol_codec: SsrInnerCodec,
    pending_write_iv: Option<BytesMut>,
    pending_inner_prefix: Option<BytesMut>,
    pending_aes128_client_first: Option<PendingAes128ClientFirst>,
    outer_read_buf: SlidingReadBuf,
    app_plain_buf: SlidingReadBuf,
    inner_encode_scratch: BytesMut,
    write_wire_buf: BytesMut,
    write_offset: usize,
}

impl<S> SsrStream<S> {
    #[allow(clippy::too_many_arguments)]
    pub fn new_server(
        inner: S,
        outer_read_cipher: StreamCipher,
        outer_write_cipher: StreamCipher,
        server_iv: &[u8],
        protocol_codec: SsrInnerCodec,
        leftover_outer_decrypted: BytesMut,
        initial_app_plain: BytesMut,
    ) -> Self {
        Self::new_server_outer(
            inner,
            SsrOuterRead::StreamReady(outer_read_cipher),
            SsrOuterWrite::Stream(outer_write_cipher),
            server_iv,
            protocol_codec,
            leftover_outer_decrypted,
            initial_app_plain,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_server_outer(
        inner: S,
        outer_read: SsrOuterRead,
        outer_write: SsrOuterWrite,
        server_wire_prefix: &[u8],
        protocol_codec: SsrInnerCodec,
        leftover_outer_decrypted: BytesMut,
        initial_app_plain: BytesMut,
    ) -> Self {
        let pending_write_iv = if server_wire_prefix.is_empty() {
            None
        } else {
            Some(BytesMut::from(server_wire_prefix))
        };
        let write_wire_buf = BytesMut::with_capacity(server_wire_prefix.len() + 8192);

        let mut outer_read_buf = SlidingReadBuf::with_capacity(DEFAULT_BUFFER_SIZE);
        if !leftover_outer_decrypted.is_empty() {
            outer_read_buf.extend_from_slice(&leftover_outer_decrypted);
        }
        let mut app_plain_buf = SlidingReadBuf::with_capacity(initial_app_plain.len().max(256));
        if !initial_app_plain.is_empty() {
            app_plain_buf.extend_from_slice(&initial_app_plain);
        }

        Self {
            inner,
            outer_read,
            outer_write,
            protocol_codec,
            pending_write_iv,
            pending_inner_prefix: None,
            pending_aes128_client_first: None,
            outer_read_buf,
            app_plain_buf,
            inner_encode_scratch: BytesMut::new(),
            write_wire_buf,
            write_offset: 0,
        }
    }

    pub fn new_client(
        inner: S,
        cipher_kind: StreamCipherKind,
        node_key: Vec<u8>,
        outer_write_cipher: StreamCipher,
        protocol_codec: SsrInnerCodec,
        initial_wire_bytes: BytesMut,
    ) -> Result<Self> {
        Self::new_client_outer(
            inner,
            SsrCipher::from(cipher_kind),
            node_key,
            SsrOuterWrite::Stream(outer_write_cipher),
            protocol_codec,
            initial_wire_bytes,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_client_outer(
        inner: S,
        cipher: SsrCipher,
        node_key: Vec<u8>,
        outer_write: SsrOuterWrite,
        mut protocol_codec: SsrInnerCodec,
        initial_wire_prefix: BytesMut,
        pending_inner_prefix: Option<BytesMut>,
        pending_aes128_client_first: Option<PendingAes128ClientFirst>,
    ) -> Result<Self> {
        let outer_read = match cipher {
            SsrCipher::None => {
                protocol_codec.on_peer_iv_received(&[]);
                SsrOuterRead::Plain
            }
            SsrCipher::Stream(kind) => {
                if kind.iv_len() == 0 {
                    protocol_codec.on_peer_iv_received(&[]);
                    SsrOuterRead::StreamReady(StreamCipher::new_decryptor(kind, &node_key, &[])?)
                } else {
                    SsrOuterRead::StreamWaitIv { kind, node_key }
                }
            }
            SsrCipher::Aead(kind) => SsrOuterRead::AeadWaitSalt {
                kind,
                node_key,
                wire_buf: SlidingReadBuf::with_capacity(DEFAULT_BUFFER_SIZE),
            },
        };

        let write_cap = initial_wire_prefix.len() + 8192;
        let pending_write_iv = if initial_wire_prefix.is_empty() {
            None
        } else {
            Some(initial_wire_prefix)
        };

        Ok(Self {
            inner,
            outer_read,
            outer_write,
            protocol_codec,
            pending_write_iv,
            pending_inner_prefix,
            pending_aes128_client_first,
            outer_read_buf: SlidingReadBuf::with_capacity(DEFAULT_BUFFER_SIZE),
            app_plain_buf: SlidingReadBuf::with_capacity(256),
            inner_encode_scratch: BytesMut::new(),
            write_wire_buf: BytesMut::with_capacity(write_cap),
            write_offset: 0,
        })
    }

    fn seal_inner_bytes_to_wire(&mut self, inner_bytes: &[u8]) -> Result<()> {
        if inner_bytes.is_empty() {
            return Ok(());
        }
        match &mut self.outer_write {
            SsrOuterWrite::Plain => {
                self.write_wire_buf.extend_from_slice(inner_bytes);
            }
            SsrOuterWrite::Stream(enc) => {
                let start = self.write_wire_buf.len();
                self.write_wire_buf.extend_from_slice(inner_bytes);
                enc.try_apply(&mut self.write_wire_buf[start..])?;
            }
            SsrOuterWrite::Aead(channel) => {
                channel.encode_chunks(inner_bytes, &mut self.write_wire_buf)?;
            }
        }
        Ok(())
    }

    fn encode_pending_aes128_first_write(&mut self, plain: &[u8]) -> Result<()> {
        let pending = self
            .pending_aes128_client_first
            .take()
            .expect("pending aes128 client first write");
        let first_take = plain.len().min(SSR_AES128_MAX_CHUNK_PAYLOAD);
        let (first_frame, _) = encode_client_first_frame_with_key(
            pending.mac_kind,
            &pending.client_iv,
            &pending.node_key,
            pending.uid,
            &pending.user_key,
            pending.client_id,
            pending.conn_id,
            &plain[..first_take],
        )?;

        match &mut self.outer_write {
            SsrOuterWrite::Plain => {
                self.write_wire_buf.extend_from_slice(&first_frame);
                if plain.len() > first_take {
                    self.protocol_codec
                        .encode_payload(&plain[first_take..], &mut self.write_wire_buf)?;
                }
            }
            SsrOuterWrite::Stream(enc) => {
                let enc_start = self.write_wire_buf.len();
                self.write_wire_buf.extend_from_slice(&first_frame);
                if plain.len() > first_take {
                    self.protocol_codec
                        .encode_payload(&plain[first_take..], &mut self.write_wire_buf)?;
                }
                enc.try_apply(&mut self.write_wire_buf[enc_start..])?;
            }
            SsrOuterWrite::Aead(channel) => {
                self.inner_encode_scratch.clear();
                self.inner_encode_scratch.extend_from_slice(&first_frame);
                if plain.len() > first_take {
                    self.protocol_codec
                        .encode_payload(&plain[first_take..], &mut self.inner_encode_scratch)?;
                }
                channel.encode_chunks(&self.inner_encode_scratch, &mut self.write_wire_buf)?;
                self.inner_encode_scratch.clear();
            }
        }
        Ok(())
    }

    fn encode_regular_write(&mut self, plain: &[u8]) -> Result<()> {
        let prefix_opt = self.pending_inner_prefix.take();
        match &mut self.outer_write {
            SsrOuterWrite::Plain => {
                if let Some(prefix) = prefix_opt {
                    self.write_wire_buf.extend_from_slice(&prefix);
                }
                if !plain.is_empty() {
                    self.protocol_codec
                        .encode_payload(plain, &mut self.write_wire_buf)?;
                }
            }
            SsrOuterWrite::Stream(enc) => {
                let enc_start = self.write_wire_buf.len();
                if let Some(prefix) = prefix_opt {
                    self.write_wire_buf.extend_from_slice(&prefix);
                }
                if !plain.is_empty() {
                    self.write_wire_buf.reserve(plain.len() + 256);
                    self.protocol_codec
                        .encode_payload(plain, &mut self.write_wire_buf)?;
                }
                if self.write_wire_buf.len() > enc_start {
                    enc.try_apply(&mut self.write_wire_buf[enc_start..])?;
                }
            }
            SsrOuterWrite::Aead(channel) => {
                self.inner_encode_scratch.clear();
                if let Some(prefix) = prefix_opt {
                    self.inner_encode_scratch.extend_from_slice(&prefix);
                }
                if !plain.is_empty() {
                    self.inner_encode_scratch.reserve(plain.len() + 256);
                    self.protocol_codec
                        .encode_payload(plain, &mut self.inner_encode_scratch)?;
                }
                if !self.inner_encode_scratch.is_empty() {
                    channel.encode_chunks(&self.inner_encode_scratch, &mut self.write_wire_buf)?;
                    self.inner_encode_scratch.clear();
                }
            }
        }
        Ok(())
    }

    fn advance_decode(&mut self) -> Result<bool> {
        match &mut self.outer_read {
            SsrOuterRead::Plain | SsrOuterRead::StreamReady(_) => {}
            SsrOuterRead::StreamWaitIv { kind, node_key } => {
                let iv_len = kind.iv_len();
                if self.outer_read_buf.len() < iv_len {
                    return Ok(false);
                }
                let mut peer_iv = [0u8; 32];
                peer_iv[..iv_len].copy_from_slice(&self.outer_read_buf.as_slice()[..iv_len]);
                self.protocol_codec.on_peer_iv_received(&peer_iv[..iv_len]);
                let mut dec = StreamCipher::new_decryptor(*kind, node_key, &peer_iv[..iv_len])?;
                self.outer_read_buf.consume(iv_len);
                if !self.outer_read_buf.is_empty() {
                    dec.try_apply(self.outer_read_buf.as_mut_slice())?;
                }
                self.outer_read = SsrOuterRead::StreamReady(dec);
            }
            SsrOuterRead::AeadWaitSalt {
                kind,
                node_key,
                wire_buf,
            } => {
                let salt_len = kind.salt_len();
                if wire_buf.len() < salt_len {
                    return Ok(false);
                }
                //  /: inner SSR protocols use empty IV `&[]` when outer cipher is AEAD!
                self.protocol_codec.on_peer_iv_received(&[]);
                let mut channel = SsrAeadChannel::from_master_and_salt(
                    *kind,
                    node_key,
                    &wire_buf.as_slice()[..salt_len],
                )?;
                wire_buf.consume(salt_len);
                channel.decode_from_wire_sliding(wire_buf, &mut self.outer_read_buf)?;
                let moved_wire =
                    std::mem::replace(wire_buf, SlidingReadBuf::with_capacity(0));
                self.outer_read = SsrOuterRead::AeadReady {
                    channel,
                    wire_buf: moved_wire,
                };
            }
            SsrOuterRead::AeadReady { channel, wire_buf } => {
                channel.decode_from_wire_sliding(wire_buf, &mut self.outer_read_buf)?;
            }
        }

        let mut produced = false;
        while self
            .protocol_codec
            .decode_next_sliding(&mut self.outer_read_buf, &mut self.app_plain_buf)?
        {
            if !self.app_plain_buf.is_empty() {
                produced = true;
            }
        }
        Ok(produced)
    }
}

impl<S: AsyncWrite + Unpin> SsrStream<S> {
    fn poll_drain_writes(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_offset < self.write_wire_buf.len() {
            let slice = &self.write_wire_buf[self.write_offset..];
            match Pin::new(&mut self.inner).poll_write(cx, slice) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ssr underlying stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_offset += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !self.write_wire_buf.is_empty() {
            self.write_wire_buf.clear();
            self.write_offset = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SsrStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.write_wire_buf.is_empty()
            && let Poll::Ready(Err(e)) = this.poll_drain_writes(cx)
        {
            return Poll::Ready(Err(e));
        }

        loop {
            if !this.app_plain_buf.is_empty() {
                let n = buf.remaining().min(this.app_plain_buf.len());
                buf.put_slice(&this.app_plain_buf.as_slice()[..n]);
                this.app_plain_buf.consume(n);
                return Poll::Ready(Ok(()));
            }

            match this.advance_decode() {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
                }
            }

            match &mut this.outer_read {
                SsrOuterRead::AeadWaitSalt { wire_buf, .. }
                | SsrOuterRead::AeadReady { wire_buf, .. } => {
                    match wire_buf.poll_read_more(cx, &mut this.inner, 8192) {
                        Poll::Ready(Ok(0)) => {
                            if this.outer_read_buf.is_empty()
                                && !this.protocol_codec.has_partial_frame()
                                && !this.outer_read.has_partial_wire()
                            {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated ssr frame at EOF",
                            )));
                        }
                        Poll::Ready(Ok(_)) => {}
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                SsrOuterRead::Plain
                | SsrOuterRead::StreamReady(_)
                | SsrOuterRead::StreamWaitIv { .. } => {
                    let prev_len = this.outer_read_buf.len();
                    match this.outer_read_buf.poll_read_more(cx, &mut this.inner, 8192) {
                        Poll::Ready(Ok(0)) => {
                            if this.outer_read_buf.is_empty()
                                && !this.protocol_codec.has_partial_frame()
                                && !this.outer_read.has_partial_wire()
                            {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated ssr frame at EOF",
                            )));
                        }
                        Poll::Ready(Ok(n)) => {
                            if let SsrOuterRead::StreamReady(dec) = &mut this.outer_read {
                                dec.try_apply(
                                    &mut this.outer_read_buf.as_mut_slice()[prev_len..prev_len + n],
                                )
                                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                            }
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SsrStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.write_wire_buf.len() >= 32 * 1024 {
            match this.poll_drain_writes(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if let Some(prefix) = this.pending_write_iv.take() {
            this.write_wire_buf.extend_from_slice(&prefix);
        }

        let take = buf.len().min(SSR_AEAD_MAX_CHUNK_LEN);
        if this.pending_aes128_client_first.is_some() {
            this.encode_pending_aes128_client_first_wrapper(&buf[..take])?;
        } else {
            this.encode_regular_write(&buf[..take])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        }

        let _ = this.poll_drain_writes(cx)?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.poll_drain_writes(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.pending_aes128_client_first.is_some() {
            if let Some(prefix) = this.pending_write_iv.take() {
                this.write_wire_buf.extend_from_slice(&prefix);
            }
            this.encode_pending_aes128_first_write(&[])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        } else if let Some(inner_prefix) = this.pending_inner_prefix.take() {
            if let Some(prefix) = this.pending_write_iv.take() {
                this.write_wire_buf.extend_from_slice(&prefix);
            }
            this.seal_inner_bytes_to_wire(&inner_prefix)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        }
        match this.poll_drain_writes(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S> SsrStream<S> {
    fn encode_pending_aes128_client_first_wrapper(&mut self, buf: &[u8]) -> io::Result<()> {
        self.encode_pending_aes128_first_write(buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}
