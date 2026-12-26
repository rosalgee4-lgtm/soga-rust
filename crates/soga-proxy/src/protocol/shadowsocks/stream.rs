use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use anyhow::{Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use rand::RngCore;
use soga_crypto::aead::{
    AEAD_TAG_LEN, AeadCipher, AeadCipherKind, blake3_ss2022_session_subkey, hkdf_sha1_ss_subkey,
    increment_nonce_le,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{SS_AEAD_MAX_PAYLOAD_LEN, is_ss2022_timestamp_valid, unix_now_secs_u64};
use crate::buffer::{DEFAULT_BUFFER_SIZE, SlidingReadBuf};

struct AeadChannel {
    cipher: AeadCipher,
    nonce: Vec<u8>,
    pending_payload_len: Option<usize>,
    is_ss2022: bool,
}

impl AeadChannel {
    fn new(kind: AeadCipherKind, subkey: &[u8], is_ss2022: bool) -> Result<Self> {
        let cipher = AeadCipher::new(kind, subkey)?;
        Ok(Self {
            cipher,
            nonce: vec![0u8; kind.nonce_len()],
            pending_payload_len: None,
            is_ss2022,
        })
    }

    fn seal_inplace_next(&mut self, buf: &mut [u8]) -> Result<[u8; AEAD_TAG_LEN]> {
        let tag = self.cipher.seal_in_place_separate_tag(&self.nonce, &[], buf)?;
        increment_nonce_le(&mut self.nonce);
        Ok(tag)
    }

    fn open_inplace_next<'a>(&mut self, buf_with_tag: &'a mut [u8]) -> Result<&'a [u8]> {
        let plain = self.cipher.open_in_place(&self.nonce, &[], buf_with_tag)?;
        increment_nonce_le(&mut self.nonce);
        Ok(plain)
    }

    fn encode_chunks(&mut self, mut plaintext: &[u8], out: &mut BytesMut) -> Result<()> {
        let max_chunk = if self.is_ss2022 {
            0xFFFF
        } else {
            SS_AEAD_MAX_PAYLOAD_LEN
        };
        while !plaintext.is_empty() {
            let take = plaintext.len().min(max_chunk);
            let mut len_bytes = (take as u16).to_be_bytes();
            let len_tag = self.seal_inplace_next(&mut len_bytes)?;
            out.extend_from_slice(&len_bytes);
            out.extend_from_slice(&len_tag);

            let start = out.len();
            out.extend_from_slice(&plaintext[..take]);
            let body_tag = self.seal_inplace_next(&mut out[start..])?;
            out.extend_from_slice(&body_tag);

            plaintext = &plaintext[take..];
        }
        Ok(())
    }

    /// Decrypts the next AEAD frame in-place inside `wire` (`SlidingReadBuf`) without per-frame heap allocation.
    /// Copies up to `caller_buf.remaining()` directly into `caller_buf` and buffers any remainder in `plain_spill`.
    fn decode_next_chunk_in_place(
        &mut self,
        wire: &mut SlidingReadBuf,
        caller_buf: &mut ReadBuf<'_>,
        plain_spill: &mut SlidingReadBuf,
    ) -> Result<bool> {
        let payload_len = match self.pending_payload_len {
            Some(len) => len,
            None => {
                let len_frame = 2 + AEAD_TAG_LEN;
                if wire.len() < len_frame {
                    return Ok(false);
                }
                let plain_len = self.open_inplace_next(&mut wire.as_mut_slice()[..len_frame])?;
                let raw_u16 = u16::from_be_bytes([plain_len[0], plain_len[1]]);
                let len = if self.is_ss2022 {
                    raw_u16 as usize
                } else {
                    (raw_u16 & 0x3FFF) as usize
                };
                wire.consume(len_frame);
                self.pending_payload_len = Some(len);
                len
            }
        };

        let body_frame = payload_len + AEAD_TAG_LEN;
        if wire.len() < body_frame {
            return Ok(false);
        }
        self.pending_payload_len = None;
        let plain = self.open_inplace_next(&mut wire.as_mut_slice()[..body_frame])?;
        if plain_spill.is_empty() && caller_buf.remaining() > 0 {
            let direct = plain.len().min(caller_buf.remaining());
            caller_buf.put_slice(&plain[..direct]);
            if direct < plain.len() {
                plain_spill.extend_from_slice(&plain[direct..]);
            }
        } else if !plain.is_empty() {
            plain_spill.extend_from_slice(plain);
        }
        wire.consume(body_frame);
        Ok(true)
    }
}

enum SsReadState {
    AeadReady(AeadChannel),
    AeadWaitSalt {
        kind: AeadCipherKind,
        master_key: Vec<u8>,
    },
    Ss2022ClientWaitRespHeader {
        kind: AeadCipherKind,
        u_psk: Vec<u8>,
        request_salt: Vec<u8>,
    },
}

struct Ss2022PendingClientFirst {
    request_salt: Vec<u8>,
    eih_headers: Bytes,
}

/// Unified Shadowsocks async duplex stream supporting Classic AEAD and SIP022 SS2022
/// with zero-allocation [`SlidingReadBuf`] in-place frame decryption.
pub struct SsStream<S> {
    inner: S,
    read_state: SsReadState,
    write_channel: AeadChannel,
    pending_write_salt: Option<([u8; 32], usize)>,
    ss2022_pending_first_write: Option<(Vec<u8>, Vec<u8>)>,
    ss2022_pending_client_first_write: Option<Ss2022PendingClientFirst>,
    read_wire_buf: SlidingReadBuf,
    read_plain_buf: SlidingReadBuf,
    write_wire_buf: BytesMut,
    write_offset: usize,
}

impl<S> SsStream<S> {
    pub fn new_aead_server(
        inner: S,
        kind: AeadCipherKind,
        master_key: &[u8],
        read_cipher: AeadCipher,
        read_nonce: Vec<u8>,
        initial_plain: BytesMut,
        leftover_wire: BytesMut,
    ) -> Result<Self> {
        let salt_len = kind.salt_len();
        let mut server_salt = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut server_salt[..salt_len]);
        let mut write_subkey = [0u8; 32];
        hkdf_sha1_ss_subkey(
            master_key,
            &server_salt[..salt_len],
            &mut write_subkey[..kind.key_len()],
        );
        let write_channel = AeadChannel::new(kind, &write_subkey[..kind.key_len()], false)?;

        let write_wire_buf = BytesMut::with_capacity(salt_len + 8192);

        let read_channel = AeadChannel {
            cipher: read_cipher,
            nonce: read_nonce,
            pending_payload_len: None,
            is_ss2022: false,
        };

        let mut read_wire_buf = SlidingReadBuf::with_capacity(DEFAULT_BUFFER_SIZE);
        if !leftover_wire.is_empty() {
            read_wire_buf.extend_from_slice(&leftover_wire);
        }
        let mut read_plain_buf = SlidingReadBuf::with_capacity(initial_plain.len().max(256));
        if !initial_plain.is_empty() {
            read_plain_buf.extend_from_slice(&initial_plain);
        }

        Ok(Self {
            inner,
            read_state: SsReadState::AeadReady(read_channel),
            write_channel,
            pending_write_salt: Some((server_salt, salt_len)),
            ss2022_pending_first_write: None,
            ss2022_pending_client_first_write: None,
            read_wire_buf,
            read_plain_buf,
            write_wire_buf,
            write_offset: 0,
        })
    }

    /// Creates a client Classic AEAD stream whose `SOCKS5 TargetAddr` is held in an outer [`crate::deferred::DeferredWriteStream`]
    /// so `client_salt` + `AEAD(TargetAddr || first_payload)` coalesce into a single write.
    pub fn new_aead_client_deferred(
        inner: S,
        kind: AeadCipherKind,
        master_key: Vec<u8>,
        client_salt: &[u8],
    ) -> Result<Self> {
        let mut write_subkey = [0u8; 32];
        hkdf_sha1_ss_subkey(&master_key, client_salt, &mut write_subkey[..kind.key_len()]);
        let write_channel = AeadChannel::new(kind, &write_subkey[..kind.key_len()], false)?;

        let mut salt_arr = [0u8; 32];
        let salt_len = client_salt.len();
        salt_arr[..salt_len].copy_from_slice(client_salt);
        let write_wire_buf = BytesMut::with_capacity(salt_len + 8192);

        Ok(Self {
            inner,
            read_state: SsReadState::AeadWaitSalt { kind, master_key },
            write_channel,
            pending_write_salt: Some((salt_arr, salt_len)),
            ss2022_pending_first_write: None,
            ss2022_pending_client_first_write: None,
            read_wire_buf: SlidingReadBuf::with_capacity(DEFAULT_BUFFER_SIZE),
            read_plain_buf: SlidingReadBuf::with_capacity(256),
            write_wire_buf,
            write_offset: 0,
        })
    }

    pub fn new_aead_client(
        inner: S,
        kind: AeadCipherKind,
        master_key: Vec<u8>,
        client_salt: &[u8],
        initial_plain_header: &[u8],
    ) -> Result<Self> {
        let mut stream = Self::new_aead_client_deferred(inner, kind, master_key, client_salt)?;
        if !initial_plain_header.is_empty() {
            if let Some((salt_arr, salt_len)) = stream.pending_write_salt.take() {
                stream.write_wire_buf.extend_from_slice(&salt_arr[..salt_len]);
            }
            stream
                .write_channel
                .encode_chunks(initial_plain_header, &mut stream.write_wire_buf)?;
        }
        Ok(stream)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_ss2022_server(
        inner: S,
        kind: AeadCipherKind,
        u_psk: &[u8],
        request_salt: Vec<u8>,
        read_cipher: AeadCipher,
        read_nonce: Vec<u8>,
        initial_plain: BytesMut,
        leftover_wire: BytesMut,
    ) -> Result<Self> {
        let salt_len = kind.salt_len();
        let mut server_salt = vec![0u8; salt_len];
        rand::thread_rng().fill_bytes(&mut server_salt);
        let mut write_subkey = [0u8; 32];
        blake3_ss2022_session_subkey(u_psk, &server_salt, &mut write_subkey[..kind.key_len()]);
        let write_channel = AeadChannel::new(kind, &write_subkey[..kind.key_len()], true)?;

        let read_channel = AeadChannel {
            cipher: read_cipher,
            nonce: read_nonce,
            pending_payload_len: None,
            is_ss2022: true,
        };

        let mut read_wire_buf = SlidingReadBuf::with_capacity(DEFAULT_BUFFER_SIZE);
        if !leftover_wire.is_empty() {
            read_wire_buf.extend_from_slice(&leftover_wire);
        }
        let mut read_plain_buf = SlidingReadBuf::with_capacity(initial_plain.len().max(256));
        if !initial_plain.is_empty() {
            read_plain_buf.extend_from_slice(&initial_plain);
        }

        Ok(Self {
            inner,
            read_state: SsReadState::AeadReady(read_channel),
            write_channel,
            pending_write_salt: None,
            ss2022_pending_first_write: Some((server_salt, request_salt)),
            ss2022_pending_client_first_write: None,
            read_wire_buf,
            read_plain_buf,
            write_wire_buf: BytesMut::with_capacity(DEFAULT_BUFFER_SIZE),
            write_offset: 0,
        })
    }

    /// Creates a client SIP022 SS-2022 stream whose `[SOCKS5 TargetAddr || PadLen || Padding]` prefix is held
    /// in an outer [`crate::deferred::DeferredWriteStream`], coalescing the initial application payload directly
    /// into the SIP022 variable request header chunk in a single underlying write.
    pub fn new_ss2022_client_deferred(
        inner: S,
        kind: AeadCipherKind,
        u_psk: Vec<u8>,
        request_salt: Vec<u8>,
        eih_headers: Bytes,
    ) -> Result<Self> {
        let mut write_subkey = [0u8; 32];
        blake3_ss2022_session_subkey(&u_psk, &request_salt, &mut write_subkey[..kind.key_len()]);
        let write_channel = AeadChannel::new(kind, &write_subkey[..kind.key_len()], true)?;

        Ok(Self {
            inner,
            read_state: SsReadState::Ss2022ClientWaitRespHeader {
                kind,
                u_psk,
                request_salt: request_salt.clone(),
            },
            write_channel,
            pending_write_salt: None,
            ss2022_pending_first_write: None,
            ss2022_pending_client_first_write: Some(Ss2022PendingClientFirst {
                request_salt,
                eih_headers,
            }),
            read_wire_buf: SlidingReadBuf::with_capacity(DEFAULT_BUFFER_SIZE),
            read_plain_buf: SlidingReadBuf::with_capacity(256),
            write_wire_buf: BytesMut::with_capacity(DEFAULT_BUFFER_SIZE),
            write_offset: 0,
        })
    }

    pub fn new_ss2022_client(
        inner: S,
        kind: AeadCipherKind,
        u_psk: Vec<u8>,
        request_salt: Vec<u8>,
        eih_headers: &[u8],
        variable_header_plain: &[u8],
    ) -> Result<Self> {
        let mut stream = Self::new_ss2022_client_deferred(
            inner,
            kind,
            u_psk,
            request_salt,
            Bytes::copy_from_slice(eih_headers),
        )?;
        stream.encode_ss2022_client_first_frame_bytes(variable_header_plain)?;
        Ok(stream)
    }

    fn encode_ss2022_client_first_frame_bytes(&mut self, variable_header_plain: &[u8]) -> Result<usize> {
        let pending = self
            .ss2022_pending_client_first_write
            .take()
            .expect("ss2022 client first write pending");

        let take = variable_header_plain.len().min(0xFFFF);
        self.write_wire_buf
            .reserve(pending.request_salt.len() + pending.eih_headers.len() + 64 + take);
        self.write_wire_buf.extend_from_slice(&pending.request_salt);
        self.write_wire_buf.extend_from_slice(&pending.eih_headers);

        // Fixed header chunk: [Type=0 (1B)][Timestamp: u64 BE (8B)][VarHeaderLen: u16 BE (2B)] + 16B Tag
        let mut fixed_hdr = [0u8; 11];
        fixed_hdr[0] = 0x00;
        fixed_hdr[1..9].copy_from_slice(&unix_now_secs_u64().to_be_bytes());
        fixed_hdr[9..11].copy_from_slice(&(take as u16).to_be_bytes());
        let fixed_tag = self.write_channel.seal_inplace_next(&mut fixed_hdr)?;
        self.write_wire_buf.extend_from_slice(&fixed_hdr);
        self.write_wire_buf.extend_from_slice(&fixed_tag);

        // Variable header chunk: [SOCKS5Addr || PadLen || Padding || InitialPayload] + 16B Tag
        let var_start = self.write_wire_buf.len();
        self.write_wire_buf
            .extend_from_slice(&variable_header_plain[..take]);
        let var_tag = self
            .write_channel
            .seal_inplace_next(&mut self.write_wire_buf[var_start..])?;
        self.write_wire_buf.extend_from_slice(&var_tag);

        Ok(take)
    }

    #[inline]
    fn has_partial_frame(&self) -> bool {
        match &self.read_state {
            SsReadState::AeadReady(ch) => ch.pending_payload_len.is_some(),
            SsReadState::AeadWaitSalt { .. } | SsReadState::Ss2022ClientWaitRespHeader { .. } => {
                false
            }
        }
    }

    fn try_advance_read_state(&mut self, caller_buf: &mut ReadBuf<'_>) -> Result<bool> {
        match &mut self.read_state {
            SsReadState::AeadWaitSalt { kind, master_key } => {
                let salt_len = kind.salt_len();
                if self.read_wire_buf.len() < salt_len {
                    return Ok(false);
                }
                let mut subkey = [0u8; 32];
                hkdf_sha1_ss_subkey(
                    master_key,
                    &self.read_wire_buf.as_slice()[..salt_len],
                    &mut subkey[..kind.key_len()],
                );
                let channel = AeadChannel::new(*kind, &subkey[..kind.key_len()], false)?;
                self.read_wire_buf.consume(salt_len);
                self.read_state = SsReadState::AeadReady(channel);
                Ok(true)
            }
            SsReadState::Ss2022ClientWaitRespHeader {
                kind,
                u_psk,
                request_salt,
            } => {
                let salt_len = kind.salt_len();
                let fixed_plain_len = 1 + 8 + salt_len + 2;
                let min_needed = salt_len + fixed_plain_len + AEAD_TAG_LEN;
                if self.read_wire_buf.len() < min_needed {
                    return Ok(false);
                }

                // Stack-only peek (max 59 bytes <= 64) until both fixed header and first body arrive.
                let wire_slice = self.read_wire_buf.as_slice();
                let server_salt = &wire_slice[..salt_len];
                let mut subkey = [0u8; 32];
                blake3_ss2022_session_subkey(u_psk, server_salt, &mut subkey[..kind.key_len()]);
                let mut probe_channel = AeadChannel::new(*kind, &subkey[..kind.key_len()], true)?;
                let mut fixed_stack = [0u8; 64];
                let fixed_wire_len = fixed_plain_len + AEAD_TAG_LEN;
                fixed_stack[..fixed_wire_len]
                    .copy_from_slice(&wire_slice[salt_len..min_needed]);
                let fixed_plain =
                    probe_channel.open_inplace_next(&mut fixed_stack[..fixed_wire_len])?;
                if fixed_plain[0] != 0x01 {
                    bail!(
                        "invalid shadowsocks 2022 response stream type: {}",
                        fixed_plain[0]
                    );
                }
                let ts = u64::from_be_bytes(fixed_plain[1..9].try_into().unwrap());
                if !is_ss2022_timestamp_valid(ts, unix_now_secs_u64()) {
                    bail!("shadowsocks 2022 response timestamp out of range");
                }
                if &fixed_plain[9..9 + salt_len] != request_salt.as_slice() {
                    bail!("shadowsocks 2022 response request_salt mismatch");
                }
                let first_len = u16::from_be_bytes([
                    fixed_plain[9 + salt_len],
                    fixed_plain[10 + salt_len],
                ]) as usize;
                let total_first = min_needed + first_len + AEAD_TAG_LEN;
                if self.read_wire_buf.len() < total_first {
                    return Ok(false);
                }

                self.read_wire_buf.consume(min_needed);
                let body_frame = first_len + AEAD_TAG_LEN;
                let plain = probe_channel
                    .open_inplace_next(&mut self.read_wire_buf.as_mut_slice()[..body_frame])?;
                if self.read_plain_buf.is_empty() && caller_buf.remaining() > 0 {
                    let direct = plain.len().min(caller_buf.remaining());
                    caller_buf.put_slice(&plain[..direct]);
                    if direct < plain.len() {
                        self.read_plain_buf.extend_from_slice(&plain[direct..]);
                    }
                } else if !plain.is_empty() {
                    self.read_plain_buf.extend_from_slice(plain);
                }
                self.read_wire_buf.consume(body_frame);
                self.read_state = SsReadState::AeadReady(probe_channel);
                Ok(true)
            }
            SsReadState::AeadReady(channel) => channel.decode_next_chunk_in_place(
                &mut self.read_wire_buf,
                caller_buf,
                &mut self.read_plain_buf,
            ),
        }
    }
}

impl<S: AsyncWrite + Unpin> SsStream<S> {
    fn encode_ss2022_server_first_frame(&mut self, first_payload: &[u8]) -> Result<usize> {
        let (server_salt, request_salt) = self
            .ss2022_pending_first_write
            .take()
            .expect("ss2022 first server write pending");

        let take = first_payload.len().min(0xFFFF);
        self.write_wire_buf.extend_from_slice(&server_salt);

        // Server fixed response header: [Type=1 (1B)][Timestamp: u64 BE (8B)][RequestSalt (16/32B)][FirstLen: u16 BE (2B)]
        let fixed_start = self.write_wire_buf.len();
        self.write_wire_buf.put_u8(0x01);
        self.write_wire_buf.put_u64(unix_now_secs_u64());
        self.write_wire_buf.extend_from_slice(&request_salt);
        self.write_wire_buf.put_u16(take as u16);
        let fixed_tag = self
            .write_channel
            .seal_inplace_next(&mut self.write_wire_buf[fixed_start..])?;
        self.write_wire_buf.extend_from_slice(&fixed_tag);

        // Server first variable chunk (even if `take == 0` when shutting down without payload!)
        let body_start = self.write_wire_buf.len();
        self.write_wire_buf.extend_from_slice(&first_payload[..take]);
        let body_tag = self
            .write_channel
            .seal_inplace_next(&mut self.write_wire_buf[body_start..])?;
        self.write_wire_buf.extend_from_slice(&body_tag);

        Ok(take)
    }

    fn poll_drain_writes(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_offset < self.write_wire_buf.len() {
            let slice = &self.write_wire_buf[self.write_offset..];
            match Pin::new(&mut self.inner).poll_write(cx, slice) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "shadowsocks underlying stream write zero",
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

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SsStream<S> {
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

        let initial_filled = buf.filled().len();
        loop {
            if !this.read_plain_buf.is_empty() {
                let n = buf.remaining().min(this.read_plain_buf.len());
                buf.put_slice(&this.read_plain_buf.as_slice()[..n]);
                this.read_plain_buf.consume(n);
                return Poll::Ready(Ok(()));
            }

            if buf.filled().len() > initial_filled {
                return Poll::Ready(Ok(()));
            }

            match this.try_advance_read_state(buf) {
                Ok(true) => {
                    if buf.filled().len() > initial_filled {
                        return Poll::Ready(Ok(()));
                    }
                    continue;
                }
                Ok(false) => {}
                Err(e) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
                }
            }

            match this.read_wire_buf.poll_read_more(cx, &mut this.inner, 8192) {
                Poll::Ready(Ok(0)) => {
                    if this.read_wire_buf.is_empty() && !this.has_partial_frame() {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated shadowsocks frame at EOF",
                    )));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SsStream<S> {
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

        let consumed = if this.ss2022_pending_client_first_write.is_some() {
            this.encode_ss2022_client_first_frame_bytes(buf)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        } else if this.ss2022_pending_first_write.is_some() {
            this.encode_ss2022_server_first_frame(buf)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        } else {
            if let Some((salt_arr, salt_len)) = this.pending_write_salt.take() {
                this.write_wire_buf.extend_from_slice(&salt_arr[..salt_len]);
            }
            let take = buf.len().min(SS_AEAD_MAX_PAYLOAD_LEN);
            this.write_channel
                .encode_chunks(&buf[..take], &mut this.write_wire_buf)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            take
        };

        let _ = this.poll_drain_writes(cx)?;
        Poll::Ready(Ok(consumed))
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
        if this.ss2022_pending_first_write.is_some() {
            this.encode_ss2022_server_first_frame(&[])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        }
        match this.poll_drain_writes(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}
