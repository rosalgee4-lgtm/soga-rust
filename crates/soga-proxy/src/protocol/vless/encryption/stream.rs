use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use anyhow::{Result, bail};
use bytes::{Bytes, BytesMut};
use soga_crypto::aead::{AEAD_TAG_LEN, AeadCipher, AeadCipherKind, increment_nonce_be};
use soga_crypto::stream::StreamCipher;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::buffer::PooledBuf;
/// Maximum plaintext bytes per written record (: `0x2000`).
pub const VLESS_ENC_MAX_RECORD_PLAINTEXT: usize = 0x2000;

/// Maximum plaintext bytes accepted per received record (: `clen - 17 < 0x40F0`,
/// i.e., `17 <= clen <= 16640`, so `1 <= plaintext <= 16624`).
pub const VLESS_ENC_MAX_RECORD_READ_PLAINTEXT: usize = 0x40F0;

pub const VLESS_ENC_RECORD_HEADER_PREFIX: [u8; 3] = [0x17, 0x03, 0x03];

/// Lazy pre-record state awaited by a client on first `poll_read` ().
pub enum PendingClientReadState {
    /// 0-RTT client waiting for the 16-byte `server_iv`, after which server records
    /// begin immediately with no server padding.
    ZeroRttServerRandom {
        joint_96: [u8; 96],
        cipher_kind: AeadCipherKind,
        use_random_xor: bool,
        buf: BytesMut,
    },
    /// 1-RTT client waiting for the AEAD-sealed server padding body (`pad_len + 16` bytes,
    /// ) after `server_pad_len` was already opened synchronously during handshake.
    OneRttSkipServerPadding {
        pad_len: usize,
        buf: BytesMut,
    },
}

/// Post-Quantum VLESS Native Encryption AEAD record stream.
///
/// Frames application data into `[0x17, 0x03, 0x03, CipherLen: u16 BE][AEAD_Ciphertext + 16B Tag]`
/// with plaintext 5-byte AAD, big-endian 12B nonces, and optional stateful `Aes256Ctr` 5-byte
/// record header XOR obfuscation (`xor_mode == Random`).
pub struct VlessEncryptedStream<S> {
    inner: S,
    read_aead: AeadCipher,
    read_nonce: [u8; 12],
    read_hdr_xor: Option<StreamCipher>,
    write_aead: AeadCipher,
    write_nonce: [u8; 12],
    write_hdr_xor: Option<StreamCipher>,
    read_wire_buf: PooledBuf,
    read_plain_buf: Bytes,
    pending_record_header: Option<([u8; 5], usize)>,
    write_wire_buf: BytesMut,
    write_offset: usize,
    pending_client_read: Option<PendingClientReadState>,
}

impl<S> VlessEncryptedStream<S> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        inner: S,
        read_aead: AeadCipher,
        read_nonce: [u8; 12],
        read_hdr_xor: Option<StreamCipher>,
        write_aead: AeadCipher,
        write_nonce: [u8; 12],
        write_hdr_xor: Option<StreamCipher>,
        prefilled_wire: BytesMut,
        initial_write_prefix: BytesMut,
        pending_client_read: Option<PendingClientReadState>,
    ) -> Self {
        let mut pooled_wire = PooledBuf::acquire(16 * 1024);
        if !prefilled_wire.is_empty() {
            pooled_wire.extend_from_slice(&prefilled_wire);
        }
        Self {
            inner,
            read_aead,
            read_nonce,
            read_hdr_xor,
            write_aead,
            write_nonce,
            write_hdr_xor,
            read_wire_buf: pooled_wire,
            read_plain_buf: Bytes::new(),
            pending_record_header: None,
            write_wire_buf: initial_write_prefix,
            write_offset: 0,
            pending_client_read,
        }
    }

    fn encode_record(&mut self, plaintext: &[u8]) -> Result<()> {
        let cipher_len = plaintext.len() + AEAD_TAG_LEN;
        if cipher_len > usize::from(u16::MAX) {
            bail!("vless encryption record too large: {cipher_len}");
        }
        let len_be = (cipher_len as u16).to_be_bytes();
        let plain_hdr = [
            VLESS_ENC_RECORD_HEADER_PREFIX[0],
            VLESS_ENC_RECORD_HEADER_PREFIX[1],
            VLESS_ENC_RECORD_HEADER_PREFIX[2],
            len_be[0],
            len_be[1],
        ];

        increment_nonce_be(&mut self.write_nonce);
        let hdr_pos = self.write_wire_buf.len();
        self.write_wire_buf.extend_from_slice(&plain_hdr);
        let body_pos = self.write_wire_buf.len();
        self.write_wire_buf.extend_from_slice(plaintext);

        let tag = self.write_aead.seal_in_place_separate_tag(
            &self.write_nonce,
            &plain_hdr,
            &mut self.write_wire_buf[body_pos..],
        )?;
        self.write_wire_buf.extend_from_slice(&tag);

        if let Some(xor_stream) = &mut self.write_hdr_xor {
            xor_stream.apply_keystream(&mut self.write_wire_buf[hdr_pos..hdr_pos + 5]);
        }
        Ok(())
    }

    fn try_decode_record(&mut self) -> Result<Option<Bytes>> {
        let (plain_hdr, cipher_len) = match self.pending_record_header {
            Some(pair) => pair,
            None => {
                if self.read_wire_buf.len() < 5 {
                    return Ok(None);
                }
                let raw5 = self.read_wire_buf.split_to(5);
                let mut hdr = [raw5[0], raw5[1], raw5[2], raw5[3], raw5[4]];
                if let Some(xor_stream) = &mut self.read_hdr_xor {
                    xor_stream.apply_keystream(&mut hdr);
                }
                let clen = u16::from_be_bytes([hdr[3], hdr[4]]);
                // : require prefix `[0x17, 0x03, 0x03]` and `clen.wrapping_sub(17) < 0x40F0`
                // (`17 <= clen <= 16640`).
                if hdr[0..3] != VLESS_ENC_RECORD_HEADER_PREFIX
                    || clen.wrapping_sub(17) >= (VLESS_ENC_MAX_RECORD_READ_PLAINTEXT as u16)
                {
                    bail!("invalid vless encryption recordhead length");
                }
                let clen_usize = usize::from(clen);
                self.pending_record_header = Some((hdr, clen_usize));
                (hdr, clen_usize)
            }
        };

        if self.read_wire_buf.len() < cipher_len {
            return Ok(None);
        }

        self.pending_record_header = None;
        let mut record_body = self.read_wire_buf.split_to(cipher_len);
        increment_nonce_be(&mut self.read_nonce);
        let pt_len = self
            .read_aead
            .open_in_place(&self.read_nonce, &plain_hdr, &mut record_body)?
            .len();
        record_body.truncate(pt_len);
        Ok(Some(record_body.freeze()))
    }
}

impl<S: AsyncWrite + Unpin> VlessEncryptedStream<S> {
    fn poll_drain_writes(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_offset < self.write_wire_buf.len() {
            let slice = &self.write_wire_buf[self.write_offset..];
            match Pin::new(&mut self.inner).poll_write(cx, slice) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vless encrypted stream write zero",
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

impl<S: AsyncRead + Unpin> VlessEncryptedStream<S> {
    fn poll_pending_client_read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let Some(pending) = &mut self.pending_client_read else {
                return Poll::Ready(Ok(()));
            };

            match pending {
                PendingClientReadState::ZeroRttServerRandom {
                    joint_96,
                    cipher_kind,
                    use_random_xor,
                    buf,
                } => {
                    if buf.len() >= 16 {
                        let iv_bytes = buf.split_to(16);
                        let mut server_iv = [0u8; 16];
                        server_iv.copy_from_slice(&iv_bytes);

                        let s2c_aead = super::derive_vless_aead(*cipher_kind, &server_iv, joint_96)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        let s2c_hdr_xor = if *use_random_xor {
                            Some(
                                super::new_vless_xor_stream(joint_96, &server_iv)
                                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
                            )
                        } else {
                            None
                        };
                        self.read_aead = s2c_aead;
                        self.read_nonce = [0u8; 12];
                        self.read_hdr_xor = s2c_hdr_xor;

                        let leftover = std::mem::take(buf);
                        if !leftover.is_empty() {
                            self.read_wire_buf.extend_from_slice(&leftover);
                        }
                        self.pending_client_read = None;
                        return Poll::Ready(Ok(()));
                    }
                }
                PendingClientReadState::OneRttSkipServerPadding { pad_len, buf } => {
                    let need = *pad_len;
                    if buf.len() >= need {
                        let sealed_pad = buf.split_to(need);
                        super::aead_open_next_nonce(
                            &self.read_aead,
                            &mut self.read_nonce,
                            &sealed_pad,
                        )
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

                        let leftover = std::mem::take(buf);
                        if !leftover.is_empty() {
                            self.read_wire_buf.extend_from_slice(&leftover);
                        }
                        self.pending_client_read = None;
                        return Poll::Ready(Ok(()));
                    }
                }
            }

            let dst_buf = match &mut self.pending_client_read {
                Some(PendingClientReadState::ZeroRttServerRandom { buf, .. })
                | Some(PendingClientReadState::OneRttSkipServerPadding { buf, .. }) => buf,
                None => return Poll::Ready(Ok(())),
            };
            dst_buf.reserve(4096);
            match tokio_util::io::poll_read_buf(Pin::new(&mut self.inner), cx, dst_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF before vless encryption handshake completed",
                    )));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VlessEncryptedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.write_wire_buf.is_empty()
            && let Poll::Ready(Ok(())) = this.poll_drain_writes(cx)
        {
            let _ = Pin::new(&mut this.inner).poll_flush(cx);
        }

        if this.pending_client_read.is_some() {
            match this.poll_pending_client_read(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        loop {
            if !this.read_plain_buf.is_empty() {
                let n = buf.remaining().min(this.read_plain_buf.len());
                buf.put_slice(&this.read_plain_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }

            match this.try_decode_record() {
                Ok(Some(plain)) => {
                    if plain.is_empty() {
                        continue;
                    }
                    this.read_plain_buf = plain;
                    continue;
                }
                Ok(None) => {}
                Err(e) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
                }
            }

            this.read_wire_buf.reserve(8192);
            match tokio_util::io::poll_read_buf(
                Pin::new(&mut this.inner),
                cx,
                &mut *this.read_wire_buf,
            ) {
                Poll::Ready(Ok(0)) => {
                    if this.read_wire_buf.is_empty() && this.pending_record_header.is_none() {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated vless encrypted record at EOF",
                    )));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VlessEncryptedStream<S> {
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

        let mut remaining = buf.len().min(0x4000);
        let total = remaining;
        let mut offset = 0usize;
        while remaining > 0 {
            let chunk = remaining.min(VLESS_ENC_MAX_RECORD_PLAINTEXT);
            this.encode_record(&buf[offset..offset + chunk])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            offset += chunk;
            remaining -= chunk;
        }

        let _ = this.poll_drain_writes(cx)?;
        Poll::Ready(Ok(total))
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
        match this.poll_drain_writes(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}
