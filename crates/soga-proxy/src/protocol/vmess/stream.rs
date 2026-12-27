use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use anyhow::Result;
use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex;

use super::body::{VMESS_MAX_CHUNK_PAYLOAD, VmessBodyCodec};
use super::header::{
    VmessRequestHeader, encode_aead_response_header, encode_legacy_md5_response_header,
};
use crate::buffer::{PooledBuf, SlidingReadBuf};
use crate::{AsyncDatagram, AsyncStream, BoxFuture, TargetAddr};

enum ClientRespState {
    Ready,
    Pending {
        req_body_key: [u8; 16],
        req_body_iv: [u8; 16],
        expected_resp_auth_v: u8,
        is_aead: bool,
        buf: SlidingReadBuf,
    },
}

/// Full duplex VMess body stream supporting server deferred
/// response-header coalescing, client [`SlidingReadBuf`] response-header verification, and [`PooledBuf`]
/// zero-stack-copy body framing.
pub struct VmessStream<S> {
    inner: S,
    reader: VmessBodyCodec,
    writer: VmessBodyCodec,
    read_wire_buf: PooledBuf,
    read_plain_buf: Bytes,
    read_eof: bool,
    server_pending_resp: Option<Vec<u8>>,
    write_wire_buf: BytesMut,
    write_offset: usize,
    eof_queued: bool,
    client_resp_state: ClientRespState,
}

impl<S> VmessStream<S> {
    /// Constructs a server-side `VmessStream` that coalesces the encrypted response header
    /// into the very first outbound write/flush.
    pub fn new_server_from_parts(inner: S, req: &VmessRequestHeader) -> Result<Self> {
        let (resp_key, resp_iv) = req.response_keys();
        let reader = VmessBodyCodec::with_auth_len_keys(
            req.security,
            req.options,
            &req.body_key,
            &req.body_iv,
            &req.body_key,
            &req.body_iv,
            true,
        )?;
        let mut writer = VmessBodyCodec::with_auth_len_keys(
            req.security,
            req.options,
            &resp_key,
            &resp_iv,
            &req.body_key,
            &req.body_iv,
            false,
        )?;
        let resp_hdr = if req.is_aead {
            encode_aead_response_header(&req.body_key, &req.body_iv, req.resp_auth_v, req.options)?
        } else if writer.is_aes128_cfb() {
            // Legacy MD5 response header + `aes-128-cfb` body share a single continuous CFB stream
            let mut hdr = vec![req.resp_auth_v, req.options, 0x00, 0x00];
            writer.apply_cfb_prefix_in_place(&mut hdr);
            hdr
        } else {
            encode_legacy_md5_response_header(
                &req.body_key,
                &req.body_iv,
                req.resp_auth_v,
                req.options,
            )?
        };

        let write_wire_buf = BytesMut::with_capacity(resp_hdr.len() + 4096);

        Ok(Self {
            inner,
            reader,
            writer,
            read_wire_buf: PooledBuf::acquire(16 * 1024),
            read_plain_buf: Bytes::new(),
            read_eof: false,
            server_pending_resp: Some(resp_hdr),
            write_wire_buf,
            write_offset: 0,
            eof_queued: false,
            client_resp_state: ClientRespState::Ready,
        })
    }

    /// Constructs a client-side `VmessStream` that parses the server's response header on first read.
    pub fn new_client_from_parts(inner: S, req: &VmessRequestHeader) -> Result<Self> {
        let (resp_key, resp_iv) = req.response_keys();
        let writer = VmessBodyCodec::with_auth_len_keys(
            req.security,
            req.options,
            &req.body_key,
            &req.body_iv,
            &req.body_key,
            &req.body_iv,
            false,
        )?;
        let reader = VmessBodyCodec::with_auth_len_keys(
            req.security,
            req.options,
            &resp_key,
            &resp_iv,
            &req.body_key,
            &req.body_iv,
            true,
        )?;

        Ok(Self {
            inner,
            reader,
            writer,
            read_wire_buf: PooledBuf::acquire(16 * 1024),
            read_plain_buf: Bytes::new(),
            read_eof: false,
            server_pending_resp: None,
            write_wire_buf: BytesMut::with_capacity(16 * 1024),
            write_offset: 0,
            eof_queued: false,
            client_resp_state: ClientRespState::Pending {
                req_body_key: req.body_key,
                req_body_iv: req.body_iv,
                expected_resp_auth_v: req.resp_auth_v,
                is_aead: req.is_aead,
                buf: SlidingReadBuf::with_capacity(64),
            },
        })
    }
}

impl<S: AsyncWrite + Unpin> VmessStream<S> {
    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_offset < self.write_wire_buf.len() {
            let slice = &self.write_wire_buf[self.write_offset..];
            let n = match Pin::new(&mut self.inner).poll_write(cx, slice) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess underlying stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            self.write_offset += n;
        }
        if !self.write_wire_buf.is_empty() {
            self.write_wire_buf.clear();
            self.write_offset = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> VmessStream<S> {
    fn poll_client_resp_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let ClientRespState::Pending {
            req_body_key,
            req_body_iv,
            expected_resp_auth_v,
            is_aead,
            buf: sbuf,
        } = &mut self.client_resp_state
        else {
            return Poll::Ready(Ok(()));
        };

        if *is_aead {
            match sbuf.poll_fill_exact(cx, &mut self.inner, 18) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
            let total_len = try_peek_aead_resp_total_len(
                req_body_key,
                req_body_iv,
                &sbuf.as_slice()[..18],
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

            match sbuf.poll_fill_exact(cx, &mut self.inner, total_len) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
            verify_aead_resp_slice(
                req_body_key,
                req_body_iv,
                *expected_resp_auth_v,
                &sbuf.as_slice()[..total_len],
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            sbuf.consume(total_len);
            if !sbuf.is_empty() {
                self.read_wire_buf.extend_from_slice(sbuf.as_slice());
            }
            self.client_resp_state = ClientRespState::Ready;
            Poll::Ready(Ok(()))
        } else {
            match sbuf.poll_fill_exact(cx, &mut self.inner, 4) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
            let total_len = peek_and_verify_legacy_resp_len(
                req_body_key,
                req_body_iv,
                *expected_resp_auth_v,
                &sbuf.as_slice()[..4],
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if total_len > 4 {
                match sbuf.poll_fill_exact(cx, &mut self.inner, total_len) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.reader.is_aes128_cfb() {
                // Advance `self.reader`'s continuous response CFB cipher past the legacy response header
                let mut hdr_copy = sbuf.as_slice()[..total_len].to_vec();
                self.reader.apply_cfb_prefix_in_place(&mut hdr_copy);
            }
            sbuf.consume(total_len);
            if !sbuf.is_empty() {
                self.read_wire_buf.extend_from_slice(sbuf.as_slice());
            }
            self.client_resp_state = ClientRespState::Ready;
            Poll::Ready(Ok(()))
        }
    }
}

fn try_peek_aead_resp_total_len(
    req_body_key: &[u8; 16],
    req_body_iv: &[u8; 16],
    enc_len18: &[u8],
) -> Result<usize> {
    use sha2::{Digest, Sha256};
    use soga_crypto::aead::{AEAD_TAG_LEN, AeadCipher, AeadCipherKind};

    let rk = Sha256::digest(req_body_key);
    let riv = Sha256::digest(req_body_iv);
    let len_key = super::vmess_kdf_16(&rk[..16], &[super::KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY]);
    let len_iv = super::vmess_kdf_12(&riv[..16], &[super::KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV]);
    let cipher = AeadCipher::new(AeadCipherKind::Aes128Gcm, &len_key)?;
    let plain = cipher.open(&len_iv, &[], enc_len18)?;
    let resp_len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
    if !(4..=1024).contains(&resp_len) {
        anyhow::bail!("unexpected vmess response header");
    }
    Ok(18 + resp_len + AEAD_TAG_LEN)
}

fn verify_aead_resp_slice(
    req_body_key: &[u8; 16],
    req_body_iv: &[u8; 16],
    expected_v: u8,
    full_slice: &[u8],
) -> Result<()> {
    use sha2::{Digest, Sha256};
    use soga_crypto::aead::{AeadCipher, AeadCipherKind};

    let rk = Sha256::digest(req_body_key);
    let riv = Sha256::digest(req_body_iv);
    let hdr_key = super::vmess_kdf_16(
        &rk[..16],
        &[super::KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY],
    );
    let hdr_iv = super::vmess_kdf_12(
        &riv[..16],
        &[super::KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV],
    );
    let cipher = AeadCipher::new(AeadCipherKind::Aes128Gcm, &hdr_key)?;
    let plain = cipher.open(&hdr_iv, &[], &full_slice[18..])?;
    if plain[0] != expected_v {
        anyhow::bail!("vmess response auth v mismatch");
    }
    let cmd_len = usize::from(plain[3]);
    if plain.len() < 4 + cmd_len {
        anyhow::bail!("vmess response header too short");
    }
    Ok(())
}

fn peek_and_verify_legacy_resp_len(
    req_body_key: &[u8; 16],
    req_body_iv: &[u8; 16],
    expected_v: u8,
    slice4: &[u8],
) -> Result<usize> {
    use md5::{Digest, Md5};
    use soga_crypto::stream::{StreamCipher, StreamCipherKind};

    let rk = Md5::digest(req_body_key);
    let riv = Md5::digest(req_body_iv);
    let mut cfb = StreamCipher::new_decryptor(StreamCipherKind::Aes128Cfb, &rk, &riv)?;
    let mut plain = [slice4[0], slice4[1], slice4[2], slice4[3]];
    cfb.apply_keystream(&mut plain);
    if plain[0] != expected_v {
        anyhow::bail!("legacy vmess response auth v mismatch");
    }
    Ok(4 + usize::from(plain[3]))
}

fn try_parse_client_resp_header(
    req_body_key: &[u8; 16],
    req_body_iv: &[u8; 16],
    expected_resp_auth_v: u8,
    is_aead: bool,
    buf: &[u8],
) -> Result<Option<usize>> {
    if is_aead {
        if buf.len() < 18 {
            return Ok(None);
        }
        let total_len = try_peek_aead_resp_total_len(req_body_key, req_body_iv, &buf[..18])?;
        if buf.len() < total_len {
            return Ok(None);
        }
        verify_aead_resp_slice(
            req_body_key,
            req_body_iv,
            expected_resp_auth_v,
            &buf[..total_len],
        )?;
        Ok(Some(total_len))
    } else {
        if buf.len() < 4 {
            return Ok(None);
        }
        let total_len =
            peek_and_verify_legacy_resp_len(req_body_key, req_body_iv, expected_resp_auth_v, &buf[..4])?;
        if buf.len() < total_len {
            return Ok(None);
        }
        Ok(Some(total_len))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VmessStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;

        if !matches!(this.client_resp_state, ClientRespState::Ready) {
            match this.poll_client_resp_header(cx) {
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
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }

            match this.reader.decode_chunk(&mut this.read_wire_buf) {
                Ok(Some(chunk)) => {
                    if chunk.is_empty() && this.reader.is_chunked() {
                        this.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.read_plain_buf = chunk;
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
                    if this.read_wire_buf.is_empty() && !this.reader.has_pending_frame() {
                        this.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated vmess body chunk at EOF",
                    )));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VmessStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.write_wire_buf.len() >= 32 * 1024 {
            match this.poll_drain_write_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if let Some(resp_hdr) = this.server_pending_resp.take() {
            this.write_wire_buf.extend_from_slice(&resp_hdr);
        }

        let take = buf.len().min(VMESS_MAX_CHUNK_PAYLOAD);
        if let Err(e) = this
            .writer
            .encode_payload(&buf[..take], &mut this.write_wire_buf)
        {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
        }

        // Attempt immediate non-blocking drain
        if let Poll::Ready(Err(e)) = this.poll_drain_write_buf(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some(resp_hdr) = this.server_pending_resp.take() {
            this.write_wire_buf.extend_from_slice(&resp_hdr);
        }
        match this.poll_drain_write_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some(resp_hdr) = this.server_pending_resp.take() {
            this.write_wire_buf.extend_from_slice(&resp_hdr);
        }
        if !this.eof_queued {
            if let Err(e) = this.writer.encode_eof(&mut this.write_wire_buf) {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e)));
            }
            this.eof_queued = true;
        }
        match this.poll_drain_write_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// VMess UDP-over-stream datagram adapter (`Cmd = 0x02`).
/// Each VMess chunk corresponds to one UDP datagram bound to the negotiated target destination.
pub struct VmessUdpDatagram<S> {
    target: TargetAddr,
    read_half: Mutex<VmessUdpReader<S>>,
    write_half: Mutex<VmessUdpWriter<S>>,
}

struct VmessUdpReader<R> {
    io: tokio::io::ReadHalf<R>,
    codec: VmessBodyCodec,
    wire_buf: PooledBuf,
    client_resp_pending: Option<([u8; 16], [u8; 16], u8, bool)>,
}

struct VmessUdpWriter<W> {
    io: tokio::io::WriteHalf<W>,
    codec: VmessBodyCodec,
    wire_buf: BytesMut,
}

impl<S: AsyncStream + 'static> VmessUdpDatagram<S> {
    pub fn new_server(inner: S, req: &VmessRequestHeader) -> Result<Self> {
        let (resp_key, resp_iv) = req.response_keys();
        let reader_codec = VmessBodyCodec::with_auth_len_keys(
            req.security,
            req.options,
            &req.body_key,
            &req.body_iv,
            &req.body_key,
            &req.body_iv,
            true,
        )?;
        let mut writer_codec = VmessBodyCodec::with_auth_len_keys(
            req.security,
            req.options,
            &resp_key,
            &resp_iv,
            &req.body_key,
            &req.body_iv,
            false,
        )?;
        let resp_hdr = if req.is_aead {
            encode_aead_response_header(&req.body_key, &req.body_iv, req.resp_auth_v, req.options)?
        } else if writer_codec.is_aes128_cfb() {
            let mut hdr = vec![req.resp_auth_v, req.options, 0x00, 0x00];
            writer_codec.apply_cfb_prefix_in_place(&mut hdr);
            hdr
        } else {
            encode_legacy_md5_response_header(
                &req.body_key,
                &req.body_iv,
                req.resp_auth_v,
                req.options,
            )?
        };

        let (rh, wh) = tokio::io::split(inner);
        let mut init_write_buf = BytesMut::with_capacity(resp_hdr.len() + 2048);
        init_write_buf.extend_from_slice(&resp_hdr);

        Ok(Self {
            target: req.target.clone(),
            read_half: Mutex::new(VmessUdpReader {
                io: rh,
                codec: reader_codec,
                wire_buf: PooledBuf::acquire(16 * 1024),
                client_resp_pending: None,
            }),
            write_half: Mutex::new(VmessUdpWriter {
                io: wh,
                codec: writer_codec,
                wire_buf: init_write_buf,
            }),
        })
    }

    pub fn new_client(inner: S, req: &VmessRequestHeader) -> Result<Self> {
        let (resp_key, resp_iv) = req.response_keys();
        let writer_codec = VmessBodyCodec::with_auth_len_keys(
            req.security,
            req.options,
            &req.body_key,
            &req.body_iv,
            &req.body_key,
            &req.body_iv,
            false,
        )?;
        let reader_codec = VmessBodyCodec::with_auth_len_keys(
            req.security,
            req.options,
            &resp_key,
            &resp_iv,
            &req.body_key,
            &req.body_iv,
            true,
        )?;
        let (rh, wh) = tokio::io::split(inner);

        Ok(Self {
            target: req.target.clone(),
            read_half: Mutex::new(VmessUdpReader {
                io: rh,
                codec: reader_codec,
                wire_buf: PooledBuf::acquire(16 * 1024),
                client_resp_pending: Some((
                    req.body_key,
                    req.body_iv,
                    req.resp_auth_v,
                    req.is_aead,
                )),
            }),
            write_half: Mutex::new(VmessUdpWriter {
                io: wh,
                codec: writer_codec,
                wire_buf: BytesMut::with_capacity(8192),
            }),
        })
    }
}

impl<S: AsyncStream + 'static> AsyncDatagram for VmessUdpDatagram<S> {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        _target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            // Never emit a 0-byte VMess EOF termination chunk on empty UDP packets,
            // and drop single oversized datagrams exceeding `VMESS_MAX_CHUNK_PAYLOAD` (`0x3f80`)
            // without terminating the entire UDP session.
            if payload.is_empty() || payload.len() > VMESS_MAX_CHUNK_PAYLOAD {
                return Ok(0);
            }
            let mut guard = self.write_half.lock().await;
            let VmessUdpWriter {
                io,
                codec,
                wire_buf,
            } = &mut *guard;
            codec
                .encode_chunk(payload, wire_buf)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            io.write_all(wire_buf).await?;
            wire_buf.clear();
            io.flush().await?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let mut guard = self.read_half.lock().await;
            loop {
                if let Some((body_key, body_iv, auth_v, is_aead)) = guard.client_resp_pending {
                    match try_parse_client_resp_header(
                        &body_key,
                        &body_iv,
                        auth_v,
                        is_aead,
                        &guard.wire_buf,
                    )
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                    {
                        Some(consumed) => {
                            let hdr_bytes = guard.wire_buf.split_to(consumed);
                            if !is_aead && guard.codec.is_aes128_cfb() {
                                let mut hdr_copy = hdr_bytes.to_vec();
                                guard.codec.apply_cfb_prefix_in_place(&mut hdr_copy);
                            }
                            guard.client_resp_pending = None;
                        }
                        None => {
                            let VmessUdpReader { io, wire_buf, .. } = &mut *guard;
                            wire_buf.reserve(4096);
                            let n = io.read_buf(&mut **wire_buf).await?;
                            if n == 0 {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "vmess udp underlying EOF",
                                ));
                            }
                            continue;
                        }
                    }
                }

                let VmessUdpReader {
                    io,
                    codec,
                    wire_buf,
                    ..
                } = &mut *guard;
                match codec
                    .decode_chunk(wire_buf)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                {
                    Some(pkt) => {
                        if pkt.is_empty() && codec.is_chunked() {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "vmess udp stream closed",
                            ));
                        }
                        return Ok((pkt, self.target.clone()));
                    }
                    None => {
                        wire_buf.reserve(4096);
                        let n = io.read_buf(&mut **wire_buf).await?;
                        if n == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "vmess udp underlying EOF",
                            ));
                        }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::protocol::vmess::{
        OPT_AUTHENTICATED_LENGTH, OPT_CHUNK_MASKING, OPT_CHUNK_STREAM, VMESS_VERSION,
        VmessCommand, VmessSecurity,
    };

    #[tokio::test]
    async fn test_vmess_stream_split_duplex64_concurrent_read_never_clobbers_write_waker() {
        let req = VmessRequestHeader {
            version: VMESS_VERSION,
            body_iv: [0x11u8; 16],
            body_key: [0x22u8; 16],
            resp_auth_v: 0x33,
            options: OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_AUTHENTICATED_LENGTH,
            security: VmessSecurity::Aes128Gcm,
            command: VmessCommand::Tcp,
            target: TargetAddr::new("waker.vmess.test", 443),
            is_aead: true,
        };

        let (c_raw, s_raw) = tokio::io::duplex(64);
        let mut cli = VmessStream::new_client_from_parts(c_raw, &req).unwrap();
        let srv = VmessStream::new_server_from_parts(s_raw, &req).unwrap();
        let (mut srv_rd, mut srv_wr) = tokio::io::split(srv);

        let large = vec![0x4Au8; 8192];
        let expected = large.clone();

        let (tx, rx) = tokio::sync::oneshot::channel();
        let w_task = tokio::spawn(async move {
            let _ = tx.send(());
            srv_wr.write_all(&large).await.unwrap();
            srv_wr.flush().await.unwrap();
            srv_wr.shutdown().await.unwrap();
        });
        rx.await.unwrap();
        tokio::task::yield_now().await;

        let r_task = tokio::spawn(async move {
            let mut got = [0u8; 6];
            srv_rd.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"uplink");
        });
        tokio::task::yield_now().await;

        cli.write_all(b"uplink").await.unwrap();
        cli.flush().await.unwrap();
        r_task.await.unwrap();

        let mut downloaded = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), cli.read_to_end(&mut downloaded))
            .await
            .expect("VmessStream split write task deadlocked on clobbered write_waker")
            .unwrap();
        w_task.await.unwrap();
        assert_eq!(downloaded, expected);
    }

    #[tokio::test]
    async fn test_vmess_single_task_backpressure_never_self_wakes_and_auth_len_padding_plus_cfb() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Wake, Waker};
        use crate::protocol::vmess::OPT_GLOBAL_PADDING;

        struct CountingWaker(AtomicUsize);
        impl Wake for CountingWaker {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        // 1. P1: Single-task poll_write (backpressured) + poll_read (idle) MUST NOT self-wake!
        let req_p1 = VmessRequestHeader {
            version: VMESS_VERSION,
            body_iv: [0x31u8; 16],
            body_key: [0x42u8; 16],
            resp_auth_v: 0x55,
            options: OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING | OPT_AUTHENTICATED_LENGTH,
            security: VmessSecurity::Aes128Gcm,
            command: VmessCommand::Tcp,
            target: TargetAddr::new("p1.vmess.test", 443),
            is_aead: true,
        };
        let (_c_idle, s_backpressured) = tokio::io::duplex(64);
        let mut srv_p1 = VmessStream::new_server_from_parts(s_backpressured, &req_p1).unwrap();
        let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);

        // Queue 4 KiB into `srv_p1` so `write_wire_buf` remains non-empty on `duplex(64)`
        let big = vec![0xABu8; 4096];
        assert!(matches!(Pin::new(&mut srv_p1).poll_write(&mut cx, &big), Poll::Ready(Ok(4096))));
        assert!(matches!(Pin::new(&mut srv_p1).poll_flush(&mut cx), Poll::Pending));
        let before = counter.0.load(Ordering::SeqCst);
        let mut rbuf_arr = [0u8; 128];
        let mut rbuf = ReadBuf::new(&mut rbuf_arr);
        assert!(matches!(Pin::new(&mut srv_p1).poll_read(&mut cx, &mut rbuf), Poll::Pending));
        assert_eq!(counter.0.load(Ordering::SeqCst), before, "poll_read must not self-wake on pending write_wire_buf");

        // 2. #88: Multi-chunk `OPT_GLOBAL_PADDING | OPT_CHUNK_MASKING | OPT_AUTHENTICATED_LENGTH` roundtrip!
        let payload_50k: Vec<u8> = (0..50_000usize).map(|i| (i % 251) as u8).collect();
        let (c_al, s_al) = tokio::io::duplex(128 * 1024);
        let mut cli_al = VmessStream::new_client_from_parts(c_al, &req_p1).unwrap();
        let mut srv_al = VmessStream::new_server_from_parts(s_al, &req_p1).unwrap();
        let exp_al = payload_50k.clone();
        let srv_t = tokio::spawn(async move {
            let mut up = Vec::new();
            srv_al.read_to_end(&mut up).await.unwrap();
            assert_eq!(up, exp_al);
            srv_al.write_all(&up).await.unwrap();
            srv_al.shutdown().await.unwrap();
        });
        cli_al.write_all(&payload_50k).await.unwrap();
        cli_al.shutdown().await.unwrap();
        let mut down_al = Vec::new();
        cli_al.read_to_end(&mut down_al).await.unwrap();
        assert_eq!(down_al, payload_50k);
        srv_t.await.unwrap();

        // 3. #121: `VmessSecurity::Aes128Cfb` multi-chunk roundtrip in BOTH AEAD-header and legacy-MD5 modes!
        for is_aead in [true, false] {
            let req_cfb = VmessRequestHeader {
                version: VMESS_VERSION,
                body_iv: [0x61u8; 16],
                body_key: [0x72u8; 16],
                resp_auth_v: 0x88,
                options: OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING,
                security: VmessSecurity::Aes128Cfb,
                command: VmessCommand::Tcp,
                target: TargetAddr::new("cfb.vmess.test", 443),
                is_aead,
            };
            let (c_cfb, s_cfb) = tokio::io::duplex(128 * 1024);
            let mut cli_cfb = VmessStream::new_client_from_parts(c_cfb, &req_cfb).unwrap();
            let mut srv_cfb = VmessStream::new_server_from_parts(s_cfb, &req_cfb).unwrap();
            let data_cfb: Vec<u8> = (0..40_000usize).map(|i| ((i * 7) & 0xFF) as u8).collect();
            let exp_cfb = data_cfb.clone();
            let st = tokio::spawn(async move {
                let mut got = Vec::new();
                srv_cfb.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, exp_cfb);
                srv_cfb.write_all(&got).await.unwrap();
                srv_cfb.shutdown().await.unwrap();
            });
            cli_cfb.write_all(&data_cfb).await.unwrap();
            cli_cfb.shutdown().await.unwrap();
            let mut reply_cfb = Vec::new();
            cli_cfb.read_to_end(&mut reply_cfb).await.unwrap();
            assert_eq!(reply_cfb, data_cfb);
            st.await.unwrap();
        }
    }
}
