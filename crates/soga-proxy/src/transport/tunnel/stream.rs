use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use anyhow::{Result, bail};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use rand::RngCore;
use soga_crypto::aead::{
    AEAD_TAG_LEN, AeadCipher, AeadCipherKind, evp_bytes_to_key_md5, hkdf_sha1_ss_subkey,
    increment_nonce_le,
};
use soga_crypto::stream::{StreamCipher, StreamCipherKind};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::derive_tunnel_key_digest;
use crate::BoxStream;

const MAX_AEAD_PAYLOAD_CHUNK: usize = 0x3FFF;

/// Encryption suite applied to the inner relay tunnel stream (`tunnel_method`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelCipherMethod {
    None,
    Aead(AeadCipherKind),
    Stream(StreamCipherKind),
}

impl TunnelCipherMethod {
    /// Parses `tunnel_method` matching: strictly the 4 Classic AEAD ciphers
    /// (`aes-128-gcm`, `aes-192-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`), all 24 legacy stream
    /// ciphers, and `none` (rejecting `xchacha20-ietf-poly1305` and SS-2022 methods).
    pub fn from_name(name: &str) -> Result<Self> {
        let trimmed = name.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("plain")
        {
            return Ok(Self::None);
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "aes-128-gcm" => return Ok(Self::Aead(AeadCipherKind::Aes128Gcm)),
            "aes-192-gcm" => return Ok(Self::Aead(AeadCipherKind::Aes192Gcm)),
            "aes-256-gcm" => return Ok(Self::Aead(AeadCipherKind::Aes256Gcm)),
            "chacha20-ietf-poly1305" => return Ok(Self::Aead(AeadCipherKind::ChaCha20Poly1305)),
            _ => {}
        }
        if let Some(sc) = StreamCipherKind::from_name(trimmed) {
            if sc == StreamCipherKind::None {
                return Ok(Self::None);
            }
            return Ok(Self::Stream(sc));
        }
        bail!("unsupported tunnel cipher method '{trimmed}'")
    }
}

enum ReadCipherState {
    Plain,
    AeadUninit {
        kind: AeadCipherKind,
        master_key: Vec<u8>,
    },
    AeadReady {
        cipher: AeadCipher,
        nonce: Vec<u8>,
        pending_len: Option<usize>,
    },
    StreamUninit {
        kind: StreamCipherKind,
        master_key: Vec<u8>,
    },
    StreamReady {
        cipher: StreamCipher,
    },
}

enum WriteCipherState {
    Plain,
    AeadUninit {
        kind: AeadCipherKind,
        master_key: Vec<u8>,
    },
    AeadReady {
        cipher: AeadCipher,
        nonce: Vec<u8>,
    },
    StreamUninit {
        kind: StreamCipherKind,
        master_key: Vec<u8>,
    },
    StreamReady {
        cipher: StreamCipher,
    },
}

/// Encrypted relay tunnel stream supporting AEAD (`[Salt][EncLen(2B)+Tag(16B)][EncData+Tag(16B)]`),
/// all 24 `soga-crypto` stream ciphers (`[IV][Keystream]`), and `none`.
pub struct TunnelCipherStream<S = BoxStream> {
    inner: S,
    read_state: ReadCipherState,
    write_state: WriteCipherState,
    read_raw: BytesMut,
    decoded_queue: VecDeque<Bytes>,
    write_buf: BytesMut,
    write_waker: Option<Waker>,
    eof: bool,
}

impl<S> TunnelCipherStream<S> {
    pub fn new(inner: S, method: TunnelCipherMethod, password: &str) -> Self {
        let (read_state, write_state) = match method {
            TunnelCipherMethod::None => (ReadCipherState::Plain, WriteCipherState::Plain),
            TunnelCipherMethod::Aead(kind) => {
                let mk = evp_bytes_to_key_md5(password.as_bytes(), kind.key_len());
                (
                    ReadCipherState::AeadUninit {
                        kind,
                        master_key: mk.clone(),
                    },
                    WriteCipherState::AeadUninit {
                        kind,
                        master_key: mk,
                    },
                )
            }
            TunnelCipherMethod::Stream(kind) => {
                let mk = evp_bytes_to_key_md5(password.as_bytes(), kind.key_len());
                (
                    ReadCipherState::StreamUninit {
                        kind,
                        master_key: mk.clone(),
                    },
                    WriteCipherState::StreamUninit {
                        kind,
                        master_key: mk,
                    },
                )
            }
        };

        Self {
            inner,
            read_state,
            write_state,
            read_raw: BytesMut::with_capacity(16 * 1024),
            decoded_queue: VecDeque::new(),
            write_buf: BytesMut::with_capacity(16 * 1024),
            write_waker: None,
            eof: false,
        }
    }

    #[inline]
    fn set_write_waker(&mut self, waker: &Waker) {
        if !self.write_waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            self.write_waker = Some(waker.clone());
        }
    }

    fn poll_drain_write_buf(
        &mut self,
        cx: &mut Context<'_>,
        zero_msg: &'static str,
    ) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while !self.write_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, zero_msg)));
                }
                Poll::Ready(Ok(n)) => self.write_buf.advance(n),
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// Sends the 17-byte client tunnel outer authentication header (`[MD5(password): 16B][net_type: 1B]`)
/// and wraps `stream` in a [`TunnelCipherStream`].
pub async fn client_handshake_tunnel(
    mut stream: BoxStream,
    password: &str,
    net_type: u8,
    method: TunnelCipherMethod,
) -> Result<BoxStream> {
    let token = derive_tunnel_key_digest(password)?;
    let mut hdr = [0u8; 17];
    hdr[..16].copy_from_slice(&token);
    hdr[16] = net_type;
    stream.write_all(&hdr).await?;
    stream.flush().await?;
    Ok(Box::new(TunnelCipherStream::new(stream, method, password)))
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TunnelCipherStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if matches!(this.read_state, ReadCipherState::Plain) {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if let Some(front) = this.decoded_queue.front_mut() {
                let take = front.len().min(buf.remaining());
                buf.put_slice(&front[..take]);
                front.advance(take);
                if front.is_empty() {
                    this.decoded_queue.pop_front();
                }
                return Poll::Ready(Ok(()));
            }

            if this.eof {
                return Poll::Ready(Ok(()));
            }

            // Drive cipher state machine on buffered raw bytes
            let mut need_more_wire = false;
            match &mut this.read_state {
                ReadCipherState::Plain => unreachable!(),
                ReadCipherState::AeadUninit { kind, master_key } => {
                    let salt_len = kind.salt_len();
                    if this.read_raw.len() < salt_len {
                        need_more_wire = true;
                    } else {
                        let salt = this.read_raw.split_to(salt_len);
                        let mut subkey = vec![0u8; kind.key_len()];
                        hkdf_sha1_ss_subkey(master_key, &salt, &mut subkey);
                        let cipher = AeadCipher::new(*kind, &subkey)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        let nonce = vec![0u8; kind.nonce_len()];
                        this.read_state = ReadCipherState::AeadReady {
                            cipher,
                            nonce,
                            pending_len: None,
                        };
                        continue;
                    }
                }
                ReadCipherState::AeadReady {
                    cipher,
                    nonce,
                    pending_len,
                } => loop {
                    if pending_len.is_none() {
                        if this.read_raw.len() < 2 + AEAD_TAG_LEN {
                            need_more_wire = true;
                            break;
                        }
                        let mut len_block = this.read_raw.split_to(2 + AEAD_TAG_LEN);
                        let plain_len = cipher
                            .open_in_place(nonce, &[], &mut len_block)
                            .map_err(|_| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "tunnel AEAD length tag authentication failed",
                                )
                            })?;
                        increment_nonce_le(nonce);
                        let frame_len =
                            (u16::from_be_bytes([plain_len[0], plain_len[1]]) & 0x3FFF) as usize;
                        *pending_len = Some(frame_len);
                    }

                    let frame_len = pending_len.unwrap();
                    if this.read_raw.len() < frame_len + AEAD_TAG_LEN {
                        need_more_wire = true;
                        break;
                    }
                    *pending_len = None;
                    let mut payload_block = this.read_raw.split_to(frame_len + AEAD_TAG_LEN);
                    cipher
                        .open_in_place(nonce, &[], &mut payload_block)
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "tunnel AEAD payload authentication failed",
                            )
                        })?;
                    increment_nonce_le(nonce);
                    payload_block.truncate(frame_len);
                    if !payload_block.is_empty() {
                        this.decoded_queue.push_back(payload_block.freeze());
                    }
                },
                ReadCipherState::StreamUninit { kind, master_key } => {
                    let iv_len = kind.iv_len();
                    if this.read_raw.len() < iv_len {
                        need_more_wire = true;
                    } else {
                        let iv = this.read_raw.split_to(iv_len);
                        let cipher = StreamCipher::new_decryptor(*kind, master_key, &iv)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        this.read_state = ReadCipherState::StreamReady { cipher };
                        continue;
                    }
                }
                ReadCipherState::StreamReady { cipher } => {
                    if this.read_raw.is_empty() {
                        need_more_wire = true;
                    } else {
                        let mut chunk = this.read_raw.split();
                        cipher
                            .try_apply(&mut chunk)
                            .map_err(|e| io::Error::other(e.to_string()))?;
                        this.decoded_queue.push_back(chunk.freeze());
                    }
                }
            }

            if !this.decoded_queue.is_empty() {
                continue;
            }

            if need_more_wire {
                let mut tmp = [0u8; 8192];
                let mut rb = ReadBuf::new(&mut tmp);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let filled = rb.filled();
                        if filled.is_empty() {
                            if !this.read_raw.is_empty() {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "truncated encrypted tunnel frame at EOF",
                                )));
                            }
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        this.read_raw.extend_from_slice(filled);
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TunnelCipherStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if matches!(this.write_state, WriteCipherState::Plain) {
            return match Pin::new(&mut this.inner).poll_write(cx, buf) {
                Poll::Pending => {
                    this.set_write_waker(cx.waker());
                    Poll::Pending
                }
                Poll::Ready(res) => {
                    this.write_waker = None;
                    Poll::Ready(res)
                }
            };
        }

        if !this.write_buf.is_empty() {
            match this.poll_drain_write_buf(cx, "tunnel cipher stream write zero") {
                Poll::Pending => {
                    this.set_write_waker(cx.waker());
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    this.write_waker = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {}
            }
        }

        if buf.is_empty() {
            this.write_waker = None;
            return Poll::Ready(Ok(0));
        }

        // Initialize outbound Salt or IV on first write
        match &this.write_state {
            WriteCipherState::Plain
            | WriteCipherState::AeadReady { .. }
            | WriteCipherState::StreamReady { .. } => {}
            WriteCipherState::AeadUninit { kind, master_key } => {
                let mut salt = vec![0u8; kind.salt_len()];
                rand::thread_rng().fill_bytes(&mut salt);
                let mut subkey = vec![0u8; kind.key_len()];
                hkdf_sha1_ss_subkey(master_key, &salt, &mut subkey);
                let cipher = AeadCipher::new(*kind, &subkey)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                let nonce = vec![0u8; kind.nonce_len()];
                this.write_buf.extend_from_slice(&salt);
                this.write_state = WriteCipherState::AeadReady { cipher, nonce };
            }
            WriteCipherState::StreamUninit { kind, master_key } => {
                let mut iv = vec![0u8; kind.iv_len()];
                rand::thread_rng().fill_bytes(&mut iv);
                let cipher = StreamCipher::new_encryptor(*kind, master_key, &iv)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                this.write_buf.extend_from_slice(&iv);
                this.write_state = WriteCipherState::StreamReady { cipher };
            }
        }

        let take = buf.len().min(MAX_AEAD_PAYLOAD_CHUNK);
        match &mut this.write_state {
            WriteCipherState::Plain
            | WriteCipherState::AeadUninit { .. }
            | WriteCipherState::StreamUninit { .. } => {
                unreachable!()
            }
            WriteCipherState::AeadReady { cipher, nonce } => {
                let mut len_bytes = (take as u16).to_be_bytes();
                let len_tag = cipher
                    .seal_in_place(nonce, &[], &mut len_bytes)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                increment_nonce_le(nonce);

                this.write_buf
                    .reserve(2 + AEAD_TAG_LEN + take + AEAD_TAG_LEN);
                this.write_buf.put_slice(&len_bytes);
                this.write_buf.put_slice(&len_tag);

                let start = this.write_buf.len();
                this.write_buf.put_slice(&buf[..take]);
                let data_tag = cipher
                    .seal_in_place(nonce, &[], &mut this.write_buf[start..start + take])
                    .map_err(|e| io::Error::other(e.to_string()))?;
                increment_nonce_le(nonce);
                this.write_buf.put_slice(&data_tag);
            }
            WriteCipherState::StreamReady { cipher } => {
                let start = this.write_buf.len();
                this.write_buf.extend_from_slice(&buf[..take]);
                if let Err(e) = cipher.try_apply(&mut this.write_buf[start..start + take]) {
                    this.write_buf.truncate(start);
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
            }
        }

        if let Poll::Ready(Err(e)) =
            this.poll_drain_write_buf(cx, "tunnel cipher stream write zero")
        {
            this.write_waker = None;
            return Poll::Ready(Err(e));
        }
        this.write_waker = None;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write_buf(cx, "tunnel cipher stream flush zero") {
            Poll::Pending => {
                this.set_write_waker(cx.waker());
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => {
                this.write_waker = None;
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(())) => {}
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => {
                this.set_write_waker(cx.waker());
                Poll::Pending
            }
            Poll::Ready(res) => {
                this.write_waker = None;
                Poll::Ready(res)
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut this = self;
        match this.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let this_mut = this.get_mut();
        match Pin::new(&mut this_mut.inner).poll_shutdown(cx) {
            Poll::Pending => {
                this_mut.set_write_waker(cx.waker());
                Poll::Pending
            }
            Poll::Ready(res) => {
                this_mut.write_waker = None;
                Poll::Ready(res)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tunnel_cipher_method_classic_aead_and_stream_convergence() {
        assert_eq!(
            TunnelCipherMethod::from_name("aes-128-gcm").unwrap(),
            TunnelCipherMethod::Aead(AeadCipherKind::Aes128Gcm)
        );
        assert_eq!(
            TunnelCipherMethod::from_name("aes-192-gcm").unwrap(),
            TunnelCipherMethod::Aead(AeadCipherKind::Aes192Gcm)
        );
        assert_eq!(
            TunnelCipherMethod::from_name("aes-256-gcm").unwrap(),
            TunnelCipherMethod::Aead(AeadCipherKind::Aes256Gcm)
        );
        assert_eq!(
            TunnelCipherMethod::from_name("chacha20-ietf-poly1305").unwrap(),
            TunnelCipherMethod::Aead(AeadCipherKind::ChaCha20Poly1305)
        );
        assert_eq!(
            TunnelCipherMethod::from_name("none").unwrap(),
            TunnelCipherMethod::None
        );

        // Reject non-AEADs (`xchacha20-ietf-poly1305` and SS-2022)
        assert!(TunnelCipherMethod::from_name("xchacha20-ietf-poly1305").is_err());
        assert!(TunnelCipherMethod::from_name("2022-blake3-aes-128-gcm").is_err());

        // Preserve all 24 stream ciphers
        for sc in StreamCipherKind::ALL_ENCRYPTED {
            assert_eq!(
                TunnelCipherMethod::from_name(sc.as_str()).unwrap(),
                TunnelCipherMethod::Stream(sc)
            );
        }
    }

    #[tokio::test]
    async fn test_tunnel_cipher_stream_try_apply_and_tiny_duplex_no_dup_no_panic() {
        use tokio::io::AsyncReadExt;

        for method in [
            TunnelCipherMethod::Aead(AeadCipherKind::Aes128Gcm),
            TunnelCipherMethod::Stream(StreamCipherKind::Aes128Ctr),
        ] {
            // Tiny 64-byte duplex buffer forces partial writes (`Poll::Pending`) on every frame!
            let (a, b) = tokio::io::duplex(64);
            let mut cli = TunnelCipherStream::new(a, method, "tunnel-key-test");
            let mut srv = TunnelCipherStream::new(b, method, "tunnel-key-test");

            let srv_task = tokio::spawn(async move {
                let mut out = vec![0u8; 515];
                srv.read_exact(&mut out).await.unwrap();
                out
            });

            cli.write_all(&[0x41u8; 512]).await.unwrap();
            // Follow immediately with a tiny 3-byte write without intermediate flush!
            cli.write_all(b"end").await.unwrap();
            cli.shutdown().await.unwrap();

            let got = srv_task.await.unwrap();
            assert_eq!(&got[..512], &[0x41u8; 512]);
            assert_eq!(&got[512..], b"end");
        }
    }

    #[tokio::test]
    async fn test_tunnel_cipher_stream_split_duplex64_concurrent_read_never_clobbers_write_waker() {
        use std::time::Duration;
        use tokio::io::AsyncReadExt;

        let method = TunnelCipherMethod::Aead(AeadCipherKind::Aes128Gcm);
        let (a, b) = tokio::io::duplex(64);
        let srv = TunnelCipherStream::new(a, method, "waker-pw");
        let mut peer = TunnelCipherStream::new(b, method, "waker-pw");
        let (mut srv_rd, mut srv_wr) = tokio::io::split(srv);

        let large = vec![0x9Au8; 8192];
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
            let mut got = [0u8; 4];
            srv_rd.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"ping");
        });
        tokio::task::yield_now().await;

        peer.write_all(b"ping").await.unwrap();
        peer.flush().await.unwrap();
        r_task.await.unwrap();

        let mut downloaded = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), peer.read_to_end(&mut downloaded))
            .await
            .expect("TunnelCipherStream split write task deadlocked on clobbered write_waker")
            .unwrap();
        w_task.await.unwrap();
        assert_eq!(downloaded, expected);
    }
}
