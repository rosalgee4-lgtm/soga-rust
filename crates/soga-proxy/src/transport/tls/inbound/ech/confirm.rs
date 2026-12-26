use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use anyhow::{Result, anyhow, bail};
use bytes::{Buf, BytesMut};
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha384};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Computes the 8-byte RFC 9849 §7.2 `accept_confirmation` tag:
///
/// text
/// accept_confirmation = HKDF-Expand-Label(
///     HKDF-Extract(0, ClientHelloInner.random),
///     "ech accept confirmation",
///     Transcript-Hash(ClientHelloInner || ServerHello_with_zeroed_random_tail8),
///     8
/// )
/// 
///
/// Supports both SHA-256 (`0x1301` / `0x1303`) and SHA-384 (`0x1302 = TLS_AES_256_GCM_SHA384`).
pub fn compute_ech_accept_confirmation(
    client_hello_inner_hs: &[u8],
    server_hello_hs: &[u8],
) -> Result<[u8; 8]> {
    // Handshake format: `[msg_type: 1B][len: 3B][legacy_ver: 2B][random: 32B]...`
    if client_hello_inner_hs.len() < 38 || client_hello_inner_hs[0] != 0x01 {
        bail!("invalid ClientHelloInner handshake message for ECH confirmation");
    }
    if server_hello_hs.len() < 40 || server_hello_hs[0] != 0x02 {
        bail!("invalid ServerHello handshake message for ECH confirmation");
    }

    let ch_inner_random = &client_hello_inner_hs[6..38];

    // Inspect negotiated cipher suite in ServerHello to determine transcript hash (SHA-256 vs SHA-384).
    let sid_len = server_hello_hs[38] as usize;
    if server_hello_hs.len() < 39 + sid_len + 2 {
        bail!("truncated ServerHello before cipher_suite");
    }
    let cipher_suite = u16::from_be_bytes([
        server_hello_hs[39 + sid_len],
        server_hello_hs[40 + sid_len],
    ]);

    // Clone ServerHello handshake message with `ServerHello.random[24..32]` (`offset 30..38`) zeroed out!
    let mut sh_zeroed = server_hello_hs.to_vec();
    sh_zeroed[30..38].fill(0);

    // TLS 1.3 HkdfLabel prefix: `[0x00, 0x08, 29, "tls13 ech accept confirmation", hash_len, hash...]`
    const TLS13_LABEL: &[u8] = b"tls13 ech accept confirmation";
    let mut out = [0u8; 8];

    if cipher_suite == 0x1302 {
        // TLS_AES_256_GCM_SHA384 -> HKDF-SHA384
        let mut h = Sha384::new();
        h.update(client_hello_inner_hs);
        h.update(&sh_zeroed);
        let thash = h.finalize();

        let zero_salt = [0u8; 48];
        let (prk, hk) = Hkdf::<Sha384>::extract(Some(&zero_salt), ch_inner_random);
        let _ = prk;

        let mut hkdf_label = Vec::with_capacity(4 + TLS13_LABEL.len() + thash.len());
        hkdf_label.extend_from_slice(&8u16.to_be_bytes());
        hkdf_label.push(TLS13_LABEL.len() as u8);
        hkdf_label.extend_from_slice(TLS13_LABEL);
        hkdf_label.push(thash.len() as u8);
        hkdf_label.extend_from_slice(&thash);

        hk.expand(&hkdf_label, &mut out)
            .map_err(|_| anyhow!("HKDF-SHA384 ECH confirmation expand failed"))?;
    } else {
        // Default SHA-256 (`0x1301` TLS_AES_128_GCM_SHA256, `0x1303` TLS_CHACHA20_POLY1305_SHA256)
        let mut h = Sha256::new();
        h.update(client_hello_inner_hs);
        h.update(&sh_zeroed);
        let thash = h.finalize();

        let zero_salt = [0u8; 32];
        let (_, hk) = Hkdf::<Sha256>::extract(Some(&zero_salt), ch_inner_random);

        let mut hkdf_label = Vec::with_capacity(4 + TLS13_LABEL.len() + thash.len());
        hkdf_label.extend_from_slice(&8u16.to_be_bytes());
        hkdf_label.push(TLS13_LABEL.len() as u8);
        hkdf_label.extend_from_slice(TLS13_LABEL);
        hkdf_label.push(thash.len() as u8);
        hkdf_label.extend_from_slice(&thash);

        hk.expand(&hkdf_label, &mut out)
            .map_err(|_| anyhow!("HKDF-SHA256 ECH confirmation expand failed"))?;
    }

    Ok(out)
}

/// Patches the first outgoing TLS 1.3 `ServerHello` record in `record_buf` by overwriting
/// `ServerHello.random[24..32]` with the 8-byte RFC 9849 `ech accept confirmation` tag.
pub fn patch_server_hello_record_in_place(
    client_hello_inner_hs: &[u8],
    tls_record: &mut [u8],
) -> Result<()> {
    if tls_record.len() < 5 || tls_record[0] != 0x16 {
        bail!("expected TLS Handshake record (0x16) for ECH ServerHello patch");
    }
    let rec_len = u16::from_be_bytes([tls_record[3], tls_record[4]]) as usize;
    if tls_record.len() < 5 + rec_len || rec_len < 40 || tls_record[5] != 0x02 {
        bail!("first TLS record does not begin with a valid ServerHello");
    }
    let sh_hs_len = ((tls_record[6] as usize) << 16)
        | ((tls_record[7] as usize) << 8)
        | (tls_record[8] as usize);
    let sh_total = 4 + sh_hs_len;
    if rec_len < sh_total || sh_total < 40 {
        bail!("truncated ServerHello inside TLS record");
    }

    let confirm =
        compute_ech_accept_confirmation(client_hello_inner_hs, &tls_record[5..5 + sh_total])?;
    // `tls_record[5..]` is ServerHello handshake message; `random[24..32]` sits at `5 + 30.. 5 + 38` = `35..43`.
    tls_record[35..43].copy_from_slice(&confirm);
    Ok(())
}

/// Patches a raw TLS 1.3 `ServerHello` handshake message (`[0x02, len_u24,...]`, without a 5-byte
/// TCP TLS record header, as emitted in QUIC `CRYPTO` frames) by stamping the 8-byte RFC 9849
/// `ech accept confirmation` into `ServerHello.random[24..32]` (`offset 30..38`).
pub fn patch_server_hello_handshake_in_place(
    client_hello_inner_hs: &[u8],
    handshake_buf: &mut [u8],
) -> Result<bool> {
    if handshake_buf.len() < 4 || handshake_buf[0] != 0x02 {
        return Ok(false);
    }
    let sh_hs_len = ((handshake_buf[1] as usize) << 16)
        | ((handshake_buf[2] as usize) << 8)
        | (handshake_buf[3] as usize);
    let sh_total = 4 + sh_hs_len;
    if handshake_buf.len() < sh_total || sh_total < 40 {
        bail!("truncated QUIC TLS ServerHello handshake message");
    }
    let confirm =
        compute_ech_accept_confirmation(client_hello_inner_hs, &handshake_buf[..sh_total])?;
    handshake_buf[30..38].copy_from_slice(&confirm);
    Ok(true)
}

/// Transparent transport wrapper sitting beneath `rustls::ServerConnection` when ECH was accepted.
///
/// Intercepts ONLY the very first outgoing `ServerHello` TLS record to stamp the 8-byte
/// `ech accept confirmation` into `ServerHello.random[24..32]`, then switches permanently
/// to zero-copy passthrough for all subsequent TLS records (including Vision Direct splice!).
pub struct EchConfirmStream<S> {
    inner: S,
    client_hello_inner_hs: Option<Vec<u8>>,
    intercept_buf: BytesMut,
    flushing_buf: BytesMut,
    write_waker: Option<Waker>,
}

impl<S> EchConfirmStream<S> {
    pub fn new(inner: S, client_hello_inner_hs: Vec<u8>) -> Self {
        Self {
            inner,
            client_hello_inner_hs: Some(client_hello_inner_hs),
            intercept_buf: BytesMut::with_capacity(4096),
            flushing_buf: BytesMut::new(),
            write_waker: None,
        }
    }

    #[inline]
    fn set_write_waker(&mut self, waker: &Waker) {
        if !self.write_waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            self.write_waker = Some(waker.clone());
        }
    }

    fn poll_drain_flushing_buf(
        &mut self,
        cx: &mut Context<'_>,
        zero_msg: &'static str,
    ) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while !self.flushing_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.flushing_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, zero_msg)));
                }
                Poll::Ready(Ok(n)) => self.flushing_buf.advance(n),
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for EchConfirmStream<S> {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for EchConfirmStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if !this.flushing_buf.is_empty() {
            match this.poll_drain_flushing_buf(cx, "ECH confirm stream write zero") {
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

        // Fast passthrough once ServerHello has already been patched!
        if this.client_hello_inner_hs.is_none() {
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

        if buf.is_empty() {
            this.write_waker = None;
            return Poll::Ready(Ok(0));
        }

        this.intercept_buf.extend_from_slice(buf);
        if this.intercept_buf.len() < 5 {
            this.write_waker = None;
            return Poll::Ready(Ok(buf.len()));
        }

        let rec_len =
            u16::from_be_bytes([this.intercept_buf[3], this.intercept_buf[4]]) as usize;
        if this.intercept_buf.len() < 5 + rec_len {
            this.write_waker = None;
            return Poll::Ready(Ok(buf.len()));
        }

        if let Some(ch_inner) = this.client_hello_inner_hs.take() {
            let _ = patch_server_hello_record_in_place(
                &ch_inner,
                &mut this.intercept_buf[..5 + rec_len],
            );
        }

        this.flushing_buf = std::mem::take(&mut this.intercept_buf);

        if let Poll::Ready(Err(e)) =
            this.poll_drain_flushing_buf(cx, "ECH confirm stream write zero")
        {
            this.write_waker = None;
            return Poll::Ready(Err(e));
        }

        this.write_waker = None;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_flushing_buf(cx, "ECH confirm flush zero") {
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
        let this = self.get_mut();
        if !this.intercept_buf.is_empty() {
            this.client_hello_inner_hs = None;
            this.flushing_buf.extend_from_slice(&this.intercept_buf);
            this.intercept_buf.clear();
        }
        match this.poll_drain_flushing_buf(cx, "ECH confirm flush zero") {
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
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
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
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn test_ech_confirm_stream_patches_server_hello_under_tiny_pipe_and_smaller_followup() {
        // Construct minimal valid 38-byte ClientHelloInner handshake message (type 0x01)
        let mut ch_inner = vec![0u8; 40];
        ch_inner[0] = 0x01;
        ch_inner[3] = 36;
        ch_inner[4] = 0x03;
        ch_inner[5] = 0x03;
        ch_inner[6..38].copy_from_slice(&[0x11u8; 32]);

        // Construct minimal valid ServerHello TLS record (0x16 0x03 0x03, len=42)
        // ServerHello hs: [0x02, 0x00, 0x00, 38, 0x03, 0x03, random(32), sid_len=0, suite=0x1301]
        let mut sh_rec = vec![0u8; 5 + 42];
        sh_rec[0] = 0x16;
        sh_rec[1] = 0x03;
        sh_rec[2] = 0x03;
        sh_rec[3..5].copy_from_slice(&42u16.to_be_bytes());
        sh_rec[5] = 0x02;
        sh_rec[8] = 38;
        sh_rec[9] = 0x03;
        sh_rec[10] = 0x03;
        sh_rec[11..43].copy_from_slice(&[0x22u8; 32]);
        sh_rec[43] = 0; // session_id len
        sh_rec[44..46].copy_from_slice(&0x1301u16.to_be_bytes());

        let expected_tag =
            compute_ech_accept_confirmation(&ch_inner, &sh_rec[5..47]).unwrap();

        // Tiny 16-byte pipe forces multi-poll partial writes when flushing the 47-byte patched ServerHello!
        let (a, mut b) = tokio::io::duplex(16);
        let mut ech = EchConfirmStream::new(a, ch_inner);

        let reader = tokio::spawn(async move {
            let mut out = vec![0u8; 47 + 3];
            b.read_exact(&mut out).await.unwrap();
            out
        });

        ech.write_all(&sh_rec).await.unwrap();
        ech.write_all(b"app").await.unwrap();
        ech.shutdown().await.unwrap();

        let wire = reader.await.unwrap();
        assert_eq!(&wire[35..43], &expected_tag);
        assert_eq!(&wire[47..50], b"app");
    }
}
