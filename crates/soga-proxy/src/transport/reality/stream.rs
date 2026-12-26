use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::tls13::Tls13RecordCipher;
use crate::BoxStream;
use crate::buffer::{PooledBuf, SlidingReadBuf};
use crate::transport::tls::VisionDirectControl;

const MAX_TLS13_APP_PLAINTEXT: usize = 16 * 1024;
const REALITY_RECORD_BUF_CAP: usize = 18 * 1024;

/// Bidirectional TLS 1.3 `ApplicationData` (`0x17 0x03 0x03`) record stream for REALITY,
/// using [`SlidingReadBuf`] + [`PooledBuf`] for zero-per-frame allocation in-place AEAD decryption and
/// supporting zero-copy raw TCP splice transitions via [`VisionDirectControl`] for `XTLS-RPRX-Vision`.
pub struct RealityStream<S = BoxStream> {
    inner: S,
    read_cipher: Tls13RecordCipher,
    write_cipher: Tls13RecordCipher,
    read_buf: SlidingReadBuf,
    plain_leftover: PooledBuf,
    plain_pos: usize,
    write_buf: PooledBuf,
    write_pos: usize,
    write_waker: Option<Waker>,
    direct_ctrl: Arc<VisionDirectControl>,
    eof: bool,
    close_notify_sent: bool,
}

impl<S> RealityStream<S> {
    pub fn new(
        inner: S,
        read_cipher: Tls13RecordCipher,
        write_cipher: Tls13RecordCipher,
        trailing_wire: Bytes,
    ) -> Self {
        let mut read_buf = SlidingReadBuf::with_capacity(REALITY_RECORD_BUF_CAP);
        if !trailing_wire.is_empty() {
            read_buf.extend_from_slice(&trailing_wire);
        }
        Self {
            inner,
            read_cipher,
            write_cipher,
            read_buf,
            plain_leftover: PooledBuf::acquire(MAX_TLS13_APP_PLAINTEXT),
            plain_pos: 0,
            write_buf: PooledBuf::acquire(REALITY_RECORD_BUF_CAP),
            write_pos: 0,
            write_waker: None,
            direct_ctrl: VisionDirectControl::new(),
            eof: false,
            close_notify_sent: false,
        }
    }

    #[inline]
    fn set_write_waker(&mut self, waker: &Waker) {
        if !self.write_waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            self.write_waker = Some(waker.clone());
        }
    }

    #[inline]
    pub fn direct_control(&self) -> Arc<VisionDirectControl> {
        Arc::clone(&self.direct_ctrl)
    }

    #[inline]
    pub fn inner(&self) -> &S {
        &self.inner
    }

    #[inline]
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncWrite + Unpin> RealityStream<S> {
    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>, zero_msg: &'static str) -> Poll<io::Result<()>> {
        while this_has_pending_tx(self.write_pos, self.write_buf.len()) {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, zero_msg)));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                }
            }
        }
        if !self.write_buf.is_empty() {
            self.write_buf.clear();
            self.write_pos = 0;
        }
        Poll::Ready(Ok(()))
    }
}

#[inline]
fn this_has_pending_tx(write_pos: usize, write_len: usize) -> bool {
    write_pos < write_len
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RealityStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            // 1. Drain already-decrypted TLS 1.3 inner application bytes first.
            if this.plain_pos < this.plain_leftover.len() {
                let avail = &this.plain_leftover[this.plain_pos..];
                let take = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..take]);
                this.plain_pos += take;
                if this.plain_pos >= this.plain_leftover.len() {
                    this.plain_leftover.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            if this.eof {
                return Poll::Ready(Ok(()));
            }

            // 2. Vision Direct-Splice mode: bypass outer TLS 1.3 record decryption completely!
            if this.direct_ctrl.is_read_direct() {
                if !this.read_buf.is_empty() {
                    let avail = this.read_buf.as_slice();
                    let take = avail.len().min(buf.remaining());
                    buf.put_slice(&avail[..take]);
                    this.read_buf.consume(take);
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            // 3. Decrypt strictly one TLS 1.3 record per turn in-place inside `SlidingReadBuf`
            // so `CMD_DIRECT` transitions never attempt to outer-decrypt subsequent raw spliced bytes.
            if this.read_buf.len() < 5 {
                match this.read_buf.poll_fill_exact(cx, &mut this.inner, 5) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e))
                        if e.kind() == io::ErrorKind::UnexpectedEof && this.read_buf.is_empty() =>
                    {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
            }

            let hdr: [u8; 5] = {
                let s = this.read_buf.as_slice();
                [s[0], s[1], s[2], s[3], s[4]]
            };
            let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            match this.read_buf.poll_fill_exact(cx, &mut this.inner, 5 + rec_len) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }

            // Ignore middlebox compatibility ChangeCipherSpec (0x14)
            if hdr[0] == 0x14 {
                this.read_buf.consume(5 + rec_len);
                continue;
            }
            if hdr[0] != 0x17 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected outer REALITY TLS record type 0x{:02x}", hdr[0]),
                )));
            }

            let (inner_type, plain_len) = {
                let rec_body = &mut this.read_buf.as_mut_slice()[5..5 + rec_len];
                this.read_cipher
                    .decrypt_record_in_place(&hdr, rec_body)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
            };

            match inner_type {
                // ApplicationData
                0x17 => {
                    if plain_len == 0 {
                        this.read_buf.consume(5 + rec_len);
                        continue;
                    }
                    let plain = &this.read_buf.as_slice()[5..5 + plain_len];
                    let take = plain.len().min(buf.remaining());
                    buf.put_slice(&plain[..take]);
                    if take < plain.len() {
                        this.plain_leftover.clear();
                        this.plain_leftover.extend_from_slice(&plain[take..]);
                        this.plain_pos = 0;
                    }
                    this.read_buf.consume(5 + rec_len);
                    return Poll::Ready(Ok(()));
                }
                // Post-handshake NewSessionTicket / KeyUpdate skipped cleanly
                0x16 => {
                    this.read_buf.consume(5 + rec_len);
                }
                // Alert (`[level, desc]`; `desc == 0` is `close_notify`)
                0x15 => {
                    let is_close_notify =
                        plain_len >= 2 && this.read_buf.as_slice()[5 + 1] == 0x00;
                    this.read_buf.consume(5 + rec_len);
                    if is_close_notify {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "received fatal TLS 1.3 alert on REALITY stream",
                    )));
                }
                other => {
                    this.read_buf.consume(5 + rec_len);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS 1.3 inner content type 0x{other:02x}"),
                    )));
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RealityStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if this_has_pending_tx(this.write_pos, this.write_buf.len()) {
            match this.poll_drain_write_buf(cx, "REALITY stream write zero") {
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

        if this.direct_ctrl.is_write_direct() {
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

        let chunk = buf.len().min(MAX_TLS13_APP_PLAINTEXT);
        this.write_pos = 0;
        this.write_buf.clear();
        this.write_cipher
            .encrypt_record(0x17, &buf[..chunk], 0, &mut this.write_buf)
            .map_err(|e| io::Error::other(e.to_string()))?;

        if let Poll::Ready(Err(e)) = this.poll_drain_write_buf(cx, "REALITY stream write zero") {
            this.write_waker = None;
            return Poll::Ready(Err(e));
        }
        this.write_waker = None;
        Poll::Ready(Ok(chunk))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write_buf(cx, "REALITY stream flush zero") {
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
        if !this.close_notify_sent && !this.direct_ctrl.is_write_direct() {
            this.close_notify_sent = true;
            // Alert(warning=1, close_notify=0)
            let _ = this
                .write_cipher
                .encrypt_record(0x15, &[0x01, 0x00], 0, &mut this.write_buf);
        }
        while this_has_pending_tx(this.write_pos, this.write_buf.len()) {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => {
                    this.set_write_waker(cx.waker());
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    this.write_waker = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;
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
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::transport::reality::tls13::TLS13_AES_256_GCM_SHA384;

    #[tokio::test]
    async fn test_reality_stream_split_duplex64_sha384_never_clobbers_write_waker() {
        let c2s_sec = [0x11u8; 48];
        let s2c_sec = [0x22u8; 48];

        let (c_raw, s_raw) = tokio::io::duplex(64);
        let mut cli = RealityStream::new(
            c_raw,
            Tls13RecordCipher::from_traffic_secret(TLS13_AES_256_GCM_SHA384, &s2c_sec).unwrap(),
            Tls13RecordCipher::from_traffic_secret(TLS13_AES_256_GCM_SHA384, &c2s_sec).unwrap(),
            Bytes::new(),
        );
        let srv = RealityStream::new(
            s_raw,
            Tls13RecordCipher::from_traffic_secret(TLS13_AES_256_GCM_SHA384, &c2s_sec).unwrap(),
            Tls13RecordCipher::from_traffic_secret(TLS13_AES_256_GCM_SHA384, &s2c_sec).unwrap(),
            Bytes::new(),
        );
        let (mut srv_rd, mut srv_wr) = tokio::io::split(srv);

        let large = vec![0xA5u8; 8192];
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
            let mut b = [0u8; 4];
            srv_rd.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"ping");
        });
        tokio::task::yield_now().await;

        cli.write_all(b"ping").await.unwrap();
        cli.flush().await.unwrap();
        r_task.await.unwrap();

        let mut downloaded = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), cli.read_to_end(&mut downloaded))
            .await
            .expect("RealityStream split write task deadlocked on clobbered write_waker")
            .unwrap();
        w_task.await.unwrap();
        assert_eq!(downloaded, expected);
    }
}
