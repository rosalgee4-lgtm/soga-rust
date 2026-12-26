use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{Buf, Bytes, BytesMut};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::buffer::{PooledBuf, SlidingReadBuf};
use crate::deferred::DeferredWriteStream;
use crate::transport::http::find_http_header_end;

const MAX_OBFS_HTTP_HEADER: usize = 16 * 1024;

/// Formats a realistic Nginx `101 Switching Protocols` response matching.
pub fn build_nginx_upgrade_response() -> String {
    let mut rand_accept = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut rand_accept);
    let b64_accept = STANDARD.encode(rand_accept);
    let date = httpdate::fmt_http_date(SystemTime::now());

    format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Server: nginx/1.27.0\r\n\
         Date: {date}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {b64_accept}\r\n\r\n"
    )
}

/// Formats a client `simple-obfs` HTTP request header wrapping the initial Shadowsocks payload into `out`.
pub fn encode_obfs_http_request(host: &str, path: &str, first_payload: &[u8], out: &mut BytesMut) {
    let mut key_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key_bytes);
    let ws_key = STANDARD.encode(key_bytes);
    let uri = if path.is_empty() { "/" } else { path };

    let header = format!(
        "GET {uri} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Content-Length: {}\r\n\r\n",
        first_payload.len()
    );

    out.reserve(header.len() + first_payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(first_payload);
}

/// Formats a client `simple-obfs` HTTP request header wrapping the initial Shadowsocks payload.
pub fn build_obfs_http_request(host: &str, path: &str, first_payload: &[u8]) -> BytesMut {
    let mut out = BytesMut::with_capacity(256 + first_payload.len());
    encode_obfs_http_request(host, path, first_payload, &mut out);
    out
}

/// Server-side `simple-obfs` (`obfs=http`) stream.
///
/// Replays the initial Shadowsocks ciphertext extracted after the client's HTTP request `\r\n\r\n`,
/// coalesces the Nginx `101 Switching Protocols` response header onto the server's first downstream
/// write via [`DeferredWriteStream`] (100ms coalescing window), and thereafter operates as a raw stream.
pub struct ObfsHttpServerStream<S> {
    inner: DeferredWriteStream<S>,
    read_prefix: Bytes,
}

impl<S> ObfsHttpServerStream<S> {
    pub fn new(inner: S, initial_body: Bytes) -> Self {
        let resp_hdr = Bytes::from(build_nginx_upgrade_response());
        Self {
            inner: DeferredWriteStream::new(inner, resp_hdr),
            read_prefix: initial_body,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ObfsHttpServerStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.read_prefix.is_empty() {
            let take = this.read_prefix.len().min(buf.remaining());
            buf.put_slice(&this.read_prefix[..take]);
            this.read_prefix.advance(take);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ObfsHttpServerStream<S> {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    #[inline]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Client-side `simple-obfs` (`obfs=http`) stream.
///
/// Defers emitting the HTTP obfuscation header until the first non-empty application write so the
/// HTTP request header and initial proxy frame are always coalesced into a single packet, and strips
/// the server's HTTP response header using [`SlidingReadBuf`] with zero per-read stack zeroing.
pub struct ObfsHttpClientStream<S> {
    inner: S,
    host: String,
    path: String,
    first_write_done: bool,
    response_stripped: bool,
    read_buf: SlidingReadBuf,
    write_buf: PooledBuf,
    write_pos: usize,
}

impl<S> ObfsHttpClientStream<S> {
    pub fn new(inner: S, host: String, path: String) -> Self {
        Self {
            inner,
            host,
            path,
            first_write_done: false,
            response_stripped: false,
            read_buf: SlidingReadBuf::with_capacity(4096),
            write_buf: PooledBuf::default(),
            write_pos: 0,
        }
    }

    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>, zero_msg: &'static str) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.write_pos < self.write_buf.len() {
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

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ObfsHttpClientStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if this.write_pos < this.write_buf.len() {
            let _ = this.poll_drain_write_buf(cx, "simple-obfs http client write zero");
        }

        if !this.response_stripped {
            loop {
                if let Some(hdr_end) = find_http_header_end(this.read_buf.as_slice()) {
                    this.read_buf.consume(hdr_end);
                    this.response_stripped = true;
                    break;
                }
                if this.read_buf.len() >= MAX_OBFS_HTTP_HEADER {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "simple-obfs HTTP response header too large",
                    )));
                }
                let next_needed = this.read_buf.len() + 1;
                match this
                    .read_buf
                    .poll_fill_exact(cx, &mut this.inner, next_needed)
                {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF before simple-obfs HTTP response header finished",
                        )));
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
            }
        }

        if !this.read_buf.is_empty() {
            let avail = this.read_buf.as_slice();
            let take = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..take]);
            this.read_buf.consume(take);
            return Poll::Ready(Ok(()));
        }

        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ObfsHttpClientStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if this.write_pos < this.write_buf.len() {
            std::task::ready!(this.poll_drain_write_buf(cx, "simple-obfs http client write zero"))?;
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if !this.first_write_done {
            this.first_write_done = true;
            this.write_pos = 0;
            this.write_buf.clear();
            encode_obfs_http_request(&this.host, &this.path, buf, &mut this.write_buf);

            if let Poll::Ready(Err(e)) =
                this.poll_drain_write_buf(cx, "simple-obfs http client write zero")
            {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(buf.len()));
        }

        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write_buf(cx, "simple-obfs http client flush zero") {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut this = self;
        match this.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.get_mut().inner).poll_shutdown(cx)
    }
}
