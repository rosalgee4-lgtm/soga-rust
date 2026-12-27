use std::fmt::Write as _;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::SystemTime;

use anyhow::{Result, anyhow, bail};
use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::transport::http::find_http_header_end;

const MAX_SSR_HTTP_HEADER: usize = 16 * 1024;
const MAX_HEX_ENCODED_HEAD: usize = 64;

/// Encodes initial SSR IV/header bytes (`<= 64B`) as `%xx` lowercase hex path segments (`http_simple` / `http_post`).
pub fn encode_ssr_percent_hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 3);
    for &b in data {
        let _ = write!(&mut s, "%{b:02x}");
    }
    s
}

/// Decodes all `%xx` hex pairs from an SSR `http_simple` / `http_post` request URI back into raw handshake bytes.
pub fn decode_ssr_percent_hex(uri: &str) -> Vec<u8> {
    let bytes = uri.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 3);
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'%'
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        i += 1;
    }
    out
}

#[inline]
const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses an incoming SSR `http_simple` or `http_post` HTTP request header,
/// returning `(decoded_head_bytes, optional_host)`.
pub fn parse_ssr_http_request(header_bytes: &[u8]) -> Result<(Vec<u8>, Option<String>)> {
    let mut raw_headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut raw_headers);
    req.parse(header_bytes)?;

    let method = req
        .method
        .ok_or_else(|| anyhow!("missing SSR HTTP method"))?;
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("POST") {
        bail!("invalid SSR http_simple/http_post method '{method}'");
    }

    let uri = req.path.ok_or_else(|| anyhow!("missing SSR HTTP URI"))?;
    let head = decode_ssr_percent_hex(uri);
    let host = req
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("Host"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .and_then(crate::transport::simple_obfs::inbound::normalize_obfs_host);

    Ok((head, host))
}

pub fn build_ssr_http_200_response() -> String {
    let date = httpdate::fmt_http_date(SystemTime::now());
    format!(
        "HTTP/1.1 200 OK\r\n\
         Server: nginx\r\n\
         Date: {date}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Connection: keep-alive\r\n\r\n"
    )
}

pub fn build_ssr_http_client_request(
    is_post: bool,
    host: &str,
    base_path: &str,
    payload: &[u8],
) -> BytesMut {
    let head_len = payload.len().min(MAX_HEX_ENCODED_HEAD);
    let encoded_path = encode_ssr_percent_hex(&payload[..head_len]);
    let tail = &payload[head_len..];
    let method = if is_post { "POST" } else { "GET" };
    let prefix_path = if base_path.is_empty() || base_path == "/" {
        "/"
    } else {
        base_path
    };

    let req = format!(
        "{method} {prefix_path}{encoded_path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36\r\n\
         Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n\
         Accept-Language: en-US,en;q=0.8\r\n\
         Accept-Encoding: gzip, deflate\r\n\
         Connection: keep-alive\r\n\r\n"
    );

    let mut out = BytesMut::with_capacity(req.len() + tail.len());
    out.extend_from_slice(req.as_bytes());
    out.extend_from_slice(tail);
    out
}

/// Server-side SSR `http_simple` / `http_post` stream.
pub struct SsrHttpServerStream<S> {
    inner: S,
    read_prefix: Bytes,
    first_write_done: bool,
    write_buf: BytesMut,
    write_waker: Option<Waker>,
}

impl<S> SsrHttpServerStream<S> {
    pub fn new(inner: S, reconstructed_prefix: Bytes) -> Self {
        Self {
            inner,
            read_prefix: reconstructed_prefix,
            first_write_done: false,
            write_buf: BytesMut::new(),
            write_waker: None,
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

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SsrHttpServerStream<S> {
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

impl<S: AsyncWrite + Unpin> AsyncWrite for SsrHttpServerStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if !this.write_buf.is_empty() {
            match this.poll_drain_write_buf(cx, "SSR http server write zero") {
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

        if !this.first_write_done {
            this.first_write_done = true;
            let hdr = build_ssr_http_200_response();
            this.write_buf.reserve(hdr.len() + buf.len());
            this.write_buf.extend_from_slice(hdr.as_bytes());
            this.write_buf.extend_from_slice(buf);

            if let Poll::Ready(Err(e)) =
                this.poll_drain_write_buf(cx, "SSR http server write zero")
            {
                this.write_waker = None;
                return Poll::Ready(Err(e));
            }
            this.write_waker = None;
            return Poll::Ready(Ok(buf.len()));
        }

        match Pin::new(&mut this.inner).poll_write(cx, buf) {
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

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write_buf(cx, "SSR http server flush zero") {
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

/// Client-side SSR `http_simple` / `http_post` stream.
pub struct SsrHttpClientStream<S> {
    inner: S,
    is_post: bool,
    host: String,
    path: String,
    first_write_done: bool,
    response_stripped: bool,
    read_buf: BytesMut,
    write_buf: BytesMut,
    write_waker: Option<Waker>,
}

impl<S> SsrHttpClientStream<S> {
    pub fn new(inner: S, is_post: bool, host: String, path: String) -> Self {
        Self {
            inner,
            is_post,
            host,
            path,
            first_write_done: false,
            response_stripped: false,
            read_buf: BytesMut::with_capacity(2048),
            write_buf: BytesMut::new(),
            write_waker: None,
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

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SsrHttpClientStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if !this.response_stripped {
            loop {
                if let Some(end) = find_http_header_end(&this.read_buf) {
                    this.read_buf.advance(end);
                    this.response_stripped = true;
                    break;
                }
                if this.read_buf.len() >= MAX_SSR_HTTP_HEADER {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "SSR HTTP response header too large",
                    )));
                }
                let mut tmp = [0u8; 2048];
                let mut rb = ReadBuf::new(&mut tmp);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let filled = rb.filled();
                        if filled.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "EOF waiting for SSR HTTP 200 header",
                            )));
                        }
                        this.read_buf.extend_from_slice(filled);
                    }
                }
            }
        }

        if !this.read_buf.is_empty() {
            let take = this.read_buf.len().min(buf.remaining());
            buf.put_slice(&this.read_buf[..take]);
            this.read_buf.advance(take);
            return Poll::Ready(Ok(()));
        }

        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SsrHttpClientStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if !this.write_buf.is_empty() {
            match this.poll_drain_write_buf(cx, "SSR http client write zero") {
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

        if !this.first_write_done {
            this.first_write_done = true;
            this.write_buf =
                build_ssr_http_client_request(this.is_post, &this.host, &this.path, buf);

            if let Poll::Ready(Err(e)) =
                this.poll_drain_write_buf(cx, "SSR http client write zero")
            {
                this.write_waker = None;
                return Poll::Ready(Err(e));
            }
            this.write_waker = None;
            return Poll::Ready(Ok(buf.len()));
        }

        match Pin::new(&mut this.inner).poll_write(cx, buf) {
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

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write_buf(cx, "SSR http client flush zero") {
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
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn test_build_ssr_http_200_response_omits_fake_chunked_header() {
        let resp = build_ssr_http_200_response();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(!resp.to_ascii_lowercase().contains("transfer-encoding"));
        assert!(resp.ends_with("Connection: keep-alive\r\n\r\n"));
    }

    #[tokio::test]
    async fn test_ssr_http_server_and_client_split_duplex64_never_clobbers_write_waker() {
        let (c_raw, s_raw) = tokio::io::duplex(64);
        let mut cli =
            SsrHttpClientStream::new(c_raw, false, "ssr.test".to_string(), "/".to_string());
        let srv = SsrHttpServerStream::new(s_raw, Bytes::new());
        let (mut srv_rd, mut srv_wr) = tokio::io::split(srv);

        let large = vec![0x52u8; 4096];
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
            let mut probe = [0u8; 4];
            srv_rd.read_exact(&mut probe).await.unwrap();
            assert_eq!(&probe, b"GET ");
        });
        tokio::task::yield_now().await;

        cli.inner.write_all(b"GET ").await.unwrap();
        r_task.await.unwrap();

        let mut downloaded = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), cli.read_to_end(&mut downloaded))
            .await
            .expect("SsrHttpServerStream split write task deadlocked on clobbered write_waker")
            .unwrap();
        w_task.await.unwrap();
        assert_eq!(downloaded, expected);
    }
}
