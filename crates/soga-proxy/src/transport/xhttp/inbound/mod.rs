pub mod upload;

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use bytes::{Buf, Bytes, BytesMut};
use dashmap::DashMap;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode};
use parking_lot::Mutex as SyncMutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};

use self::upload::{PacketReorderQueue, XhttpDownlinkMonitor, XhttpUploadStream};
use super::range::{
    DEFAULT_MAX_BUFFERED_POSTS, DEFAULT_MAX_EACH_POST_BYTES, DEFAULT_SC_STREAM_UP_SERVER_SECS,
    DEFAULT_X_PADDING_RANGE, UplinkDataPlacement, apply_xhttp_downlink_headers,
    extract_xhttp_request_meta, extract_xhttp_uplink_data, extract_xhttp_uri_path,
    match_xhttp_base_path, validate_xhttp_host,
};
use crate::buffer::SlidingReadBuf;
use crate::prefixed::PrefixedStream;
use crate::transport::h2::H2Stream;
use crate::transport::ws::extract_forwarded_ip;
use crate::{
    BoxFuture, BoxStream, ConnectionMeta, InboundTransportLayer, InboundUpgrade, RangeParam,
    XhttpConfig,
};

/// Maximum idle pairing lifetime for unattached XHTTP `session_id` upload buffers (`30s`).
const ORPHAN_SESSION_TTL: Duration = Duration::from_secs(30);
/// Maximum concurrent unpaired (`attached == false`) sessions buffered per hub before oldest eviction.
pub const MAX_PENDING_ORPHAN_SESSIONS: usize = 1024;
/// Default HTTP/1.1 request header size limit (`16 KiB`) when `server_max_header_bytes` is unset.
const DEFAULT_H1_MAX_HEADER_BYTES: usize = 16 * 1024;
/// Background janitor interval purging expired orphan sessions.
const SESSION_JANITOR_INTERVAL: Duration = Duration::from_secs(5);
/// Idle uplink grace window after server downlink `END_STREAM` (`poll_shutdown`) before closing
/// Split-HTTP `packet-up` sessions where the client omits an explicit empty `POST` (`P2` / `#33`).
const POST_DOWNLINK_EOF_IDLE_GRACE: Duration = Duration::from_secs(10);
/// Idle grace window after HTTP/1.1 `GET` socket receives `FIN` (`Ok(0)`) before aborting an idle
/// `packet-up` session whose reverse proxy / client closed the `GET` downlink (`P2`), while still
/// allowing active `SHUT_WR` half-closed clients that continue transferring (`N19`).
const H1_GET_EOF_IDLE_GRACE: Duration = Duration::from_secs(2);

fn schedule_post_downlink_eof_cleanup(queue: Arc<PacketReorderQueue>) {
    if queue.is_closed() {
        return;
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            loop {
                let prev_epoch = queue.activity_epoch();
                tokio::time::sleep(POST_DOWNLINK_EOF_IDLE_GRACE).await;
                if queue.is_closed() {
                    break;
                }
                if queue.activity_epoch() == prev_epoch {
                    queue.finish_or_abort_on_gap();
                    break;
                }
            }
        });
    }
}

struct SessionEntry {
    queue: Arc<PacketReorderQueue>,
    last_active: SyncMutex<Instant>,
    attached: AtomicBool,
}

struct XhttpSessionDropGuard {
    hub: Arc<XhttpSessionHub>,
    session_id: String,
    queue: Arc<PacketReorderQueue>,
}

impl Drop for XhttpSessionDropGuard {
    fn drop(&mut self) {
        self.queue.abort();
        self.hub
            .pending_sessions
            .remove_if(&self.session_id, |_, entry| {
                Arc::ptr_eq(&entry.queue, &self.queue)
            });
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum H1BodyLen {
    None,
    Exact(u128),
    Overflow,
    Invalid,
    Chunked,
}

fn parse_content_length_value(raw: &str) -> H1BodyLen {
    let s = raw.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return H1BodyLen::Invalid;
    }
    match s.parse::<u128>() {
        Ok(n) => H1BodyLen::Exact(n),
        Err(_) => H1BodyLen::Overflow,
    }
}

fn parse_h1_body_len<'a, I>(headers: I) -> H1BodyLen
where
    I: IntoIterator<Item = (&'a str, &'a [u8])>,
{
    let mut is_chunked = false;
    let mut clen: Option<H1BodyLen> = None;

    for (name, value) in headers {
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if let Ok(s) = std::str::from_utf8(value)
                && s.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
            {
                is_chunked = true;
            } else {
                return H1BodyLen::Invalid;
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            let Ok(s) = std::str::from_utf8(value) else {
                return H1BodyLen::Invalid;
            };
            let parsed = parse_content_length_value(s);
            match (clen, parsed) {
                (_, H1BodyLen::Invalid) => return H1BodyLen::Invalid,
                (_, H1BodyLen::Overflow) => clen = Some(H1BodyLen::Overflow),
                (None, other) => clen = Some(other),
                (Some(prev), next) if prev == next => {}
                (Some(_), _) => return H1BodyLen::Invalid,
            }
        }
    }

    if is_chunked {
        H1BodyLen::Chunked
    } else {
        clen.unwrap_or(H1BodyLen::None)
    }
}

enum ChunkedReadError {
    TooLarge,
    Malformed,
    Io,
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn parse_chunk_size_line(line_bytes: &[u8]) -> io::Result<u64> {
    let line = std::str::from_utf8(line_bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "non-UTF8 HTTP/1.1 chunk size header",
        )
    })?;
    let hex_part = line.split(';').next().unwrap_or("").trim();
    if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed HTTP/1.1 chunk size hex",
        ));
    }
    u64::from_str_radix(hex_part, 16).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP/1.1 chunk size integer overflow",
        )
    })
}

fn is_valid_xhttp_uplink_method(method: &str, cfg: &XhttpConfig) -> bool {
    let trimmed = method.trim();
    if trimmed.is_empty() || Method::from_bytes(trimmed.as_bytes()).is_err() {
        return false;
    }
    if trimmed.eq_ignore_ascii_case("OPTIONS")
        || trimmed.eq_ignore_ascii_case("HEAD")
        || trimmed.eq_ignore_ascii_case("CONNECT")
        || trimmed.eq_ignore_ascii_case("TRACE")
    {
        return false;
    }
    let configured = cfg.extra.uplink_http_method.trim();
    if trimmed.eq_ignore_ascii_case("GET") {
        return configured.eq_ignore_ascii_case("GET");
    }
    // Always permit standard `POST` and `PUT` uplinks even when `uplinkHTTPMethod` is customized (`P9`).
    if trimmed.eq_ignore_ascii_case("POST") || trimmed.eq_ignore_ascii_case("PUT") {
        return true;
    }
    if !configured.is_empty() && !configured.eq_ignore_ascii_case("auto") {
        return trimmed.eq_ignore_ascii_case(configured);
    }
    true
}

fn h1_max_header_bytes_for(config: &XhttpConfig) -> usize {
    match config.extra.server_max_header_bytes {
        Some(v) if v > 0 => v as usize,
        _ => DEFAULT_H1_MAX_HEADER_BYTES,
    }
}

fn merge_uplink_payloads(
    hdr_data: Option<Bytes>,
    body_data: Bytes,
    max_post_bytes: usize,
) -> std::result::Result<Bytes, ()> {
    let Some(h) = hdr_data else {
        if body_data.len() > max_post_bytes {
            return Err(());
        }
        return Ok(body_data);
    };
    if h.len().saturating_add(body_data.len()) > max_post_bytes {
        return Err(());
    }
    if body_data.is_empty() {
        return Ok(h);
    }
    if h.is_empty() {
        return Ok(body_data);
    }
    let mut combined = BytesMut::with_capacity(h.len() + body_data.len());
    combined.extend_from_slice(&h);
    combined.extend_from_slice(&body_data);
    Ok(combined.freeze())
}

enum ChunkedDecodeState {
    ReadSizeLine,
    ReadData { remaining: u64 },
    ReadDataCrlf,
    ReadTrailers,
    Done,
}

/// Streaming HTTP/1.1 `Transfer-Encoding: chunked` body decoder for `stream-one`,
/// stripping `<hex>\r\n...\r\n` framing while forwarding `AsyncWrite` directly to the socket.
struct H1ChunkedStream {
    rbuf: BytesMut,
    state: ChunkedDecodeState,
    inner: BoxStream,
}

impl H1ChunkedStream {
    fn new(prefix: Bytes, inner: BoxStream) -> Self {
        let mut rbuf = BytesMut::with_capacity(prefix.len().max(2048));
        if !prefix.is_empty() {
            rbuf.extend_from_slice(&prefix);
        }
        Self {
            rbuf,
            state: ChunkedDecodeState::ReadSizeLine,
            inner,
        }
    }
}

impl AsyncRead for H1ChunkedStream {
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
            match this.state {
                ChunkedDecodeState::Done => return Poll::Ready(Ok(())),
                ChunkedDecodeState::ReadSizeLine => {
                    if let Some(line_end) = find_crlf(&this.rbuf) {
                        let chunk_size = parse_chunk_size_line(&this.rbuf[..line_end])?;
                        this.rbuf.advance(line_end + 2);
                        this.state = if chunk_size == 0 {
                            ChunkedDecodeState::ReadTrailers
                        } else {
                            ChunkedDecodeState::ReadData {
                                remaining: chunk_size,
                            }
                        };
                    } else {
                        if this.rbuf.len() > 256 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "HTTP/1.1 chunk size line too long",
                            )));
                        }
                        let mut tmp = [0u8; 2048];
                        let mut sub = ReadBuf::new(&mut tmp);
                        std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut sub))?;
                        let filled = sub.filled();
                        if filled.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "unexpected EOF before HTTP/1.1 terminating 0 chunk",
                            )));
                        }
                        this.rbuf.extend_from_slice(filled);
                    }
                }
                ChunkedDecodeState::ReadData { remaining } => {
                    if !this.rbuf.is_empty() {
                        let take = this
                            .rbuf
                            .len()
                            .min(remaining.min(usize::MAX as u64) as usize)
                            .min(buf.remaining());
                        buf.put_slice(&this.rbuf[..take]);
                        this.rbuf.advance(take);
                        let left = remaining - take as u64;
                        this.state = if left == 0 {
                            ChunkedDecodeState::ReadDataCrlf
                        } else {
                            ChunkedDecodeState::ReadData { remaining: left }
                        };
                        return Poll::Ready(Ok(()));
                    }

                    let max_read = buf
                        .remaining()
                        .min(remaining.min(usize::MAX as u64) as usize);
                    let dst = &mut buf.initialize_unfilled()[..max_read];
                    let mut sub = ReadBuf::new(dst);
                    std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut sub))?;
                    let n = sub.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF inside HTTP/1.1 chunk payload",
                        )));
                    }
                    buf.advance(n);
                    let left = remaining - n as u64;
                    this.state = if left == 0 {
                        ChunkedDecodeState::ReadDataCrlf
                    } else {
                        ChunkedDecodeState::ReadData { remaining: left }
                    };
                    return Poll::Ready(Ok(()));
                }
                ChunkedDecodeState::ReadDataCrlf => {
                    if this.rbuf.len() >= 2 {
                        if &this.rbuf[..2] != b"\r\n" {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "missing CRLF after HTTP/1.1 chunk payload",
                            )));
                        }
                        this.rbuf.advance(2);
                        this.state = ChunkedDecodeState::ReadSizeLine;
                    } else {
                        let mut tmp = [0u8; 512];
                        let mut sub = ReadBuf::new(&mut tmp);
                        std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut sub))?;
                        let filled = sub.filled();
                        if filled.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "unexpected EOF before HTTP/1.1 chunk trailing CRLF",
                            )));
                        }
                        this.rbuf.extend_from_slice(filled);
                    }
                }
                ChunkedDecodeState::ReadTrailers => {
                    if this.rbuf.len() >= 2 && &this.rbuf[..2] == b"\r\n" {
                        this.rbuf.advance(2);
                        this.state = ChunkedDecodeState::Done;
                        return Poll::Ready(Ok(()));
                    }
                    if let Some(end) = crate::transport::http::find_http_header_end(&this.rbuf) {
                        this.rbuf.advance(end);
                        this.state = ChunkedDecodeState::Done;
                        return Poll::Ready(Ok(()));
                    }
                    if this.rbuf.len() > 4096 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "HTTP/1.1 chunk trailers exceed 4 KiB",
                        )));
                    }
                    let mut tmp = [0u8; 512];
                    let mut sub = ReadBuf::new(&mut tmp);
                    std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut sub))?;
                    let filled = sub.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF in HTTP/1.1 chunk trailers",
                        )));
                    }
                    this.rbuf.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for H1ChunkedStream {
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
}

/// Exact `Content-Length` HTTP/1.1 `stream-one` wrapper returning `UnexpectedEof` if the peer
/// disconnects before sending all declared bytes.
struct H1ExactBodyStream {
    prefix: Bytes,
    remaining: u64,
    inner: BoxStream,
}

impl H1ExactBodyStream {
    fn new(prefix: Bytes, remaining: u64, inner: BoxStream) -> Self {
        Self {
            prefix,
            remaining,
            inner,
        }
    }
}

impl AsyncRead for H1ExactBodyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 || this.remaining == 0 {
            return Poll::Ready(Ok(()));
        }
        if !this.prefix.is_empty() {
            let take = this
                .prefix
                .len()
                .min(this.remaining.min(usize::MAX as u64) as usize)
                .min(buf.remaining());
            buf.put_slice(&this.prefix[..take]);
            this.prefix.advance(take);
            this.remaining -= take as u64;
            return Poll::Ready(Ok(()));
        }
        let max_read = buf
            .remaining()
            .min(this.remaining.min(usize::MAX as u64) as usize);
        let dst = &mut buf.initialize_unfilled()[..max_read];
        let mut sub = ReadBuf::new(dst);
        std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut sub))?;
        let n = sub.filled().len();
        if n == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "early EOF in XHTTP HTTP/1.1 fixed-length stream-one body",
            )));
        }
        buf.advance(n);
        this.remaining -= n as u64;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H1ExactBodyStream {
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
}

async fn pump_h1_chunked_stream_up<R: AsyncRead + Unpin>(
    rbuf: &mut SlidingReadBuf,
    reader: &mut R,
    queue: &PacketReorderQueue,
) -> Result<()> {
    loop {
        let line_end = loop {
            if let Some(pos) = find_crlf(rbuf.as_slice()) {
                break pos;
            }
            if rbuf.len() > 256 {
                bail!("XHTTP stream-up chunk header line too long");
            }
            if rbuf.read_more(reader, 256).await? == 0 {
                bail!("unexpected EOF before XHTTP stream-up terminating 0 chunk");
            }
        };

        let chunk_size = parse_chunk_size_line(&rbuf.as_slice()[..line_end])?;
        rbuf.consume(line_end + 2);

        if chunk_size == 0 {
            loop {
                if rbuf.len() >= 2 && &rbuf.as_slice()[..2] == b"\r\n" {
                    rbuf.consume(2);
                    return Ok(());
                }
                if let Some(end) = crate::transport::http::find_http_header_end(rbuf.as_slice()) {
                    rbuf.consume(end);
                    return Ok(());
                }
                if rbuf.len() > 4096 {
                    bail!("XHTTP stream-up chunk trailers too large");
                }
                if rbuf.read_more(reader, 256).await? == 0 {
                    bail!("unexpected EOF in XHTTP stream-up chunk trailers");
                }
            }
        }

        let mut rem = chunk_size;
        while rem > 0 {
            let want = (rem.min(16 * 1024)) as usize;
            if rbuf.is_empty() && rbuf.read_more(reader, want).await? == 0 {
                bail!("unexpected EOF inside XHTTP stream-up chunk payload");
            }
            let take = rbuf.len().min(want);
            let chunk = Bytes::copy_from_slice(&rbuf.as_slice()[..take]);
            rbuf.consume(take);
            rem -= take as u64;
            queue.push_sequential(chunk).await?;
        }

        rbuf.fill_exact(reader, 2).await?;
        if &rbuf.as_slice()[..2] != b"\r\n" {
            bail!("missing CRLF after XHTTP stream-up chunk payload");
        }
        rbuf.consume(2);
    }
}

/// HTTP/1.1 `GET` downlink writer that monitors the client socket's read half in the background
/// and immediately aborts the paired [`PacketReorderQueue`] when the client disconnects.
struct H1GetDownlinkWriter {
    writer: tokio::io::WriteHalf<BoxStream>,
    queue: Arc<PacketReorderQueue>,
    peer_closed: Arc<AtomicBool>,
    write_epoch: Arc<AtomicU64>,
    local_eof_sent: bool,
    _cancel_tx: oneshot::Sender<()>,
}

fn spawn_h1_get_downlink(stream: BoxStream, queue: Arc<PacketReorderQueue>) -> H1GetDownlinkWriter {
    let (mut get_rd, get_wr) = tokio::io::split(stream);
    let peer_closed = Arc::new(AtomicBool::new(false));
    let peer_closed_w = Arc::clone(&peer_closed);
    let write_epoch = Arc::new(AtomicU64::new(0));
    let write_epoch_w = Arc::clone(&write_epoch);
    let queue_w = Arc::clone(&queue);
    let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        let mut probe = [0u8; 64];
        loop {
            tokio::select! {
                _ = &mut cancel_rx => return,
                res = get_rd.read(&mut probe) => {
                    match res {
                        Ok(0) => {
                            // Peer or reverse proxy sent `FIN` on the HTTP/1.1 `GET` stream.
                            // Preserve active `SHUT_WR` half-closed transfers (`N19`) while
                            // aborting idle abandoned sessions promptly (`P2`).
                            break;
                        }
                        Err(_) => {
                            peer_closed_w.store(true, Ordering::Release);
                            queue_w.abort();
                            return;
                        }
                        Ok(_) => {}
                    }
                }
            }
        }

        loop {
            let prev_up = queue_w.activity_epoch();
            let prev_down = write_epoch_w.load(Ordering::Acquire);
            tokio::select! {
                _ = &mut cancel_rx => return,
                _ = tokio::time::sleep(H1_GET_EOF_IDLE_GRACE) => {
                    if queue_w.is_closed() {
                        return;
                    }
                    if queue_w.activity_epoch() == prev_up
                        && write_epoch_w.load(Ordering::Acquire) == prev_down
                    {
                        peer_closed_w.store(true, Ordering::Release);
                        queue_w.abort();
                        return;
                    }
                }
            }
        }
    });

    H1GetDownlinkWriter {
        writer: get_wr,
        queue,
        peer_closed,
        write_epoch,
        local_eof_sent: false,
        _cancel_tx: cancel_tx,
    }
}

impl XhttpDownlinkMonitor for H1GetDownlinkWriter {
    fn poll_downlink_closed(&mut self, _cx: &mut Context<'_>) -> Poll<bool> {
        if self.peer_closed.load(Ordering::Acquire) {
            Poll::Ready(true)
        } else {
            Poll::Pending
        }
    }
}

impl AsyncWrite for H1GetDownlinkWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let res = Pin::new(&mut this.writer).poll_write(cx, buf);
        match &res {
            Poll::Ready(Ok(n)) if *n > 0 => {
                this.write_epoch.fetch_add(1, Ordering::Release);
            }
            Poll::Ready(Err(_)) => {
                this.peer_closed.store(true, Ordering::Release);
                this.queue.abort();
            }
            _ => {}
        }
        res
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let res = Pin::new(&mut this.writer).poll_flush(cx);
        if let Poll::Ready(Err(_)) = &res {
            this.peer_closed.store(true, Ordering::Release);
            this.queue.abort();
        }
        res
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let res = Pin::new(&mut this.writer).poll_shutdown(cx);
        if matches!(res, Poll::Ready(Ok(()))) && !this.local_eof_sent {
            this.local_eof_sent = true;
            schedule_post_downlink_eof_cleanup(Arc::clone(&this.queue));
        }
        res
    }
}

async fn read_h1_chunked_packet(
    rbuf: &mut SlidingReadBuf,
    stream: &mut BoxStream,
    max_post_bytes: usize,
) -> std::result::Result<Bytes, ChunkedReadError> {
    let mut acc = BytesMut::new();
    loop {
        let line_end = loop {
            if let Some(pos) = find_crlf(rbuf.as_slice()) {
                break pos;
            }
            if rbuf.len() > 256 {
                return Err(ChunkedReadError::Malformed);
            }
            match rbuf.read_more(stream, 256).await {
                Ok(0) | Err(_) => return Err(ChunkedReadError::Io),
                Ok(_) => {}
            }
        };

        let chunk_size = {
            let line = std::str::from_utf8(&rbuf.as_slice()[..line_end])
                .map_err(|_| ChunkedReadError::Malformed)?;
            let hex_part = line.split(';').next().unwrap_or("").trim();
            if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ChunkedReadError::Malformed);
            }
            match u128::from_str_radix(hex_part, 16) {
                Ok(n) if n > max_post_bytes as u128 => return Err(ChunkedReadError::TooLarge),
                Ok(n) => n as usize,
                Err(_) => return Err(ChunkedReadError::TooLarge),
            }
        };
        rbuf.consume(line_end + 2);

        if chunk_size == 0 {
            // Consume optional trailers + terminating CRLF
            loop {
                if rbuf.len() >= 2 && &rbuf.as_slice()[..2] == b"\r\n" {
                    rbuf.consume(2);
                    return Ok(acc.freeze());
                }
                if let Some(end) = crate::transport::http::find_http_header_end(rbuf.as_slice()) {
                    rbuf.consume(end);
                    return Ok(acc.freeze());
                }
                if rbuf.len() > 4096 {
                    return Err(ChunkedReadError::Malformed);
                }
                match rbuf.read_more(stream, 256).await {
                    Ok(0) | Err(_) => return Err(ChunkedReadError::Io),
                    Ok(_) => {}
                }
            }
        }

        if acc.len().saturating_add(chunk_size) > max_post_bytes {
            return Err(ChunkedReadError::TooLarge);
        }

        acc.reserve(chunk_size.min(16 * 1024));
        let mut rem = chunk_size;
        while rem > 0 {
            if rbuf.is_empty() {
                match rbuf.read_more(stream, rem.min(16 * 1024)).await {
                    Ok(0) | Err(_) => return Err(ChunkedReadError::Io),
                    Ok(_) => {}
                }
            }
            let take = rbuf.len().min(rem);
            acc.extend_from_slice(&rbuf.as_slice()[..take]);
            rbuf.consume(take);
            rem -= take;
        }

        // Consume trailing CRLF after chunk payload
        if rbuf.fill_exact(stream, 2).await.is_err() {
            return Err(ChunkedReadError::Io);
        }
        if &rbuf.as_slice()[..2] != b"\r\n" {
            return Err(ChunkedReadError::Malformed);
        }
        rbuf.consume(2);
    }
}

async fn read_h1_exact_bounded(
    rbuf: &mut SlidingReadBuf,
    stream: &mut BoxStream,
    body_len: usize,
) -> io::Result<Bytes> {
    if body_len == 0 {
        return Ok(Bytes::new());
    }
    let mut acc = BytesMut::with_capacity(body_len.min(16 * 1024));
    let mut rem = body_len;
    while rem > 0 {
        if rbuf.is_empty() {
            let n = rbuf.read_more(stream, rem.min(16 * 1024)).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "early EOF in XHTTP HTTP/1.1 body",
                ));
            }
        }
        let take = rbuf.len().min(rem);
        acc.extend_from_slice(&rbuf.as_slice()[..take]);
        rbuf.consume(take);
        rem -= take;
    }
    Ok(acc.freeze())
}

/// Shared session coordinator pairing XHTTP `GET` downlinks with `POST` uplinks (`stream-up` & `packet-up`)
/// across multiple concurrent HTTP/1.1 or HTTP/2 connections, while delivering accepted
/// full-duplex business streams to each connection's own dedicated `mpsc::Sender`.
pub struct XhttpSessionHub {
    pending_sessions: DashMap<String, SessionEntry>,
    max_orphan_sessions: usize,
    janitor_started: AtomicBool,
}

impl Default for XhttpSessionHub {
    fn default() -> Self {
        Self {
            pending_sessions: DashMap::new(),
            max_orphan_sessions: MAX_PENDING_ORPHAN_SESSIONS,
            janitor_started: AtomicBool::new(false),
        }
    }
}

impl std::fmt::Debug for XhttpSessionHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpSessionHub")
            .field("pending_sessions", &self.pending_sessions.len())
            .field("max_orphan_sessions", &self.max_orphan_sessions)
            .finish()
    }
}

impl XhttpSessionHub {
    pub fn new(_config: XhttpConfig) -> Arc<Self> {
        let hub = Arc::new(Self::default());
        hub.ensure_janitor();
        hub
    }

    #[cfg(test)]
    fn with_max_orphan_sessions(max_orphan_sessions: usize) -> Arc<Self> {
        let hub = Arc::new(Self {
            pending_sessions: DashMap::new(),
            max_orphan_sessions: max_orphan_sessions.max(1),
            janitor_started: AtomicBool::new(false),
        });
        hub.ensure_janitor();
        hub
    }

    fn ensure_janitor(self: &Arc<Self>) {
        if self.janitor_started.load(Ordering::Acquire) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self
            .janitor_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let weak = Arc::downgrade(self);
            handle.spawn(async move {
                let mut ticker = tokio::time::interval(SESSION_JANITOR_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await;
                while let Some(hub) = weak.upgrade() {
                    hub.purge_stale_sessions();
                    drop(hub);
                    ticker.tick().await;
                }
            });
        }
    }

    fn max_buf_for(config: &XhttpConfig) -> usize {
        config
            .extra
            .sc_max_buffered_posts
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(DEFAULT_MAX_BUFFERED_POSTS)
            .max(2)
    }

    fn max_post_bytes_for(config: &XhttpConfig) -> usize {
        config
            .extra
            .sc_max_each_post_bytes
            .map(|r| r.max.max(1) as usize)
            .unwrap_or(DEFAULT_MAX_EACH_POST_BYTES as usize)
    }

    fn evict_excess_orphans_for_new_entry(&self) {
        if self.pending_sessions.len() < self.max_orphan_sessions {
            return;
        }
        loop {
            let mut orphan_count = 0usize;
            let mut oldest: Option<(String, Instant)> = None;
            for item in self.pending_sessions.iter() {
                if !item.value().attached.load(Ordering::Acquire) {
                    orphan_count += 1;
                    let ts = *item.value().last_active.lock();
                    if oldest.as_ref().is_none_or(|(_, best_ts)| ts < *best_ts) {
                        oldest = Some((item.key().clone(), ts));
                    }
                }
            }
            if orphan_count < self.max_orphan_sessions {
                break;
            }
            let Some((victim_key, _)) = oldest else {
                break;
            };
            if let Some((_, evicted)) = self
                .pending_sessions
                .remove_if(&victim_key, |_, v| !v.attached.load(Ordering::Acquire))
            {
                evicted.queue.abort();
            } else {
                break;
            }
        }
    }

    fn get_or_create_queue(
        &self,
        session_id: &str,
        max_buf: usize,
    ) -> Option<Arc<PacketReorderQueue>> {
        self.purge_stale_sessions();
        let now = Instant::now();
        if let Some(mut existing) = self.pending_sessions.get_mut(session_id) {
            if existing.queue.is_aborted() {
                existing.queue = PacketReorderQueue::new(max_buf);
                existing.attached.store(false, Ordering::Release);
            }
            *existing.last_active.lock() = now;
            return Some(Arc::clone(&existing.queue));
        }

        self.evict_excess_orphans_for_new_entry();

        let mut entry = self
            .pending_sessions
            .entry(session_id.to_string())
            .or_insert_with(|| SessionEntry {
                queue: PacketReorderQueue::new(max_buf),
                last_active: SyncMutex::new(now),
                attached: AtomicBool::new(false),
            });
        if entry.queue.is_aborted() {
            entry.queue = PacketReorderQueue::new(max_buf);
            entry.attached.store(false, Ordering::Release);
        }
        *entry.last_active.lock() = now;
        Some(Arc::clone(&entry.queue))
    }

    fn attach_downlink(
        self: &Arc<Self>,
        session_id: &str,
        max_buf: usize,
    ) -> Option<(Arc<PacketReorderQueue>, XhttpSessionDropGuard)> {
        self.purge_stale_sessions();
        if !self.pending_sessions.contains_key(session_id) {
            self.evict_excess_orphans_for_new_entry();
        }
        let now = Instant::now();
        let mut entry = self
            .pending_sessions
            .entry(session_id.to_string())
            .or_insert_with(|| SessionEntry {
                queue: PacketReorderQueue::new(max_buf),
                last_active: SyncMutex::new(now),
                attached: AtomicBool::new(false),
            });
        if entry.queue.is_aborted() {
            entry.queue = PacketReorderQueue::new(max_buf);
            entry.attached.store(false, Ordering::Release);
        }
        if entry.attached.swap(true, Ordering::AcqRel) {
            return None;
        }
        *entry.last_active.lock() = now;
        let queue = Arc::clone(&entry.queue);
        queue.mark_attached();
        let guard = XhttpSessionDropGuard {
            hub: Arc::clone(self),
            session_id: session_id.to_string(),
            queue: Arc::clone(&queue),
        };
        Some((queue, guard))
    }

    pub fn purge_stale_sessions(&self) {
        if self.pending_sessions.is_empty() {
            return;
        }
        let now = Instant::now();
        self.pending_sessions.retain(|_, v| {
            if v.queue.is_aborted() {
                return false;
            }
            if v.attached.load(Ordering::Acquire) {
                return true;
            }
            let alive = now.saturating_duration_since(*v.last_active.lock()) <= ORPHAN_SESSION_TTL;
            if !alive {
                v.queue.abort();
            }
            alive
        });
    }

    /// Accepts an incoming HTTP/2 or HTTP/1.1 connection and multiplexes all proxy streams
    /// completed on this connection onto a dedicated per-connection channel while sharing
    /// `pending_sessions` across connections for Split-HTTP (`packet-up` / `stream-up`) pairing.
    pub async fn accept_connection(
        self: &Arc<Self>,
        mut stream: BoxStream,
        mut base_meta: ConnectionMeta,
        config: XhttpConfig,
    ) -> Result<mpsc::Receiver<(BoxStream, ConnectionMeta)>> {
        self.ensure_janitor();
        base_meta.clear_vision_direct();

        let mut rbuf = SlidingReadBuf::with_capacity(2048);
        let peek = rbuf.fill_exact(&mut stream, 4).await?;

        // 1. HTTP/2 connection preface (`"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"`)
        if peek == b"PRI " {
            let restored = PrefixedStream::boxed(rbuf.take_remaining(), stream);
            let mut h2_builder = h2::server::Builder::new();
            h2_builder
                .initial_window_size(1_048_576)
                .initial_connection_window_size(2_097_152)
                .max_concurrent_streams(256);
            if let Some(max_hdr) = config.extra.server_max_header_bytes
                && max_hdr > 0
            {
                h2_builder.max_header_list_size(max_hdr as u32);
            }
            let mut conn = h2_builder
                .handshake::<BoxStream, Bytes>(restored)
                .await
                .map_err(|e| anyhow!("XHTTP H2 handshake failed: {e}"))?;

            let (conn_tx, conn_rx) = mpsc::channel::<(BoxStream, ConnectionMeta)>(128);
            let hub = Arc::clone(self);

            tokio::spawn(async move {
                let max_buf = Self::max_buf_for(&config);
                let max_post_bytes = Self::max_post_bytes_for(&config);
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let hub = Arc::clone(&hub);
                    let cfg = config.clone();
                    let tx = conn_tx.clone();
                    let mut req_meta = base_meta.clone();
                    req_meta.network = "xhttp";
                    req_meta.clear_vision_direct();

                    if cfg.accept_proxy_headers
                        && let Some(real_ip) = extract_forwarded_ip(
                            req.headers()
                                .iter()
                                .map(|(k, v)| (k.as_str(), v.as_bytes())),
                        )
                    {
                        req_meta.real_peer_addr =
                            SocketAddr::new(real_ip, req_meta.real_peer_addr.port());
                    }

                    tokio::spawn(async move {
                        let req_host = req
                            .uri()
                            .authority()
                            .map(|a| a.as_str())
                            .or_else(|| {
                                req.headers()
                                    .get(http::header::HOST)
                                    .and_then(|v| v.to_str().ok())
                            });
                        if !validate_xhttp_host(&cfg.host, req_host)
                            || match_xhttp_base_path(&cfg.path, req.uri().path()).is_none()
                        {
                            let not_found = Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(())
                                .unwrap();
                            let _ = respond.send_response(not_found, true);
                            return;
                        }

                        // 1. CORS Preflight OPTIONS
                        if req.method() == Method::OPTIONS {
                            let cors = Response::builder()
                                .status(StatusCode::NO_CONTENT)
                                .header("access-control-allow-origin", "*")
                                .header(
                                    "access-control-allow-methods",
                                    "GET, POST, PUT, OPTIONS",
                                )
                                .header("access-control-allow-headers", "*")
                                .body(())
                                .unwrap();
                            let _ = respond.send_response(cors, true);
                            return;
                        }

                        let raw_uri = req
                            .uri()
                            .path_and_query()
                            .map(|pq| pq.as_str())
                            .unwrap_or(req.uri().path());
                        let parsed = extract_xhttp_request_meta(
                            &cfg.path,
                            raw_uri,
                            req.headers(),
                            &cfg.extra,
                        );

                        // 2. Downlink `GET` (paired with `stream-up` or `packet-up` via `session_id`),
                        //    unless `uplinkHTTPMethod = "GET"` is configured and this request carries uplink framing (`N20`).
                        let is_get_uplink = req.method() == Method::GET
                            && cfg
                                .extra
                                .uplink_http_method
                                .trim()
                                .eq_ignore_ascii_case("GET")
                            && (cfg.mode.eq_ignore_ascii_case("stream-one")
                                || parsed.session_id.is_none()
                                || parsed.seq.is_some()
                                || !req.body().is_end_stream()
                                || extract_xhttp_uplink_data(req.headers(), &cfg.extra)
                                    .ok()
                                    .flatten()
                                    .is_some_and(|b| !b.is_empty()));
                        if req.method() == Method::GET && !is_get_uplink {
                            let Some(sid) = parsed.session_id else {
                                let bad = Response::builder()
                                    .status(StatusCode::BAD_REQUEST)
                                    .body(())
                                    .unwrap();
                                let _ = respond.send_response(bad, true);
                                return;
                            };

                            let Some((queue, drop_guard)) = hub.attach_downlink(&sid, max_buf)
                            else {
                                let bad = Response::builder()
                                    .status(StatusCode::BAD_REQUEST)
                                    .body(())
                                    .unwrap();
                                let _ = respond.send_response(bad, true);
                                return;
                            };
                            let mut resp =
                                Response::builder().status(StatusCode::OK).body(()).unwrap();
                            apply_xhttp_downlink_headers(&cfg.extra, resp.headers_mut());

                            if let Ok(send_stream) = respond.send_response(resp, false) {
                                let writer =
                                    H2SendOnlyWriter::with_queue(send_stream, Arc::clone(&queue));
                                let composite =
                                    XhttpUploadStream::with_drop_guard(queue, writer, drop_guard);
                                let _ = tx.send((Box::new(composite), req_meta)).await;
                            }
                            return;
                        }

                        if !is_valid_xhttp_uplink_method(req.method().as_str(), &cfg) {
                            let not_found = Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(())
                                .unwrap();
                            let _ = respond.send_response(not_found, true);
                            return;
                        }

                        let hdr_uplink = match extract_xhttp_uplink_data(req.headers(), &cfg.extra)
                        {
                            Ok(opt) => opt,
                            Err(_) => {
                                if let Some(ref sid) = parsed.session_id
                                    && let Some(entry) = hub.pending_sessions.get(sid)
                                {
                                    entry.queue.abort();
                                }
                                let bad = Response::builder()
                                    .status(StatusCode::BAD_REQUEST)
                                    .body(())
                                    .unwrap();
                                let _ = respond.send_response(bad, true);
                                return;
                            }
                        };

                        // 3. `stream-one` (uplink method with no `session_id`): full-duplex single H2 stream!
                        if parsed.session_id.is_none() {
                            let mut resp =
                                Response::builder().status(StatusCode::OK).body(()).unwrap();
                            apply_xhttp_downlink_headers(&cfg.extra, resp.headers_mut());
                            if let Ok(send_stream) = respond.send_response(resp, false) {
                                let h2_stream = H2Stream::new(req.into_body(), send_stream);
                                let stream_out: BoxStream = match hdr_uplink {
                                    Some(prefix) if !prefix.is_empty() => {
                                        PrefixedStream::boxed(prefix, h2_stream)
                                    }
                                    _ => Box::new(h2_stream),
                                };
                                let _ = tx.send((stream_out, req_meta)).await;
                            }
                            return;
                        }

                        // 4. `packet-up` (`session_id` + `seq`) or `stream-up` (`session_id`, no `seq`)
                        let sid = parsed.session_id.unwrap();
                        if let Some(seq) = parsed.seq {
                            if let Some(ref hbytes) = hdr_uplink
                                && hbytes.len() > max_post_bytes
                            {
                                if let Some(entry) = hub.pending_sessions.get(&sid) {
                                    entry.queue.abort();
                                }
                                let resp = Response::builder()
                                    .status(StatusCode::PAYLOAD_TOO_LARGE)
                                    .header("access-control-allow-origin", "*")
                                    .body(())
                                    .unwrap();
                                let _ = respond.send_response(resp, true);
                                return;
                            }

                            let mut expected_clen: Option<usize> = None;
                            // Check Content-Length upfront before allocating/buffering!
                            if let Some(cl_val) = req.headers().get(http::header::CONTENT_LENGTH) {
                                let Ok(cl_str) = cl_val.to_str() else {
                                    if let Some(entry) = hub.pending_sessions.get(&sid) {
                                        entry.queue.abort();
                                    }
                                    let resp = Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .header("access-control-allow-origin", "*")
                                        .body(())
                                        .unwrap();
                                    let _ = respond.send_response(resp, true);
                                    return;
                                };
                                match parse_content_length_value(cl_str) {
                                    H1BodyLen::Invalid => {
                                        if let Some(entry) = hub.pending_sessions.get(&sid) {
                                            entry.queue.abort();
                                        }
                                        let resp = Response::builder()
                                            .status(StatusCode::BAD_REQUEST)
                                            .header("access-control-allow-origin", "*")
                                            .body(())
                                            .unwrap();
                                        let _ = respond.send_response(resp, true);
                                        return;
                                    }
                                    H1BodyLen::Overflow => {
                                        let resp = Response::builder()
                                            .status(StatusCode::PAYLOAD_TOO_LARGE)
                                            .header("access-control-allow-origin", "*")
                                            .body(())
                                            .unwrap();
                                        let _ = respond.send_response(resp, true);
                                        return;
                                    }
                                    H1BodyLen::Exact(n) if n > max_post_bytes as u128 => {
                                        let resp = Response::builder()
                                            .status(StatusCode::PAYLOAD_TOO_LARGE)
                                            .header("access-control-allow-origin", "*")
                                            .body(())
                                            .unwrap();
                                        let _ = respond.send_response(resp, true);
                                        return;
                                    }
                                    H1BodyLen::Exact(n) => {
                                        expected_clen = Some(n as usize);
                                    }
                                    _ => {}
                                }
                            }

                            let Some(queue) = hub.get_or_create_queue(&sid, max_buf) else {
                                let resp = Response::builder()
                                    .status(StatusCode::SERVICE_UNAVAILABLE)
                                    .body(())
                                    .unwrap();
                                let _ = respond.send_response(resp, true);
                                return;
                            };
                            let mut body = req.into_body();
                            let mut acc = BytesMut::new();
                            let mut body_err = false;
                            while let Some(res) = body.data().await {
                                match res {
                                    Ok(chunk) => {
                                        if acc.len().saturating_add(chunk.len()) > max_post_bytes {
                                            queue.abort();
                                            let resp = Response::builder()
                                                .status(StatusCode::PAYLOAD_TOO_LARGE)
                                                .header("access-control-allow-origin", "*")
                                                .body(())
                                                .unwrap();
                                            let _ = respond.send_response(resp, true);
                                            return;
                                        }
                                        let _ = body.flow_control().release_capacity(chunk.len());
                                        acc.extend_from_slice(&chunk);
                                    }
                                    Err(_) => {
                                        body_err = true;
                                        break;
                                    }
                                }
                            }
                            if body_err || expected_clen.is_some_and(|exp| acc.len() != exp) {
                                queue.abort();
                                let resp = Response::builder()
                                    .status(StatusCode::BAD_REQUEST)
                                    .header("access-control-allow-origin", "*")
                                    .body(())
                                    .unwrap();
                                let _ = respond.send_response(resp, true);
                                return;
                            }
                            let Ok(merged_payload) =
                                merge_uplink_payloads(hdr_uplink, acc.freeze(), max_post_bytes)
                            else {
                                queue.abort();
                                let resp = Response::builder()
                                    .status(StatusCode::PAYLOAD_TOO_LARGE)
                                    .header("access-control-allow-origin", "*")
                                    .body(())
                                    .unwrap();
                                let _ = respond.send_response(resp, true);
                                return;
                            };
                            let ok = queue.push_packet(seq, merged_payload).await.is_ok();
                            let status = if ok {
                                StatusCode::OK
                            } else {
                                StatusCode::BAD_REQUEST
                            };
                            let resp = Response::builder()
                                .status(status)
                                .header("access-control-allow-origin", "*")
                                .body(())
                                .unwrap();
                            let _ = respond.send_response(resp, true);
                        } else {
                            // `stream-up`: validate optional `Content-Length`, immediately send `200 OK`
                            // headers and stream periodic `'X'` padding chunks every
                            // `scStreamUpServerSecs` until the uplink closes cleanly.
                            let mut expected_clen: Option<u64> = None;
                            if let Some(cl_val) = req.headers().get(http::header::CONTENT_LENGTH) {
                                let valid = cl_val
                                    .to_str()
                                    .ok()
                                    .and_then(|s| match parse_content_length_value(s) {
                                        H1BodyLen::Exact(n) => u64::try_from(n).ok(),
                                        _ => None,
                                    });
                                let Some(n) = valid else {
                                    if let Some(entry) = hub.pending_sessions.get(&sid) {
                                        entry.queue.abort();
                                    }
                                    let resp = Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .header("access-control-allow-origin", "*")
                                        .body(())
                                        .unwrap();
                                    let _ = respond.send_response(resp, true);
                                    return;
                                };
                                expected_clen = Some(n);
                            }

                            let Some(queue) = hub.get_or_create_queue(&sid, max_buf) else {
                                let resp = Response::builder()
                                    .status(StatusCode::SERVICE_UNAVAILABLE)
                                    .body(())
                                    .unwrap();
                                let _ = respond.send_response(resp, true);
                                return;
                            };

                            let keepalive_enabled =
                                should_send_stream_up_padding(&cfg, req.headers());
                            let secs_opt = resolve_stream_up_server_secs(&cfg);
                            let mut resp =
                                Response::builder().status(StatusCode::OK).body(()).unwrap();
                            apply_xhttp_downlink_headers(&cfg.extra, resp.headers_mut());

                            let (close_tx, close_rx) = oneshot::channel::<()>();
                            if let Ok(send_stream) = respond.send_response(resp, false) {
                                let cfg_for_pad = cfg.clone();
                                tokio::spawn(async move {
                                    run_stream_up_h2_keepalive(
                                        H2SendOnlyWriter::new(send_stream),
                                        cfg_for_pad,
                                        keepalive_enabled,
                                        secs_opt,
                                        close_rx,
                                    )
                                    .await;
                                });
                            }

                            let mut stream_ok = true;
                            if let Some(hbytes) = hdr_uplink
                                && !hbytes.is_empty()
                                && queue.push_sequential(hbytes).await.is_err()
                            {
                                stream_ok = false;
                            }
                            let mut body = req.into_body();
                            let mut total_received: u64 = 0;
                            while stream_ok && let Some(res) = body.data().await {
                                match res {
                                    Ok(chunk) => {
                                        total_received =
                                            total_received.saturating_add(chunk.len() as u64);
                                        if expected_clen.is_some_and(|exp| total_received > exp) {
                                            stream_ok = false;
                                            break;
                                        }
                                        let _ = body.flow_control().release_capacity(chunk.len());
                                        if queue.push_sequential(chunk).await.is_err() {
                                            stream_ok = false;
                                            break;
                                        }
                                    }
                                    Err(_) => {
                                        stream_ok = false;
                                        break;
                                    }
                                }
                            }
                            if stream_ok
                                && expected_clen.is_none_or(|exp| total_received == exp)
                            {
                                queue.finish();
                            } else {
                                queue.abort();
                            }
                            let _ = close_tx.send(());
                        }
                    });
                }
            });

            return Ok(conn_rx);
        }

        // 2. HTTP/1.1 connection (`stream-one` or Split-HTTP `GET` / `packet-up` / `stream-up`)
        let (conn_tx, conn_rx) = mpsc::channel::<(BoxStream, ConnectionMeta)>(16);
        let max_buf = Self::max_buf_for(&config);
        let max_post_bytes = Self::max_post_bytes_for(&config);
        let h1_max_hdr_bytes = h1_max_header_bytes_for(&config);
        let h1_max_hdr_slots = (h1_max_hdr_bytes / 16).clamp(64, 1024);

        loop {
            let hdr_end = loop {
                if let Some(pos) = crate::transport::http::find_http_header_end(rbuf.as_slice()) {
                    if pos > h1_max_hdr_bytes {
                        bail!("XHTTP HTTP/1.1 header exceeds server_max_header_bytes");
                    }
                    break pos;
                }
                if rbuf.len() >= h1_max_hdr_bytes {
                    bail!("XHTTP HTTP/1.1 header too large");
                }
                let read_chunk = (h1_max_hdr_bytes - rbuf.len()).clamp(64, 4096);
                if rbuf.read_more(&mut stream, read_chunk).await? == 0 {
                    bail!("unexpected EOF in XHTTP HTTP/1.1 request");
                }
            };

            let (method_str, raw_uri, hdr_map, body_len_kind, forwarded_ip) = {
                let mut raw_headers = vec![httparse::EMPTY_HEADER; h1_max_hdr_slots];
                let mut req = httparse::Request::new(&mut raw_headers);
                req.parse(&rbuf.as_slice()[..hdr_end])?;

                let method = req
                    .method
                    .ok_or_else(|| anyhow!("missing HTTP/1.1 method"))?
                    .to_ascii_uppercase();
                let uri = req
                    .path
                    .ok_or_else(|| anyhow!("missing HTTP/1.1 request URI"))?
                    .to_string();

                let mut map = HeaderMap::new();
                for h in req.headers.iter() {
                    if let (Ok(hn), Ok(hv)) = (
                        HeaderName::from_bytes(h.name.as_bytes()),
                        HeaderValue::from_bytes(h.value),
                    ) {
                        map.append(hn, hv);
                    }
                }
                let blen = parse_h1_body_len(req.headers.iter().map(|h| (h.name, h.value)));
                let f_ip = if config.accept_proxy_headers {
                    extract_forwarded_ip(req.headers.iter().map(|h| (h.name, h.value)))
                } else {
                    None
                };
                (method, uri, map, blen, f_ip)
            };

            rbuf.consume(hdr_end);

            let req_host = hdr_map
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok());
            let req_path = extract_xhttp_uri_path(&raw_uri);
            if !validate_xhttp_host(&config.host, req_host)
                || match_xhttp_base_path(&config.path, req_path).is_none()
            {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
                drop(conn_tx);
                return Ok(conn_rx);
            }

            let mut req_meta = base_meta.clone();
            req_meta.network = "xhttp";
            req_meta.clear_vision_direct();
            if let Some(real_ip) = forwarded_ip {
                req_meta.real_peer_addr =
                    SocketAddr::new(real_ip, req_meta.real_peer_addr.port());
            }

            if method_str == "OPTIONS" {
                let cors = "HTTP/1.1 200 OK\r\n\
                            Access-Control-Allow-Origin: *\r\n\
                            Access-Control-Allow-Methods: GET, POST, PUT, OPTIONS\r\n\
                            Access-Control-Allow-Headers: *\r\n\
                            Content-Length: 0\r\n\
                            Connection: keep-alive\r\n\r\n";
                stream.write_all(cors.as_bytes()).await?;
                stream.flush().await?;
                continue;
            }

            let parsed =
                extract_xhttp_request_meta(&config.path, &raw_uri, &hdr_map, &config.extra);

            let h1_has_body = !matches!(body_len_kind, H1BodyLen::None | H1BodyLen::Exact(0));
            let is_get_uplink = method_str == "GET"
                && config
                    .extra
                    .uplink_http_method
                    .trim()
                    .eq_ignore_ascii_case("GET")
                && (config.mode.eq_ignore_ascii_case("stream-one")
                    || parsed.session_id.is_none()
                    || parsed.seq.is_some()
                    || h1_has_body
                    || extract_xhttp_uplink_data(&hdr_map, &config.extra)
                        .ok()
                        .flatten()
                        .is_some_and(|b| !b.is_empty()));
            if method_str == "GET" && !is_get_uplink {
                let Some(sid) = parsed.session_id else {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    bail!("XHTTP HTTP/1.1 GET missing session_id");
                };
                let Some((queue, drop_guard)) = self.attach_downlink(&sid, max_buf) else {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    bail!("XHTTP HTTP/1.1 GET session already attached");
                };
                let resp_str = format_http11_downlink_response(&config);
                stream.write_all(resp_str.as_bytes()).await?;
                stream.flush().await?;

                let writer = spawn_h1_get_downlink(stream, Arc::clone(&queue));
                let composite = XhttpUploadStream::with_drop_guard(queue, writer, drop_guard);
                let _ = conn_tx.send((Box::new(composite), req_meta)).await;
                return Ok(conn_rx);
            }

            if !is_valid_xhttp_uplink_method(&method_str, &config) {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
                drop(conn_tx);
                return Ok(conn_rx);
            }

            let initial_hdr_uplink = match extract_xhttp_uplink_data(&hdr_map, &config.extra) {
                Ok(opt) => opt,
                Err(_) => {
                    if let Some(ref sid) = parsed.session_id
                        && let Some(entry) = self.pending_sessions.get(sid)
                    {
                        entry.queue.abort();
                    }
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                    drop(conn_tx);
                    return Ok(conn_rx);
                }
            };

            if parsed.session_id.is_none() {
                // HTTP/1.1 `stream-one`
                let out: BoxStream = match body_len_kind {
                    H1BodyLen::Invalid => {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 400 Bad Request\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        drop(conn_tx);
                        return Ok(conn_rx);
                    }
                    H1BodyLen::Overflow => {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 413 Payload Too Large\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        drop(conn_tx);
                        return Ok(conn_rx);
                    }
                    H1BodyLen::Exact(n) => {
                        let Ok(len_u64) = u64::try_from(n) else {
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 413 Payload Too Large\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            drop(conn_tx);
                            return Ok(conn_rx);
                        };
                        let resp_str = format_http11_downlink_response(&config);
                        let leftover = rbuf.take_remaining();
                        stream.write_all(resp_str.as_bytes()).await?;
                        stream.flush().await?;
                        Box::new(H1ExactBodyStream::new(leftover, len_u64, stream))
                    }
                    H1BodyLen::Chunked => {
                        let resp_str = format_http11_downlink_response(&config);
                        let leftover = rbuf.take_remaining();
                        stream.write_all(resp_str.as_bytes()).await?;
                        stream.flush().await?;
                        Box::new(H1ChunkedStream::new(leftover, stream))
                    }
                    H1BodyLen::None => {
                        let resp_str = format_http11_downlink_response(&config);
                        let leftover = rbuf.take_remaining();
                        stream.write_all(resp_str.as_bytes()).await?;
                        stream.flush().await?;
                        PrefixedStream::boxed(leftover, stream)
                    }
                };
                let out_with_hdr = match initial_hdr_uplink {
                    Some(prefix) if !prefix.is_empty() => PrefixedStream::boxed(prefix, out),
                    _ => out,
                };
                let _ = conn_tx.send((out_with_hdr, req_meta)).await;
                return Ok(conn_rx);
            }

            let uses_hdr_placement =
                UplinkDataPlacement::from_extra(&config.extra) != UplinkDataPlacement::Body;

            // Enforce `max_post_bytes` and framing validity upfront on initial HTTP/1.1 `packet-up` request!
            if parsed.seq.is_some() {
                let first_sid_ref = parsed.session_id.as_deref().unwrap_or("");
                if initial_hdr_uplink
                    .as_ref()
                    .is_some_and(|b| b.len() > max_post_bytes)
                {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 413 Payload Too Large\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                    drop(conn_tx);
                    return Ok(conn_rx);
                }
                match body_len_kind {
                    H1BodyLen::Overflow => {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 413 Payload Too Large\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        drop(conn_tx);
                        return Ok(conn_rx);
                    }
                    H1BodyLen::Exact(n) if n > max_post_bytes as u128 => {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 413 Payload Too Large\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        drop(conn_tx);
                        return Ok(conn_rx);
                    }
                    H1BodyLen::Invalid => {
                        if let Some(entry) = self.pending_sessions.get(first_sid_ref) {
                            entry.queue.abort();
                        }
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 400 Bad Request\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        drop(conn_tx);
                        return Ok(conn_rx);
                    }
                    H1BodyLen::None if !uses_hdr_placement => {
                        if let Some(entry) = self.pending_sessions.get(first_sid_ref) {
                            entry.queue.abort();
                        }
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 400 Bad Request\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        drop(conn_tx);
                        return Ok(conn_rx);
                    }
                    _ => {}
                }
            }

            // HTTP/1.1 Split-HTTP uplink (`packet-up` or `stream-up`):
            // drive the current & any subsequent keep-alive HTTP/1.1 requests in a background task!
            let hub = Arc::clone(self);
            let cfg = config.clone();
            let first_sid = parsed.session_id.unwrap();
            let first_seq = parsed.seq;
            let first_blen = body_len_kind;
            let first_hdrs = hdr_map;

            tokio::spawn(async move {
                let mut cur_sid = first_sid;
                let mut cur_seq = first_seq;
                let mut cur_blen = first_blen;
                let mut cur_hdrs = first_hdrs;

                loop {
                    let cur_hdr_uplink = match extract_xhttp_uplink_data(&cur_hdrs, &cfg.extra) {
                        Ok(opt) => opt,
                        Err(_) => {
                            if let Some(entry) = hub.pending_sessions.get(&cur_sid) {
                                entry.queue.abort();
                            }
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            break;
                        }
                    };

                    if let Some(seq) = cur_seq {
                        let Some(queue) = hub.get_or_create_queue(&cur_sid, max_buf) else {
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            break;
                        };
                        let body_bytes = match cur_blen {
                            H1BodyLen::Overflow => {
                                queue.abort();
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 413 Payload Too Large\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                                let _ = stream.flush().await;
                                let _ = stream.shutdown().await;
                                break;
                            }
                            H1BodyLen::Exact(n) if n > max_post_bytes as u128 => {
                                queue.abort();
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 413 Payload Too Large\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                                let _ = stream.flush().await;
                                let _ = stream.shutdown().await;
                                break;
                            }
                            H1BodyLen::Invalid => {
                                queue.abort();
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 400 Bad Request\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                                let _ = stream.flush().await;
                                let _ = stream.shutdown().await;
                                break;
                            }
                            H1BodyLen::None if !uses_hdr_placement => {
                                queue.abort();
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 400 Bad Request\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                                let _ = stream.flush().await;
                                let _ = stream.shutdown().await;
                                break;
                            }
                            H1BodyLen::None => Bytes::new(),
                            H1BodyLen::Exact(n) => {
                                match read_h1_exact_bounded(&mut rbuf, &mut stream, n as usize)
                                    .await
                                {
                                    Ok(b) => b,
                                    Err(_) => {
                                        queue.abort();
                                        let _ = stream.shutdown().await;
                                        break;
                                    }
                                }
                            }
                            H1BodyLen::Chunked => {
                                match read_h1_chunked_packet(&mut rbuf, &mut stream, max_post_bytes)
                                    .await
                                {
                                    Ok(b) => b,
                                    Err(ChunkedReadError::TooLarge) => {
                                        queue.abort();
                                        let _ = stream
                                            .write_all(
                                                b"HTTP/1.1 413 Payload Too Large\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                            )
                                            .await;
                                        let _ = stream.flush().await;
                                        let _ = stream.shutdown().await;
                                        break;
                                    }
                                    Err(ChunkedReadError::Malformed) => {
                                        queue.abort();
                                        let _ = stream
                                            .write_all(
                                                b"HTTP/1.1 400 Bad Request\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                            )
                                            .await;
                                        let _ = stream.flush().await;
                                        let _ = stream.shutdown().await;
                                        break;
                                    }
                                    Err(ChunkedReadError::Io) => {
                                        queue.abort();
                                        let _ = stream.shutdown().await;
                                        break;
                                    }
                                }
                            }
                        };

                        let Ok(payload) =
                            merge_uplink_payloads(cur_hdr_uplink, body_bytes, max_post_bytes)
                        else {
                            queue.abort();
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 413 Payload Too Large\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            break;
                        };

                        let ok = queue.push_packet(seq, payload).await.is_ok();
                        let reply: &[u8] = if ok {
                            b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"
                        } else {
                            b"HTTP/1.1 400 Bad Request\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\n\r\n"
                        };
                        if stream.write_all(reply).await.is_err() || stream.flush().await.is_err()
                        {
                            break;
                        }
                    } else {
                        let Some(queue) = hub.get_or_create_queue(&cur_sid, max_buf) else {
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            break;
                        };
                        match cur_blen {
                            H1BodyLen::Invalid => {
                                queue.abort();
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 400 Bad Request\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                                let _ = stream.flush().await;
                                let _ = stream.shutdown().await;
                                break;
                            }
                            H1BodyLen::None if !uses_hdr_placement => {
                                queue.abort();
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 400 Bad Request\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                                let _ = stream.flush().await;
                                let _ = stream.shutdown().await;
                                break;
                            }
                            H1BodyLen::Overflow => {
                                queue.abort();
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 413 Payload Too Large\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                                let _ = stream.flush().await;
                                let _ = stream.shutdown().await;
                                break;
                            }
                            H1BodyLen::None | H1BodyLen::Exact(_) | H1BodyLen::Chunked => {}
                        }

                        let keepalive_enabled =
                            should_send_stream_up_padding(&cfg, &cur_hdrs);
                        let secs_opt = resolve_stream_up_server_secs(&cfg);
                        let resp_hdr = format_http11_stream_up_chunked_response(&cfg);
                        if stream.write_all(resp_hdr.as_bytes()).await.is_err()
                            || stream.flush().await.is_err()
                        {
                            queue.abort();
                            break;
                        }

                        let (mut h1_r, mut h1_w) = tokio::io::split(stream);
                        let (close_tx, close_rx) = oneshot::channel::<()>();
                        let cfg_for_pad = cfg.clone();

                        // `stream-up`: decode chunked or exact-length body while concurrently
                        // streaming periodic chunked `'X'` keepalives.
                        let uplink_fut = async {
                            let hdr_ok = match cur_hdr_uplink {
                                Some(hbytes) if !hbytes.is_empty() => {
                                    queue.push_sequential(hbytes).await.is_ok()
                                }
                                _ => true,
                            };
                            let clean_eof = hdr_ok
                                && match cur_blen {
                                    H1BodyLen::None if uses_hdr_placement => true,
                                    H1BodyLen::Exact(n) => {
                                        if let Ok(mut remaining) = u64::try_from(n) {
                                            let mut ok = true;
                                            while remaining > 0 {
                                                let want = (remaining.min(8192)) as usize;
                                                if rbuf.is_empty() {
                                                    match rbuf.read_more(&mut h1_r, want).await {
                                                        Ok(0) | Err(_) => {
                                                            ok = false;
                                                            break;
                                                        }
                                                        Ok(_) => {}
                                                    }
                                                }
                                                let take = rbuf.len().min(want);
                                                let chunk = Bytes::copy_from_slice(
                                                    &rbuf.as_slice()[..take],
                                                );
                                                rbuf.consume(take);
                                                remaining -= take as u64;
                                                if queue.push_sequential(chunk).await.is_err() {
                                                    ok = false;
                                                    break;
                                                }
                                            }
                                            ok && remaining == 0
                                        } else {
                                            false
                                        }
                                    }
                                    H1BodyLen::Chunked => {
                                        pump_h1_chunked_stream_up(&mut rbuf, &mut h1_r, &queue)
                                            .await
                                            .is_ok()
                                    }
                                    _ => false,
                                };
                            if clean_eof {
                                queue.finish();
                            } else {
                                queue.abort();
                            }
                            let _ = close_tx.send(());
                        };

                        let keepalive_fut = run_stream_up_h1_chunked_keepalive(
                            &mut h1_w,
                            cfg_for_pad,
                            keepalive_enabled,
                            secs_opt,
                            close_rx,
                        );
                        tokio::join!(uplink_fut, keepalive_fut);
                        break;
                    }

                    // Read subsequent keep-alive HTTP/1.1 requests on the same TCP connection,
                    // strictly dispatching by `req.method` (`OPTIONS` -> 200 CORS, `GET` -> downlink,
                    // uplink method -> uplink).
                    let next_req_parsed = loop {
                        let next_hdr_end = loop {
                            if let Some(pos) =
                                crate::transport::http::find_http_header_end(rbuf.as_slice())
                            {
                                if pos > h1_max_hdr_bytes {
                                    break None;
                                }
                                break Some(pos);
                            }
                            if rbuf.len() >= h1_max_hdr_bytes {
                                break None;
                            }
                            let read_chunk = (h1_max_hdr_bytes - rbuf.len()).clamp(64, 4096);
                            match rbuf.read_more(&mut stream, read_chunk).await {
                                Ok(0) | Err(_) => break None,
                                Ok(_) => {}
                            }
                        };
                        let Some(hdr_end) = next_hdr_end else {
                            break None;
                        };

                        let parsed_hdr = {
                            let mut raw_headers = vec![httparse::EMPTY_HEADER; h1_max_hdr_slots];
                            let mut req = httparse::Request::new(&mut raw_headers);
                            if req.parse(&rbuf.as_slice()[..hdr_end]).is_err() {
                                None
                            } else if let (Some(m), Some(u)) = (req.method, req.path) {
                                let method = m.to_ascii_uppercase();
                                let uri = u.to_owned();
                                let mut map = HeaderMap::new();
                                for h in req.headers.iter() {
                                    if let (Ok(hn), Ok(hv)) = (
                                        HeaderName::from_bytes(h.name.as_bytes()),
                                        HeaderValue::from_bytes(h.value),
                                    ) {
                                        map.append(hn, hv);
                                    }
                                }
                                let blen = parse_h1_body_len(
                                    req.headers.iter().map(|h| (h.name, h.value)),
                                );
                                let f_ip = if cfg.accept_proxy_headers {
                                    extract_forwarded_ip(
                                        req.headers.iter().map(|h| (h.name, h.value)),
                                    )
                                } else {
                                    None
                                };
                                Some((method, uri, map, blen, f_ip))
                            } else {
                                None
                            }
                        };
                        let Some((next_method, uri, map, blen, f_ip)) = parsed_hdr else {
                            break None;
                        };
                        rbuf.consume(hdr_end);

                        let next_host =
                            map.get(http::header::HOST).and_then(|v| v.to_str().ok());
                        let next_path = extract_xhttp_uri_path(&uri);
                        if !validate_xhttp_host(&cfg.host, next_host)
                            || match_xhttp_base_path(&cfg.path, next_path).is_none()
                        {
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            break None;
                        }

                        if next_method == "OPTIONS" {
                            let cors = b"HTTP/1.1 200 OK\r\n\
                                         Access-Control-Allow-Origin: *\r\n\
                                         Access-Control-Allow-Methods: GET, POST, PUT, OPTIONS\r\n\
                                         Access-Control-Allow-Headers: *\r\n\
                                         Content-Length: 0\r\n\
                                         Connection: keep-alive\r\n\r\n";
                            if stream.write_all(cors).await.is_err()
                                || stream.flush().await.is_err()
                            {
                                break None;
                            }
                            continue;
                        }

                        break Some((next_method, uri, map, blen, f_ip));
                    };

                    let Some((next_method, uri, map, blen, f_ip)) = next_req_parsed else {
                        break;
                    };

                    let mut next_conn_meta = base_meta.clone();
                    next_conn_meta.network = "xhttp";
                    next_conn_meta.clear_vision_direct();
                    if let Some(real_ip) = f_ip {
                        next_conn_meta.real_peer_addr =
                            SocketAddr::new(real_ip, next_conn_meta.real_peer_addr.port());
                    }

                    let next_meta =
                        extract_xhttp_request_meta(&cfg.path, &uri, &map, &cfg.extra);

                    let next_has_body = !matches!(blen, H1BodyLen::None | H1BodyLen::Exact(0));
                    let is_next_get_uplink = next_method == "GET"
                        && cfg
                            .extra
                            .uplink_http_method
                            .trim()
                            .eq_ignore_ascii_case("GET")
                        && (cfg.mode.eq_ignore_ascii_case("stream-one")
                            || next_meta.session_id.is_none()
                            || next_meta.seq.is_some()
                            || next_has_body
                            || extract_xhttp_uplink_data(&map, &cfg.extra)
                                .ok()
                                .flatten()
                                .is_some_and(|b| !b.is_empty()));
                    if next_method == "GET" && !is_next_get_uplink {
                        let Some(gsid) = next_meta.session_id else {
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            break;
                        };
                        let Some((gqueue, drop_guard)) = hub.attach_downlink(&gsid, max_buf)
                        else {
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = stream.flush().await;
                            let _ = stream.shutdown().await;
                            break;
                        };
                        let resp_str = format_http11_downlink_response(&cfg);
                        if stream.write_all(resp_str.as_bytes()).await.is_ok()
                            && stream.flush().await.is_ok()
                        {
                            let writer = spawn_h1_get_downlink(stream, Arc::clone(&gqueue));
                            let composite =
                                XhttpUploadStream::with_drop_guard(gqueue, writer, drop_guard);
                            let _ = conn_tx.send((Box::new(composite), next_conn_meta)).await;
                        }
                        break;
                    }

                    if !is_valid_xhttp_uplink_method(&next_method, &cfg) {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        break;
                    }

                    if let Some(nsid) = next_meta.session_id {
                        cur_sid = nsid;
                        cur_seq = next_meta.seq;
                        cur_blen = blen;
                        cur_hdrs = map;
                    } else {
                        // Keep-alive HTTP/1.1 `stream-one` request
                        let next_hdr_uplink = match extract_xhttp_uplink_data(&map, &cfg.extra) {
                            Ok(opt) => opt,
                            Err(_) => {
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                                let _ = stream.flush().await;
                                let _ = stream.shutdown().await;
                                break;
                            }
                        };
                        let out: BoxStream = match blen {
                            H1BodyLen::Invalid => {
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 400 Bad Request\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                                let _ = stream.flush().await;
                                let _ = stream.shutdown().await;
                                break;
                            }
                            H1BodyLen::Overflow => {
                                let _ = stream
                                    .write_all(
                                        b"HTTP/1.1 413 Payload Too Large\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                    )
                                    .await;
                                let _ = stream.flush().await;
                                let _ = stream.shutdown().await;
                                break;
                            }
                            H1BodyLen::Exact(n) => {
                                let Ok(len_u64) = u64::try_from(n) else {
                                    let _ = stream
                                        .write_all(
                                            b"HTTP/1.1 413 Payload Too Large\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                        )
                                        .await;
                                    let _ = stream.flush().await;
                                    let _ = stream.shutdown().await;
                                    break;
                                };
                                let resp_str = format_http11_downlink_response(&cfg);
                                let leftover = rbuf.take_remaining();
                                if stream.write_all(resp_str.as_bytes()).await.is_err()
                                    || stream.flush().await.is_err()
                                {
                                    break;
                                }
                                Box::new(H1ExactBodyStream::new(leftover, len_u64, stream))
                            }
                            H1BodyLen::Chunked => {
                                let resp_str = format_http11_downlink_response(&cfg);
                                let leftover = rbuf.take_remaining();
                                if stream.write_all(resp_str.as_bytes()).await.is_err()
                                    || stream.flush().await.is_err()
                                {
                                    break;
                                }
                                Box::new(H1ChunkedStream::new(leftover, stream))
                            }
                            H1BodyLen::None => {
                                let resp_str = format_http11_downlink_response(&cfg);
                                let leftover = rbuf.take_remaining();
                                if stream.write_all(resp_str.as_bytes()).await.is_err()
                                    || stream.flush().await.is_err()
                                {
                                    break;
                                }
                                PrefixedStream::boxed(leftover, stream)
                            }
                        };
                        let out_with_hdr = match next_hdr_uplink {
                            Some(prefix) if !prefix.is_empty() => PrefixedStream::boxed(prefix, out),
                            _ => out,
                        };
                        let _ = conn_tx.send((out_with_hdr, next_conn_meta)).await;
                        break;
                    }
                }
            });

            return Ok(conn_rx);
        }
    }
}

fn format_http11_downlink_response(config: &XhttpConfig) -> String {
    let mut resp_headers = HeaderMap::new();
    apply_xhttp_downlink_headers(&config.extra, &mut resp_headers);
    let mut resp_str = String::from("HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n");
    for (k, v) in resp_headers.iter() {
        if let Ok(vs) = v.to_str() {
            resp_str.push_str(&format!("{}: {vs}\r\n", k.as_str()));
        }
    }
    resp_str.push_str("\r\n");
    resp_str
}

fn format_http11_stream_up_chunked_response(config: &XhttpConfig) -> String {
    let mut resp_headers = HeaderMap::new();
    apply_xhttp_downlink_headers(&config.extra, &mut resp_headers);
    let mut resp_str =
        String::from("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n");
    for (k, v) in resp_headers.iter() {
        if let Ok(vs) = v.to_str() {
            resp_str.push_str(&format!("{}: {vs}\r\n", k.as_str()));
        }
    }
    resp_str.push_str("\r\n");
    resp_str
}

/// Matches: enables `scStreamUpServerSecs` periodic padding on `stream-up` uplink
/// responses when `x_padding_obfs_mode` is enabled or the request carries a valid non-empty `Referer`.
fn should_send_stream_up_padding(cfg: &XhttpConfig, headers: &HeaderMap) -> bool {
    if cfg.extra.x_padding_obfs_mode {
        return true;
    }
    headers
        .get(http::header::REFERER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| !s.is_empty())
}

/// Resolves `scStreamUpServerSecs`: defaults to `20..=80` when omitted (`None`),
/// and disables keepalive padding when explicitly configured to `0` (`max == 0`).
fn resolve_stream_up_server_secs(cfg: &XhttpConfig) -> Option<RangeParam> {
    match cfg.extra.sc_stream_up_server_secs {
        None => Some(DEFAULT_SC_STREAM_UP_SERVER_SECS),
        Some(r) if r.max == 0 => None,
        Some(r) => Some(r),
    }
}

fn sample_stream_up_padding_len(cfg: &XhttpConfig) -> usize {
    let range = match cfg.extra.x_padding_bytes {
        Some(r) if r.max > 0 => r,
        _ => DEFAULT_X_PADDING_RANGE,
    };
    range.sample() as usize
}

async fn run_stream_up_h2_keepalive(
    mut writer: H2SendOnlyWriter,
    cfg: XhttpConfig,
    keepalive_enabled: bool,
    secs_opt: Option<RangeParam>,
    mut close_rx: oneshot::Receiver<()>,
) {
    if keepalive_enabled && let Some(secs_range) = secs_opt {
        loop {
            let pad_len = sample_stream_up_padding_len(&cfg);
            let pad_buf = vec![b'X'; pad_len];
            let sleep_secs = secs_range.sample();
            tokio::select! {
                _ = &mut close_rx => break,
                res = async {
                    if !pad_buf.is_empty() {
                        writer.write_all(&pad_buf).await?;
                        writer.flush().await?;
                    }
                    tokio::time::sleep(Duration::from_secs(sleep_secs)).await;
                    Ok::<(), io::Error>(())
                } => {
                    if res.is_err() {
                        break;
                    }
                }
            }
        }
    } else {
        let _ = close_rx.await;
    }
    let _ = writer.shutdown().await;
}

async fn run_stream_up_h1_chunked_keepalive<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cfg: XhttpConfig,
    keepalive_enabled: bool,
    secs_opt: Option<RangeParam>,
    mut close_rx: oneshot::Receiver<()>,
) {
    if keepalive_enabled && let Some(secs_range) = secs_opt {
        loop {
            let pad_len = sample_stream_up_padding_len(&cfg);
            let sleep_secs = secs_range.sample();
            let mut chunk = Vec::with_capacity(pad_len + 16);
            if pad_len > 0 {
                chunk.extend_from_slice(format!("{pad_len:x}\r\n").as_bytes());
                chunk.resize(chunk.len() + pad_len, b'X');
                chunk.extend_from_slice(b"\r\n");
            }
            tokio::select! {
                _ = &mut close_rx => break,
                res = async {
                    if !chunk.is_empty() {
                        writer.write_all(&chunk).await?;
                        writer.flush().await?;
                    }
                    tokio::time::sleep(Duration::from_secs(sleep_secs)).await;
                    Ok::<(), io::Error>(())
                } => {
                    if res.is_err() {
                        break;
                    }
                }
            }
        }
    } else {
        let _ = close_rx.await;
    }
    let _ = writer.write_all(b"0\r\n\r\n").await;
    let _ = writer.flush().await;
}

type XhttpHubKey = (String, String, String);

fn shared_hub_for_config(config: &XhttpConfig) -> Arc<XhttpSessionHub> {
    static SHARED_HUBS: OnceLock<DashMap<XhttpHubKey, Arc<XhttpSessionHub>>> = OnceLock::new();
    let hubs = SHARED_HUBS.get_or_init(DashMap::new);
    let key = (
        config.host.trim().to_ascii_lowercase(),
        config.path.clone(),
        config.mode.trim().to_ascii_lowercase(),
    );
    Arc::clone(
        hubs.entry(key)
            .or_insert_with(|| XhttpSessionHub::new(config.clone()))
            .value(),
    )
}

/// Accepts an incoming XHTTP connection (HTTP/2 XMUX or HTTP/1.1) and returns a per-connection
/// channel yielding every proxy stream (`1..N`) opened on this connection while pairing Split-HTTP
/// `GET` and `POST` sessions across distinct connections sharing `(host, path, mode)`.
pub async fn accept_xhttp_multiplexed(
    stream: crate::BoxStream,
    meta: crate::ConnectionMeta,
    config: crate::XhttpConfig,
) -> anyhow::Result<tokio::sync::mpsc::Receiver<(crate::BoxStream, crate::ConnectionMeta)>> {
    let hub = shared_hub_for_config(&config);
    hub.accept_connection(stream, meta, config).await
}

/// Write-only adapter over `h2::SendStream<Bytes>` for `GET` downlink channels.
struct H2SendOnlyWriter {
    send: h2::SendStream<Bytes>,
    queue: Option<Arc<PacketReorderQueue>>,
    waiting_capacity: AtomicBool,
    local_eof_sent: bool,
    peer_aborted: bool,
}

impl H2SendOnlyWriter {
    fn new(send: h2::SendStream<Bytes>) -> Self {
        Self {
            send,
            queue: None,
            waiting_capacity: AtomicBool::new(false),
            local_eof_sent: false,
            peer_aborted: false,
        }
    }

    fn with_queue(send: h2::SendStream<Bytes>, queue: Arc<PacketReorderQueue>) -> Self {
        Self {
            send,
            queue: Some(queue),
            waiting_capacity: AtomicBool::new(false),
            local_eof_sent: false,
            peer_aborted: false,
        }
    }

    fn abort_queue(&self) {
        if let Some(q) = &self.queue {
            q.abort();
        }
    }
}

impl XhttpDownlinkMonitor for H2SendOnlyWriter {
    fn poll_downlink_closed(&mut self, cx: &mut Context<'_>) -> Poll<bool> {
        if self.peer_aborted {
            return Poll::Ready(true);
        }
        // `h2::SendStream` shares one internal `send_task` waker between `poll_capacity` and
        // `poll_reset`; never clobber an active `poll_write` capacity waiter across split tasks.
        if self.waiting_capacity.load(Ordering::Acquire) {
            return Poll::Pending;
        }
        match self.send.poll_reset(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(reason)) if self.local_eof_sent && reason == h2::Reason::NO_ERROR => {
                Poll::Pending
            }
            Poll::Ready(_) => {
                self.peer_aborted = true;
                self.abort_queue();
                Poll::Ready(true)
            }
        }
    }
}

impl Drop for H2SendOnlyWriter {
    fn drop(&mut self) {
        if !self.local_eof_sent && !self.peer_aborted {
            self.local_eof_sent = true;
            let _ = self.send.send_data(Bytes::new(), true);
        }
    }
}

impl AsyncWrite for H2SendOnlyWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.local_eof_sent || this.peer_aborted {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XHTTP H2 downlink closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let desired = buf.len().min(16 * 1024);
        this.send.reserve_capacity(desired);
        match this.send.poll_capacity(cx) {
            Poll::Pending => {
                this.waiting_capacity.store(true, Ordering::Release);
                Poll::Pending
            }
            Poll::Ready(None) => {
                this.waiting_capacity.store(false, Ordering::Release);
                this.peer_aborted = true;
                this.abort_queue();
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "XHTTP H2 downlink reset",
                )))
            }
            Poll::Ready(Some(Err(e))) => {
                this.waiting_capacity.store(false, Ordering::Release);
                this.peer_aborted = true;
                this.abort_queue();
                Poll::Ready(Err(io::Error::other(format!("XHTTP H2 write error: {e}"))))
            }
            Poll::Ready(Some(Ok(cap))) => {
                this.waiting_capacity.store(false, Ordering::Release);
                let n = cap.min(desired);
                if n == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                if let Err(e) = this
                    .send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                {
                    this.peer_aborted = true;
                    this.abort_queue();
                    return Poll::Ready(Err(io::Error::other(format!(
                        "XHTTP H2 send_data failed: {e}"
                    ))));
                }
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.waiting_capacity.store(false, Ordering::Release);
        if !this.local_eof_sent && !this.peer_aborted {
            this.local_eof_sent = true;
            let _ = this.send.send_data(Bytes::new(), true);
            if let Some(q) = &this.queue {
                schedule_post_downlink_eof_cleanup(Arc::clone(q));
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// Inbound XHTTP (`stream-one`, `stream-up`, `packet-up`) transport layer.
///
/// Automatically detects HTTP/2 connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`) vs
/// HTTP/1.1 requests, assigning each incoming connection its own local stream channel while
/// sharing `XhttpSessionHub` across connections for Split-HTTP `session_id` pairing.
#[derive(Clone, Debug)]
pub struct XhttpInbound {
    config: XhttpConfig,
    hub: Arc<XhttpSessionHub>,
}

impl XhttpInbound {
    pub fn new(config: XhttpConfig) -> Self {
        let hub = shared_hub_for_config(&config);
        Self { config, hub }
    }

    #[inline]
    pub fn hub(&self) -> &Arc<XhttpSessionHub> {
        &self.hub
    }

    /// Accepts an incoming connection and returns a dedicated per-connection stream receiver
    /// yielding all `1..N` XMUX / Split-HTTP streams opened on this connection.
    pub async fn accept_multiplexed(
        &self,
        stream: BoxStream,
        meta: ConnectionMeta,
    ) -> Result<mpsc::Receiver<(BoxStream, ConnectionMeta)>> {
        self.hub
            .accept_connection(stream, meta, self.config.clone())
            .await
    }
}

impl InboundTransportLayer for XhttpInbound {
    fn name(&self) -> &'static str {
        "xhttp"
    }

    fn upgrade<'a>(
        &'a self,
        stream: BoxStream,
        meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<(BoxStream, ConnectionMeta)>> {
        Box::pin(async move {
            let mut rx = self.accept_multiplexed(stream, meta).await?;
            match rx.recv().await {
                Some(pair) => {
                    tokio::spawn(async move { while rx.recv().await.is_some() {} });
                    Ok(pair)
                }
                None => bail!("XHTTP connection closed before stream pair ready"),
            }
        })
    }

    fn upgrade_outcome<'a>(
        &'a self,
        stream: BoxStream,
        meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundUpgrade>> {
        Box::pin(async move {
            let rx = self.accept_multiplexed(stream, meta).await?;
            Ok(InboundUpgrade::Multiplexed(rx))
        })
    }
}

#[cfg(test)]
mod tests {
    use http::Request;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::transport::tls::VisionDirectControl;
    use crate::transport::xhttp::{XhttpOutbound, XmuxPoolConfig};
    use crate::{TargetAddr, XhttpExtra};

    #[tokio::test]
    async fn test_xhttp_single_h2_connection_4_concurrent_xmux_streams_no_drop() {
        let (cli_io, srv_io) = tokio::io::duplex(256 * 1024);
        let cfg = XhttpConfig {
            host: "xmux.example.com".to_string(),
            path: "/v1/xmux".to_string(),
            mode: "packet-up".to_string(),
            extra: XhttpExtra::default(),
            ..XhttpConfig::default()
        };

        let mut srv_meta = ConnectionMeta::new("127.0.0.1:31000".parse().unwrap(), "tcp");
        srv_meta.set_vision_direct(VisionDirectControl::new());

        let srv_cfg = cfg.clone();
        let srv_task = tokio::spawn(async move {
            let mut rx = accept_xhttp_multiplexed(Box::new(srv_io), srv_meta, srv_cfg)
                .await
                .unwrap();

            let mut stream_tasks = Vec::new();
            for _ in 0..4 {
                let (mut s, m) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                    .await
                    .expect("timed out waiting for XMUX stream")
                    .expect("expected 4 XMUX streams on single H2 connection");
                assert_eq!(m.network, "xhttp");
                assert!(!m.supports_vision_direct);
                assert!(m.vision_direct_control.is_none());

                stream_tasks.push(tokio::spawn(async move {
                    let mut req = [0u8; 12];
                    s.read_exact(&mut req).await.unwrap();
                    let mut reply = Vec::from(&b"ack:"[..]);
                    reply.extend_from_slice(&req);
                    s.write_all(&reply).await.unwrap();
                    s.flush().await.unwrap();
                }));
            }
            for t in stream_tasks {
                t.await.unwrap();
            }
        });

        // Open ONE shared H2 client connection and multiplex 4 concurrent XHTTP streams over it!
        let (h2_sender, h2_conn) = h2::client::Builder::new()
            .initial_window_size(1_048_576)
            .initial_connection_window_size(2_097_152)
            .handshake::<_, Bytes>(cli_io)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        let outbound = Arc::new(XhttpOutbound::new(cfg, XmuxPoolConfig::default()).unwrap());
        let target = TargetAddr::new("xmux.example.com", 443);

        let mut cli_tasks = Vec::new();
        for idx in 0..4usize {
            let out = Arc::clone(&outbound);
            let sender = h2_sender.clone();
            let tgt = target.clone();
            cli_tasks.push(tokio::spawn(async move {
                let mut s = out.open_over_h2(sender, &tgt).await.unwrap();
                let msg = format!("xmux-flow-{idx:02}");
                s.write_all(msg.as_bytes()).await.unwrap();
                s.flush().await.unwrap();

                let mut resp = [0u8; 16];
                s.read_exact(&mut resp).await.unwrap();
                assert_eq!(&resp, format!("ack:{msg}").as_bytes());
            }));
        }

        for t in cli_tasks {
            t.await.unwrap();
        }
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_xhttp_split_http_across_two_independent_h2_connections() {
        let cfg = XhttpConfig {
            host: "split2.example.com".to_string(),
            path: "/v2/split".to_string(),
            mode: "packet-up".to_string(),
            extra: XhttpExtra::default(),
            ..XhttpConfig::default()
        };

        // Connection A carries ONLY the downlink `GET`; Connection B carries ONLY the uplink `POST`s!
        let (cli_get_io, srv_get_io) = tokio::io::duplex(128 * 1024);
        let (cli_post_io, srv_post_io) = tokio::io::duplex(128 * 1024);

        let meta_a = ConnectionMeta::new("198.51.100.1:41001".parse().unwrap(), "tcp");
        let meta_b = ConnectionMeta::new("198.51.100.2:41002".parse().unwrap(), "tcp");

        let cfg_a = cfg.clone();
        let srv_get_task = tokio::spawn(async move {
            let mut rx_a = accept_xhttp_multiplexed(Box::new(srv_get_io), meta_a, cfg_a)
                .await
                .unwrap();
            let (mut paired_stream, paired_meta) =
                tokio::time::timeout(Duration::from_secs(5), rx_a.recv())
                    .await
                    .unwrap()
                    .expect("GET connection must yield the paired Split-HTTP stream");
            assert_eq!(paired_meta.network, "xhttp");
            assert!(!paired_meta.supports_vision_direct);
            assert!(paired_meta.vision_direct_control.is_none());

            let mut received = [0u8; 23];
            paired_stream.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"part-zero|part-one|done");

            paired_stream
                .write_all(b"downlink-over-conn-a")
                .await
                .unwrap();
            paired_stream.flush().await.unwrap();
        });

        let cfg_b = cfg.clone();
        let srv_post_task = tokio::spawn(async move {
            let mut rx_b = accept_xhttp_multiplexed(Box::new(srv_post_io), meta_b, cfg_b)
                .await
                .unwrap();
            // Connection B only uploads POST packets for an existing session, so it yields 0 streams and never deadlocks!
            assert!(rx_b.recv().await.is_none());
        });

        let (mut get_h2, get_conn) = h2::client::handshake(cli_get_io).await.unwrap();
        tokio::spawn(async move {
            let _ = get_conn.await;
        });

        let (post_h2, post_conn) = h2::client::handshake(cli_post_io).await.unwrap();
        tokio::spawn(async move {
            let _ = post_conn.await;
        });

        let session_id = "cross-conn-session-778899";

        // 1. Send `GET /v2/split/<session_id>` on Connection A
        let get_req = Request::builder()
            .method(Method::GET)
            .uri(format!("https://split2.example.com/v2/split/{session_id}"))
            .body(())
            .unwrap();
        let (get_resp_fut, _get_send) = get_h2.send_request(get_req, true).unwrap();
        let get_resp = get_resp_fut.await.unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        let mut get_body = get_resp.into_body();

        // 2. Send out-of-order `POST` packets (`seq = 1`, `seq = 2`, then `seq = 0`) on Connection B!
        for (seq, chunk) in [
            (1u64, &b"|part-one"[..]),
            (2u64, &b"|done"[..]),
            (0u64, &b"part-zero"[..]),
        ] {
            let mut ready = post_h2.clone().ready().await.unwrap();
            let post_req = Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "https://split2.example.com/v2/split/{session_id}/{seq}"
                ))
                .header(http::header::CONTENT_LENGTH, chunk.len().to_string())
                .body(())
                .unwrap();
            let (post_resp_fut, mut post_send) = ready.send_request(post_req, false).unwrap();
            post_send
                .send_data(Bytes::copy_from_slice(chunk), true)
                .unwrap();
            let post_resp = post_resp_fut.await.unwrap();
            assert_eq!(post_resp.status(), StatusCode::OK);
        }
        // Drop `post_h2` so Connection B closes cleanly after uploading packets.
        drop(post_h2);

        // 3. Read server's downlink reply arriving back on Connection A's GET response stream!
        let mut down_acc = Vec::new();
        while down_acc.len() < 20 {
            let chunk = get_body.data().await.unwrap().unwrap();
            let _ = get_body.flow_control().release_capacity(chunk.len());
            down_acc.extend_from_slice(&chunk);
        }
        assert_eq!(down_acc, b"downlink-over-conn-a");

        srv_get_task.await.unwrap();
        srv_post_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_xhttp_p0_1_413_payload_too_large_on_h1_eib_clen_chunked_and_h2() {
        use crate::RangeParam;

        let mut extra = XhttpExtra::default();
        extra.sc_max_each_post_bytes = Some(RangeParam::fixed(64));
        let cfg = XhttpConfig {
            host: "limit.example.com".to_string(),
            path: "/v1/upload".to_string(),
            mode: "packet-up".to_string(),
            extra,
            ..XhttpConfig::default()
        };

        // 1. HTTP/1.1 huge 10 EiB Content-Length (`10000000000000000000`) -> immediate 413 without allocation panic!
        {
            let (mut cli_io, srv_io) = tokio::io::duplex(4096);
            let meta = ConnectionMeta::new("127.0.0.1:31010".parse().unwrap(), "tcp");
            let cfg_c = cfg.clone();
            let srv = tokio::spawn(async move {
                let _ = accept_xhttp_multiplexed(Box::new(srv_io), meta, cfg_c)
                    .await
                    .unwrap();
            });
            cli_io
                .write_all(
                    b"POST /v1/upload/sid-eib/0 HTTP/1.1\r\n\
                      Host: limit.example.com\r\n\
                      Content-Length: 10000000000000000000\r\n\r\n",
                )
                .await
                .unwrap();
            let mut resp = Vec::new();
            cli_io.read_to_end(&mut resp).await.unwrap();
            let resp_str = String::from_utf8_lossy(&resp);
            assert!(
                resp_str.starts_with("HTTP/1.1 413 "),
                "expected 413, got {resp_str}"
            );
            srv.await.unwrap();
        }

        // 2. HTTP/1.1 chunked body exceeding 64 bytes -> immediate 413!
        {
            let (mut cli_io, srv_io) = tokio::io::duplex(4096);
            let meta = ConnectionMeta::new("127.0.0.1:31011".parse().unwrap(), "tcp");
            let cfg_c = cfg.clone();
            let srv = tokio::spawn(async move {
                let _ = accept_xhttp_multiplexed(Box::new(srv_io), meta, cfg_c)
                    .await
                    .unwrap();
            });
            let mut req = Vec::from(
                &b"POST /v1/upload/sid-chunk/0 HTTP/1.1\r\n\
                   Host: limit.example.com\r\n\
                   Transfer-Encoding: chunked\r\n\r\n\
                   28\r\n"[..],
            );
            req.extend_from_slice(&[b'A'; 40]);
            req.extend_from_slice(b"\r\n28\r\n");
            req.extend_from_slice(&[b'B'; 40]);
            req.extend_from_slice(b"\r\n0\r\n\r\n");
            cli_io.write_all(&req).await.unwrap();

            let mut resp = Vec::new();
            cli_io.read_to_end(&mut resp).await.unwrap();
            let resp_str = String::from_utf8_lossy(&resp);
            assert!(
                resp_str.starts_with("HTTP/1.1 413 "),
                "expected chunked 413, got {resp_str}"
            );
            srv.await.unwrap();
        }

        // 3. HTTP/2 streaming body exceeding 64 bytes without Content-Length -> immediate 413!
        {
            let (cli_io, srv_io) = tokio::io::duplex(16 * 1024);
            let meta = ConnectionMeta::new("127.0.0.1:31012".parse().unwrap(), "tcp");
            let cfg_c = cfg.clone();
            tokio::spawn(async move {
                let mut rx = accept_xhttp_multiplexed(Box::new(srv_io), meta, cfg_c)
                    .await
                    .unwrap();
                let _ = rx.recv().await;
            });

            let (mut h2_cli, h2_conn) = h2::client::handshake(cli_io).await.unwrap();
            tokio::spawn(async move {
                let _ = h2_conn.await;
            });

            let post_req = Request::builder()
                .method(Method::POST)
                .uri("https://limit.example.com/v1/upload/sid-h2/0")
                .body(())
                .unwrap();
            let (resp_fut, mut send_body) = h2_cli.send_request(post_req, false).unwrap();
            send_body.send_data(Bytes::from(vec![b'X'; 80]), true).unwrap();
            let resp = resp_fut.await.unwrap();
            assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        }
    }

    #[tokio::test]
    async fn test_xhttp_p1_5_host_path_404_and_proxy_header_gate() {
        let cfg = XhttpConfig {
            host: "strict.example.com".to_string(),
            path: "/secret/xhttp".to_string(),
            mode: "auto".to_string(),
            accept_proxy_headers: false,
            extra: XhttpExtra::default(),
        };

        let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
        let orig_peer: SocketAddr = "198.51.100.88:54321".parse().unwrap();
        let inbound = XhttpInbound::new(cfg);

        let srv_task = tokio::spawn(async move {
            let InboundUpgrade::Multiplexed(mut rx) = inbound
                .upgrade_outcome(Box::new(srv_io), ConnectionMeta::new(orig_peer, "tcp"))
                .await
                .unwrap()
            else {
                panic!("expected Multiplexed");
            };
            // Only the 1 valid request must produce a stream; wrong path/host must NOT become stream-one!
            let (mut s, m) = rx.recv().await.unwrap();
            assert_eq!(m.real_peer_addr, orig_peer);
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"ping");
            s.write_all(b"pong").await.unwrap();
        });

        let (h2_cli, h2_conn) = h2::client::handshake(cli_io).await.unwrap();
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        // Wrong path (`/wrong-path` and boundary-violating `/secret/xhttp2`) -> 404 Not Found!
        for bad_uri in [
            "https://strict.example.com/wrong-path",
            "https://strict.example.com/secret/xhttp2",
            "https://wrong.example.com/secret/xhttp",
        ] {
            let mut ready = h2_cli.clone().ready().await.unwrap();
            let req = Request::builder()
                .method(Method::POST)
                .uri(bad_uri)
                .body(())
                .unwrap();
            let (rf, _sb) = ready.send_request(req, true).unwrap();
            let resp = rf.await.unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "URI {bad_uri} must 404");
        }

        // Matching host (case-insensitive with `:port`) + exact base path + spoofed XFF -> 200 OK & XFF ignored!
        let mut ready = h2_cli.ready().await.unwrap();
        let ok_req = Request::builder()
            .method(Method::POST)
            .uri("https://STRICT.example.com:8443/secret/xhttp")
            .header("x-forwarded-for", "9.9.9.9")
            .body(())
            .unwrap();
        let (rf, mut sb) = ready.send_request(ok_req, false).unwrap();
        sb.send_data(Bytes::from_static(b"ping"), true).unwrap();
        let resp = rf.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let mut body = resp.into_body();
        let got = body.data().await.unwrap().unwrap();
        assert_eq!(got.as_ref(), b"pong");

        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_xhttp_p0_7_attached_session_survives_idle_purge_and_cleans_up_on_drop() {
        let cfg = XhttpConfig::default();
        let hub = XhttpSessionHub::new(cfg);

        // 1. Orphan session (no GET attached) aged > 30s must be evicted by `purge_stale_sessions`.
        let _orphan_q = hub.get_or_create_queue("orphan-sid", 8).unwrap();
        // 2. Attached session (GET attached) aged > 30s must NEVER be evicted while `XhttpUploadStream` lives!
        let (attached_q, guard) = hub.attach_downlink("attached-sid", 8).unwrap();
        let (_r, w) = tokio::io::duplex(64);
        let upload_stream = XhttpUploadStream::with_drop_guard(attached_q, w, guard);

        let expired = Instant::now() - Duration::from_secs(120);
        *hub.pending_sessions
            .get("orphan-sid")
            .unwrap()
            .last_active
            .lock() = expired;
        *hub.pending_sessions
            .get("attached-sid")
            .unwrap()
            .last_active
            .lock() = expired;

        hub.purge_stale_sessions();
        assert!(!hub.pending_sessions.contains_key("orphan-sid"));
        assert!(
            hub.pending_sessions.contains_key("attached-sid"),
            "attached session with >30s idle uplink must NOT be evicted!"
        );

        // 3. Dropping `XhttpUploadStream` must immediately remove `attached-sid` via RAII guard!
        drop(upload_stream);
        assert!(!hub.pending_sessions.contains_key("attached-sid"));
    }

    #[tokio::test]
    async fn test_xhttp_stream_up_sc_stream_up_server_secs_periodic_keepalive_padding() {
        use crate::RangeParam;

        // 1. Enabled (`sc_stream_up_server_secs = 1..=1`, `x_padding_bytes = 128..=128`):
        // `stream-up` POST response immediately yields `200 OK` and streams periodic 128-byte `'X'` chunks
        // while `GET` downlink carries ONLY clean proxy payload bytes!
        let mut extra = XhttpExtra::default();
        extra.x_padding_bytes = Some(RangeParam::fixed(128));
        extra.sc_stream_up_server_secs = Some(RangeParam::fixed(1));
        let cfg = XhttpConfig {
            host: "keepalive.xhttp.test".to_string(),
            path: "/streamup".to_string(),
            mode: "stream-up".to_string(),
            accept_proxy_headers: false,
            extra,
        };

        let (cli_io, srv_io) = tokio::io::duplex(128 * 1024);
        let hub = XhttpSessionHub::new(cfg.clone());
        let hub_srv = Arc::clone(&hub);
        let cfg_srv = cfg.clone();

        let srv_task = tokio::spawn(async move {
            let mut rx = hub_srv
                .accept_connection(
                    Box::new(srv_io),
                    ConnectionMeta::new("198.51.100.77:51000".parse().unwrap(), "tcp"),
                    cfg_srv,
                )
                .await
                .unwrap();
            let (mut proxy_stream, _) = rx.recv().await.expect("expected paired stream-up session");
            let mut buf = [0u8; 11];
            proxy_stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"uplink-ping");
            proxy_stream.write_all(b"downlink-ok").await.unwrap();
            proxy_stream.flush().await.unwrap();

            // Wait until client closes uplink stream.
            let mut tail = Vec::new();
            proxy_stream.read_to_end(&mut tail).await.unwrap();
            assert_eq!(&tail, b"uplink-done");
            proxy_stream.shutdown().await.unwrap();
        });

        let (h2_cli, h2_conn) = h2::client::handshake(cli_io).await.unwrap();
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        // Open GET downlink stream
        let mut h2_get = h2_cli.clone().ready().await.unwrap();
        let get_req = Request::builder()
            .method(Method::GET)
            .uri("https://keepalive.xhttp.test/streamup/sid-keepalive-1")
            .header(
                "referer",
                "https://keepalive.xhttp.test/streamup/sid-keepalive-1?x_pad=XXX",
            )
            .body(())
            .unwrap();
        let (get_resp_fut, _) = h2_get.send_request(get_req, true).unwrap();
        let get_resp = get_resp_fut.await.unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        let mut get_body = get_resp.into_body();

        // Open POST `stream-up` uplink stream (with Referer so `should_send_stream_up_padding` is true per)
        let mut h2_post = h2_cli.ready().await.unwrap();
        let post_req = Request::builder()
            .method(Method::POST)
            .uri("https://keepalive.xhttp.test/streamup/sid-keepalive-1")
            .header(
                "referer",
                "https://keepalive.xhttp.test/streamup/sid-keepalive-1?x_pad=XXX",
            )
            .body(())
            .unwrap();
        let (post_resp_fut, mut post_send) = h2_post.send_request(post_req, false).unwrap();

        // Server MUST send `200 OK` headers on POST immediately BEFORE `post_send` finishes!
        let post_resp = tokio::time::timeout(Duration::from_secs(2), post_resp_fut)
            .await
            .expect("stream-up POST must immediately return 200 OK headers")
            .unwrap();
        assert_eq!(post_resp.status(), StatusCode::OK);
        let mut post_resp_body = post_resp.into_body();

        // First immediate `'X'` keepalive padding chunk (`128` bytes) + clean proxy echo on GET!
        post_send
            .send_data(Bytes::from_static(b"uplink-ping"), false)
            .unwrap();
        let first_pad = tokio::time::timeout(Duration::from_secs(2), post_resp_body.data())
            .await
            .unwrap()
            .expect("expected initial stream-up keepalive padding chunk")
            .unwrap();
        assert_eq!(first_pad.len(), 128);
        assert!(first_pad.iter().all(|&b| b == b'X'));

        // Wait > 1s while POST stays open -> periodic `scStreamUpServerSecs = 1` timer fires a second 128B `'X'` chunk!
        let second_pad = tokio::time::timeout(Duration::from_millis(2200), post_resp_body.data())
            .await
            .expect("periodic scStreamUpServerSecs timer must emit second padding chunk")
            .expect("expected second padding chunk before uplink close")
            .unwrap();
        assert_eq!(second_pad.len(), 128);
        assert!(second_pad.iter().all(|&b| b == b'X'));

        // Close uplink and verify both POST keepalive stream and GET proxy downlink stream finish cleanly!
        post_send
            .send_data(Bytes::from_static(b"uplink-done"), true)
            .unwrap();
        while let Some(chunk_res) = post_resp_body.data().await {
            let chunk = chunk_res.unwrap();
            assert!(chunk.iter().all(|&b| b == b'X'));
        }

        let mut get_plain = Vec::new();
        while let Some(chunk_res) = get_body.data().await {
            get_plain.extend_from_slice(&chunk_res.unwrap());
        }
        assert_eq!(
            &get_plain, b"downlink-ok",
            "GET downlink must carry ONLY clean proxy bytes with zero 'X' padding contamination"
        );
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_xhttp_h1_chunked_stream_one_and_stream_up_decode_cleanly() {
        // 1. HTTP/1.1 `stream-one` with `Transfer-Encoding: chunked` (including chunk extensions)
        let cfg_one = XhttpConfig {
            host: "chunked.xhttp.test".to_string(),
            path: "/v1/one".to_string(),
            mode: "stream-one".to_string(),
            ..XhttpConfig::default()
        };
        let hub_one = XhttpSessionHub::new(cfg_one.clone());
        let (mut cli_one, srv_one) = tokio::io::duplex(64 * 1024);
        let hub_one_s = Arc::clone(&hub_one);
        let cfg_one_s = cfg_one.clone();

        let srv_one_task = tokio::spawn(async move {
            let mut rx = hub_one_s
                .accept_connection(
                    Box::new(srv_one),
                    ConnectionMeta::new("127.0.0.1:31100".parse().unwrap(), "tcp"),
                    cfg_one_s,
                )
                .await
                .unwrap();
            let (mut s, _) = rx.recv().await.unwrap();
            let mut up = Vec::new();
            s.read_to_end(&mut up).await.unwrap();
            assert_eq!(up, b"hello-chunked-stream-one");
            s.write_all(b"reply-one").await.unwrap();
            s.shutdown().await.unwrap();
        });

        cli_one
            .write_all(
                b"POST /v1/one HTTP/1.1\r\n\
                  Host: chunked.xhttp.test\r\n\
                  Transfer-Encoding: chunked\r\n\r\n\
                  6;ext=foo\r\nhello-\r\n\
                  12\r\nchunked-stream-one\r\n\
                  0\r\n\r\n",
            )
            .await
            .unwrap();
        let mut raw_resp = Vec::new();
        cli_one.read_to_end(&mut raw_resp).await.unwrap();
        assert!(raw_resp.ends_with(b"\r\n\r\nreply-one"));
        srv_one_task.await.unwrap();

        // 2. HTTP/1.1 `stream-up` with `Transfer-Encoding: chunked` paired with HTTP/1.1 `GET`
        let cfg_up = XhttpConfig {
            host: "chunked.xhttp.test".to_string(),
            path: "/v1/up".to_string(),
            mode: "stream-up".to_string(),
            ..XhttpConfig::default()
        };
        let hub_up = XhttpSessionHub::new(cfg_up.clone());
        let (mut cli_get, srv_get) = tokio::io::duplex(64 * 1024);
        let (mut cli_post, srv_post) = tokio::io::duplex(64 * 1024);

        let hub_g = Arc::clone(&hub_up);
        let cfg_g = cfg_up.clone();
        let srv_get_task = tokio::spawn(async move {
            let mut rx = hub_g
                .accept_connection(
                    Box::new(srv_get),
                    ConnectionMeta::new("127.0.0.1:31101".parse().unwrap(), "tcp"),
                    cfg_g,
                )
                .await
                .unwrap();
            let (mut s, _) = rx.recv().await.unwrap();
            let mut up = Vec::new();
            s.read_to_end(&mut up).await.unwrap();
            assert_eq!(up, b"stream-up-chunk-A|stream-up-chunk-B");
            s.write_all(b"stream-up-ack").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let hub_p = Arc::clone(&hub_up);
        let cfg_p = cfg_up.clone();
        let srv_post_task = tokio::spawn(async move {
            let _rx = hub_p
                .accept_connection(
                    Box::new(srv_post),
                    ConnectionMeta::new("127.0.0.1:31102".parse().unwrap(), "tcp"),
                    cfg_p,
                )
                .await
                .unwrap();
        });

        cli_get
            .write_all(
                b"GET /v1/up/sid-chunked-up HTTP/1.1\r\n\
                  Host: chunked.xhttp.test\r\n\r\n",
            )
            .await
            .unwrap();
        cli_post
            .write_all(
                b"POST /v1/up/sid-chunked-up HTTP/1.1\r\n\
                  Host: chunked.xhttp.test\r\n\
                  Transfer-Encoding: chunked\r\n\r\n\
                  11\r\nstream-up-chunk-A\r\n\
                  12\r\n|stream-up-chunk-B\r\n\
                  0\r\n\r\n",
            )
            .await
            .unwrap();

        let mut get_resp = Vec::new();
        cli_get.read_to_end(&mut get_resp).await.unwrap();
        assert!(get_resp.ends_with(b"\r\n\r\nstream-up-ack"));
        srv_get_task.await.unwrap();
        srv_post_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_xhttp_pending_sessions_cap_eviction_and_purge_abort_waiters() {
        let hub = XhttpSessionHub::with_max_orphan_sessions(2);

        // Fill `orphan-1`'s out-of-order buffer (`max_buf = 2`) and park a coroutine on `space_notify`.
        let q1 = hub.get_or_create_queue("orphan-1", 2).unwrap();
        q1.push_packet(2, Bytes::from_static(b"a")).await.unwrap();
        q1.push_packet(3, Bytes::from_static(b"b")).await.unwrap();
        let q1_wait = Arc::clone(&q1);
        let waiter1 = tokio::spawn(async move { q1_wait.push_packet(4, Bytes::from_static(b"c")).await });
        tokio::task::yield_now().await;

        tokio::time::sleep(Duration::from_millis(5)).await;
        let q2 = hub.get_or_create_queue("orphan-2", 2).unwrap();
        q2.push_packet(2, Bytes::from_static(b"x")).await.unwrap();
        q2.push_packet(3, Bytes::from_static(b"y")).await.unwrap();
        let q2_wait = Arc::clone(&q2);
        let waiter2 = tokio::spawn(async move { q2_wait.push_packet(4, Bytes::from_static(b"z")).await });
        tokio::task::yield_now().await;

        // Inserting `orphan-3` exceeds cap (2) -> evicts oldest `orphan-1` AND calls `q1.abort()`!
        let _q3 = hub.get_or_create_queue("orphan-3", 2).unwrap();
        assert!(q1.is_aborted());
        let res1 = tokio::time::timeout(Duration::from_secs(2), waiter1)
            .await
            .expect("evicted session waiter must be woken immediately by queue.abort()")
            .unwrap();
        assert!(res1.is_err());

        // Age `orphan-2` past `ORPHAN_SESSION_TTL` -> `purge_stale_sessions` must abort `q2` and wake `waiter2`!
        *hub.pending_sessions
            .get("orphan-2")
            .unwrap()
            .last_active
            .lock() = Instant::now() - Duration::from_secs(120);
        hub.purge_stale_sessions();
        assert!(q2.is_aborted());
        let res2 = tokio::time::timeout(Duration::from_secs(2), waiter2)
            .await
            .expect("expired session waiter must be woken immediately by queue.abort()")
            .unwrap();
        assert!(res2.is_err());
    }

    #[tokio::test]
    async fn test_xhttp_packet_up_downlink_disconnect_aborts_upload_stream_h1_and_h2() {
        let cfg = XhttpConfig {
            host: "abort.xhttp.test".to_string(),
            path: "/v1/pkt".to_string(),
            mode: "packet-up".to_string(),
            ..XhttpConfig::default()
        };
        let hub = XhttpSessionHub::new(cfg.clone());

        // 1a. HTTP/1.1 normal TCP write half-close (`SHUT_WR` -> `Ok(0)`) after `GET` headers
        // must NOT abort the upload stream (`N19`)!
        {
            let (mut cli_get, srv_get) = tokio::io::duplex(16 * 1024);
            let (mut cli_post, srv_post) = tokio::io::duplex(16 * 1024);
            let hub_s = Arc::clone(&hub);
            let cfg_s = cfg.clone();
            let srv_task = tokio::spawn(async move {
                let mut rx = hub_s
                    .accept_connection(
                        Box::new(srv_get),
                        ConnectionMeta::new("127.0.0.1:31110".parse().unwrap(), "tcp"),
                        cfg_s,
                    )
                    .await
                    .unwrap();
                let (mut s, _) = rx.recv().await.unwrap();
                let mut buf = [0u8; 7];
                s.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"shut-wr");
                s.write_all(b"half-close-ok").await.unwrap();
                s.shutdown().await.unwrap();
            });

            cli_get
                .write_all(b"GET /v1/pkt/sid-h1-shutwr HTTP/1.1\r\nHost: abort.xhttp.test\r\n\r\n")
                .await
                .unwrap();
            // Client sends TCP FIN (`SHUT_WR`) while keeping its read half open!
            cli_get.shutdown().await.unwrap();

            let hub_p = Arc::clone(&hub);
            let cfg_p = cfg.clone();
            tokio::spawn(async move {
                let _ = hub_p
                    .accept_connection(
                        Box::new(srv_post),
                        ConnectionMeta::new("127.0.0.1:31112".parse().unwrap(), "tcp"),
                        cfg_p,
                    )
                    .await;
            });
            tokio::time::sleep(Duration::from_millis(25)).await;
            cli_post
                .write_all(
                    b"POST /v1/pkt/sid-h1-shutwr/0 HTTP/1.1\r\n\
                      Host: abort.xhttp.test\r\n\
                      Content-Length: 7\r\n\r\n\
                      shut-wr",
                )
                .await
                .unwrap();

            let mut resp_bytes = Vec::new();
            cli_get.read_to_end(&mut resp_bytes).await.unwrap();
            assert!(resp_bytes.ends_with(b"\r\n\r\nhalf-close-ok"));
            srv_task.await.unwrap();
        }

        // 1b. HTTP/1.1 `GET` socket closed by client -> downlink write error immediately aborts `XhttpUploadStream`!
        {
            let (mut cli_get, srv_get) = tokio::io::duplex(16 * 1024);
            let hub_s = Arc::clone(&hub);
            let cfg_s = cfg.clone();
            let srv_task = tokio::spawn(async move {
                let mut rx = hub_s
                    .accept_connection(
                        Box::new(srv_get),
                        ConnectionMeta::new("127.0.0.1:31113".parse().unwrap(), "tcp"),
                        cfg_s,
                    )
                    .await
                    .unwrap();
                let (mut s, _) = rx.recv().await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
                let _ = s.write_all(b"probe-downlink").await;
                let _ = s.flush().await;
                let mut buf = [0u8; 32];
                s.read(&mut buf).await
            });

            cli_get
                .write_all(b"GET /v1/pkt/sid-h1-drop HTTP/1.1\r\nHost: abort.xhttp.test\r\n\r\n")
                .await
                .unwrap();
            let mut hdr_probe = [0u8; 16];
            cli_get.read_exact(&mut hdr_probe).await.unwrap();
            drop(cli_get);

            let read_res = tokio::time::timeout(Duration::from_secs(2), srv_task)
                .await
                .expect("HTTP/1.1 GET broken downlink must immediately abort XhttpUploadStream")
                .unwrap();
            assert!(read_res.is_err());
        }

        // 2. HTTP/2 `GET` stream reset by client -> `XhttpUploadStream::read` immediately errors!
        {
            let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
            let hub_s = Arc::clone(&hub);
            let cfg_s = cfg.clone();
            let srv_task = tokio::spawn(async move {
                let mut rx = hub_s
                    .accept_connection(
                        Box::new(srv_io),
                        ConnectionMeta::new("127.0.0.1:31111".parse().unwrap(), "tcp"),
                        cfg_s,
                    )
                    .await
                    .unwrap();
                let (mut s, _) = rx.recv().await.unwrap();
                let mut buf = [0u8; 32];
                s.read(&mut buf).await
            });

            let (mut h2_cli, h2_conn) = h2::client::handshake(cli_io).await.unwrap();
            tokio::spawn(async move {
                let _ = h2_conn.await;
            });
            let get_req = Request::builder()
                .method(Method::GET)
                .uri("https://abort.xhttp.test/v1/pkt/sid-h2-drop")
                .body(())
                .unwrap();
            let (resp_fut, mut send_h2) = h2_cli.send_request(get_req, false).unwrap();
            let resp = resp_fut.await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            send_h2.send_reset(h2::Reason::CANCEL);
            drop(resp);

            let read_res = tokio::time::timeout(Duration::from_secs(2), srv_task)
                .await
                .expect("HTTP/2 GET reset must immediately abort XhttpUploadStream")
                .unwrap();
            assert!(read_res.is_err());
        }
    }

    #[tokio::test]
    async fn test_xhttp_h1_keepalive_post_options_then_get_method_dispatch() {
        let cfg = XhttpConfig {
            host: "ka.xhttp.test".to_string(),
            path: "/v1/ka".to_string(),
            mode: "packet-up".to_string(),
            ..XhttpConfig::default()
        };
        let hub = XhttpSessionHub::new(cfg.clone());
        let (mut cli, srv) = tokio::io::duplex(64 * 1024);

        let hub_s = Arc::clone(&hub);
        let cfg_s = cfg.clone();
        let srv_task = tokio::spawn(async move {
            let mut rx = hub_s
                .accept_connection(
                    Box::new(srv),
                    ConnectionMeta::new("127.0.0.1:31120".parse().unwrap(), "tcp"),
                    cfg_s,
                )
                .await
                .unwrap();
            let (mut paired, _) = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                .await
                .expect("GET after keep-alive POST must dispatch to downlink pairing")
                .unwrap();
            let mut up = [0u8; 10];
            paired.read_exact(&mut up).await.unwrap();
            assert_eq!(&up, b"alpha-beta");
            paired.write_all(b"ka-downlink-ok").await.unwrap();
            paired.shutdown().await.unwrap();
        });

        async fn read_one_h1_empty_response<R: AsyncRead + Unpin>(r: &mut R) -> String {
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") {
                r.read_exact(&mut b).await.unwrap();
                buf.push(b[0]);
            }
            String::from_utf8(buf).unwrap()
        }

        // 1. First request on socket: POST seq=0
        cli.write_all(
            b"POST /v1/ka/sid-ka-99/0 HTTP/1.1\r\n\
              Host: ka.xhttp.test\r\n\
              Content-Length: 5\r\n\r\n\
              alpha",
        )
        .await
        .unwrap();
        let r0 = read_one_h1_empty_response(&mut cli).await;
        assert!(r0.starts_with("HTTP/1.1 200 OK"), "got {r0}");

        // 2. Second request on same socket: OPTIONS preflight -> 200 OK CORS
        cli.write_all(
            b"OPTIONS /v1/ka/sid-ka-99 HTTP/1.1\r\n\
              Host: ka.xhttp.test\r\n\r\n",
        )
        .await
        .unwrap();
        let r_opt = read_one_h1_empty_response(&mut cli).await;
        assert!(r_opt.starts_with("HTTP/1.1 200 OK"), "got {r_opt}");
        assert!(
            r_opt
                .to_ascii_lowercase()
                .contains("access-control-allow-origin: *")
        );

        // 3. Third request on same socket: POST seq=1
        cli.write_all(
            b"POST /v1/ka/sid-ka-99/1 HTTP/1.1\r\n\
              Host: ka.xhttp.test\r\n\
              Content-Length: 5\r\n\r\n\
              -beta",
        )
        .await
        .unwrap();
        let r1 = read_one_h1_empty_response(&mut cli).await;
        assert!(r1.starts_with("HTTP/1.1 200 OK"), "got {r1}");

        // 4. Fourth request on same socket: GET downlink!
        cli.write_all(
            b"GET /v1/ka/sid-ka-99 HTTP/1.1\r\n\
              Host: ka.xhttp.test\r\n\r\n",
        )
        .await
        .unwrap();
        let r_get = read_one_h1_empty_response(&mut cli).await;
        assert!(r_get.starts_with("HTTP/1.1 200 OK"), "got {r_get}");

        let mut down_body = Vec::new();
        cli.read_to_end(&mut down_body).await.unwrap();
        assert_eq!(down_body, b"ka-downlink-ok");
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_xhttp_truncated_uploads_abort_queue_instead_of_spoofing_eof() {
        let cfg = XhttpConfig {
            host: "trunc.xhttp.test".to_string(),
            path: "/v1/trunc".to_string(),
            mode: "packet-up".to_string(),
            ..XhttpConfig::default()
        };
        let hub = XhttpSessionHub::new(cfg.clone());

        // 1. HTTP/1.1 truncated `Content-Length: 50` (disconnects after 6 bytes) -> aborts queue!
        {
            let (q, _guard) = hub.attach_downlink("sid-trunc-h1", 8).unwrap();
            let (mut cli_post, srv_post) = tokio::io::duplex(16 * 1024);
            let hub_p = Arc::clone(&hub);
            let cfg_p = cfg.clone();
            tokio::spawn(async move {
                let _ = hub_p
                    .accept_connection(
                        Box::new(srv_post),
                        ConnectionMeta::new("127.0.0.1:31130".parse().unwrap(), "tcp"),
                        cfg_p,
                    )
                    .await;
            });

            cli_post
                .write_all(
                    b"POST /v1/trunc/sid-trunc-h1/0 HTTP/1.1\r\n\
                      Host: trunc.xhttp.test\r\n\
                      Content-Length: 50\r\n\r\n\
                      short!",
                )
                .await
                .unwrap();
            drop(cli_post);

            let (_r, w) = tokio::io::duplex(64);
            let mut reader = XhttpUploadStream::new(Arc::clone(&q), w);
            let mut out = Vec::new();
            let err = tokio::time::timeout(Duration::from_secs(2), reader.read_to_end(&mut out))
                .await
                .expect("truncated HTTP/1.1 POST must abort queue promptly")
                .expect_err("truncated HTTP/1.1 POST must NOT yield clean EOF");
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
            assert!(out.is_empty());
        }

        // 2. HTTP/2 `Content-Length: 30` mismatch (only 4 bytes sent with END_STREAM) -> aborts queue!
        {
            let (q, _guard) = hub.attach_downlink("sid-trunc-h2", 8).unwrap();
            let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
            let hub_p = Arc::clone(&hub);
            let cfg_p = cfg.clone();
            tokio::spawn(async move {
                let _ = hub_p
                    .accept_connection(
                        Box::new(srv_io),
                        ConnectionMeta::new("127.0.0.1:31131".parse().unwrap(), "tcp"),
                        cfg_p,
                    )
                    .await;
            });

            let (mut h2_cli, h2_conn) = h2::client::handshake(cli_io).await.unwrap();
            tokio::spawn(async move {
                let _ = h2_conn.await;
            });

            let req = Request::builder()
                .method(Method::POST)
                .uri("https://trunc.xhttp.test/v1/trunc/sid-trunc-h2/0")
                .header(http::header::CONTENT_LENGTH, "30")
                .body(())
                .unwrap();
            let (rf, mut sb) = h2_cli.send_request(req, false).unwrap();
            sb.send_data(Bytes::from_static(b"1234"), true).unwrap();
            match rf.await {
                Ok(resp) => assert_eq!(resp.status(), StatusCode::BAD_REQUEST),
                Err(e) => assert!(
                    e.is_reset(),
                    "expected H2 RST_STREAM or 400 on truncated Content-Length, got: {e}"
                ),
            }
            let (_r2, w2) = tokio::io::duplex(64);
            let mut reader2 = XhttpUploadStream::new(Arc::clone(&q), w2);
            let mut out2 = Vec::new();
            let err2 = tokio::time::timeout(Duration::from_secs(2), reader2.read_to_end(&mut out2))
                .await
                .expect("truncated HTTP/2 POST must abort queue promptly")
                .expect_err("truncated HTTP/2 POST must NOT yield clean EOF");
            assert_eq!(err2.kind(), io::ErrorKind::ConnectionReset);
            assert!(q.is_aborted());
        }
    }

    #[tokio::test]
    async fn test_xhttp_n3_h2_split_capacity_waker_no_deadlock_and_n19_local_shutdown_preserves_uplink() {
        let cfg = XhttpConfig {
            host: "n3n19.xhttp.test".to_string(),
            path: "/v1/split".to_string(),
            mode: "packet-up".to_string(),
            ..XhttpConfig::default()
        };
        let hub = XhttpSessionHub::new(cfg.clone());
        let (cli_io, srv_io) = tokio::io::duplex(256 * 1024);

        let hub_s = Arc::clone(&hub);
        let cfg_s = cfg.clone();
        let srv_task = tokio::spawn(async move {
            let mut rx = hub_s
                .accept_connection(
                    Box::new(srv_io),
                    ConnectionMeta::new("127.0.0.1:31200".parse().unwrap(), "tcp"),
                    cfg_s,
                )
                .await
                .unwrap();
            let (paired, _) = rx.recv().await.unwrap();
            let (mut rd, mut wr) = tokio::io::split(paired);

            // Spawn writer sending 192 KiB (exceeds default 65,535-byte client H2 stream window,
            // parking `wr` on `send.poll_capacity(cx)`), then calling `wr.shutdown().await` BEFORE
            // client finishes uploading!
            let write_half = tokio::spawn(async move {
                let big_down = vec![0x61u8; 192 * 1024];
                wr.write_all(&big_down).await.unwrap();
                wr.shutdown().await.unwrap();
            });

            // Concurrently park `rd` on `poll_read` (which polls `poll_downlink_closed`)!
            let mut up_all = Vec::new();
            rd.read_to_end(&mut up_all).await.unwrap();
            write_half.await.unwrap();
            assert_eq!(up_all, b"upload-after-downlink-eof");
        });

        // Client uses default 65,535B H2 stream window so server `poll_capacity` MUST block!
        let (h2_cli, h2_conn) = h2::client::Builder::new()
            .initial_window_size(65_535)
            .handshake::<_, Bytes>(cli_io)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        let mut get_ready = h2_cli.clone().ready().await.unwrap();
        let (get_rf, _get_send) = get_ready
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri("https://n3n19.xhttp.test/v1/split/sid-n3-n19")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        let get_resp = get_rf.await.unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
        let mut get_body = get_resp.into_body();

        // Let server fill the 65,535B window and let server `rd` poll `poll_downlink_closed` concurrently!
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Drain all 192 KiB on client `GET` (releasing H2 flow-control capacity via `WINDOW_UPDATE`!):
        // without the `N3` fix, `poll_reset` clobbered `poll_capacity`'s waker and deadlocked here!
        let mut total_down = 0usize;
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(3), get_body.data())
            .await
            .expect("H2SendOnlyWriter split capacity waker deadlocked (N3)")
        {
            let b = chunk.unwrap();
            let _ = get_body.flow_control().release_capacity(b.len());
            total_down += b.len();
        }
        assert_eq!(total_down, 192 * 1024);

        // Now server has ALREADY completed `wr.shutdown().await` (`END_STREAM` received above)!
        // Upload `seq = 0` + `seq = 1` (empty EOF): `N19` guarantees server uplink was NOT aborted!
        for (seq, data) in [
            (0u64, &b"upload-after-downlink-eof"[..]),
            (1u64, &b""[..]),
        ] {
            let mut post_ready = h2_cli.clone().ready().await.unwrap();
            let (rf, mut sb) = post_ready
                .send_request(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!(
                            "https://n3n19.xhttp.test/v1/split/sid-n3-n19/{seq}"
                        ))
                        .header(http::header::CONTENT_LENGTH, data.len().to_string())
                        .body(())
                        .unwrap(),
                    data.is_empty(),
                )
                .unwrap();
            if !data.is_empty() {
                sb.send_data(Bytes::from_static(data), true).unwrap();
            }
            let r = rf.await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }

        tokio::time::timeout(Duration::from_secs(3), srv_task)
            .await
            .expect("server uplink task hung")
            .unwrap();
    }

    #[tokio::test]
    async fn test_xhttp_n20_custom_uplink_methods_patch_and_stealth_404_without_cors_on_head() {
        let cfg = XhttpConfig {
            host: "stealth.xhttp.test".to_string(),
            path: "/v1/stealth".to_string(),
            mode: "auto".to_string(),
            ..XhttpConfig::default()
        };
        let hub = XhttpSessionHub::new(cfg.clone());

        // 1. HTTP/2: `HEAD` probe returns `404` WITHOUT `access-control-allow-origin`, while `PATCH` succeeds!
        {
            let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
            let hub_s = Arc::clone(&hub);
            let cfg_s = cfg.clone();
            let srv_task = tokio::spawn(async move {
                let mut rx = hub_s
                    .accept_connection(
                        Box::new(srv_io),
                        ConnectionMeta::new("127.0.0.1:31210".parse().unwrap(), "tcp"),
                        cfg_s,
                    )
                    .await
                    .unwrap();
                let (mut s, _) = rx.recv().await.unwrap();
                let mut got = [0u8; 8];
                s.read_exact(&mut got).await.unwrap();
                assert_eq!(&got, b"patch-ok");
                s.write_all(b"ack-patch").await.unwrap();
                s.shutdown().await.unwrap();
            });

            let (h2_cli, h2_conn) = h2::client::handshake(cli_io).await.unwrap();
            tokio::spawn(async move {
                let _ = h2_conn.await;
            });

            let mut r1 = h2_cli.clone().ready().await.unwrap();
            let (head_rf, _) = r1
                .send_request(
                    Request::builder()
                        .method(Method::HEAD)
                        .uri("https://stealth.xhttp.test/v1/stealth")
                        .body(())
                        .unwrap(),
                    true,
                )
                .unwrap();
            let head_resp = head_rf.await.unwrap();
            assert_eq!(head_resp.status(), StatusCode::NOT_FOUND);
            assert!(
                !head_resp
                    .headers()
                    .contains_key("access-control-allow-origin"),
                "HEAD probe must not leak CORS header fingerprint"
            );

            let mut r2 = h2_cli.ready().await.unwrap();
            let (patch_rf, mut sb) = r2
                .send_request(
                    Request::builder()
                        .method(Method::PATCH)
                        .uri("https://stealth.xhttp.test/v1/stealth")
                        .body(())
                        .unwrap(),
                    false,
                )
                .unwrap();
            sb.send_data(Bytes::from_static(b"patch-ok"), true).unwrap();
            let patch_resp = patch_rf.await.unwrap();
            assert_eq!(patch_resp.status(), StatusCode::OK);
            srv_task.await.unwrap();
        }

        // 2. HTTP/1.1: `HEAD` probe returns `404 Not Found` without `405` or `Access-Control-Allow-Origin`!
        {
            let (mut cli_io, srv_io) = tokio::io::duplex(16 * 1024);
            let hub_s = Arc::clone(&hub);
            let cfg_s = cfg.clone();
            tokio::spawn(async move {
                let _ = hub_s
                    .accept_connection(
                        Box::new(srv_io),
                        ConnectionMeta::new("127.0.0.1:31211".parse().unwrap(), "tcp"),
                        cfg_s,
                    )
                    .await;
            });
            cli_io
                .write_all(b"HEAD /v1/stealth HTTP/1.1\r\nHost: stealth.xhttp.test\r\n\r\n")
                .await
                .unwrap();
            let mut raw = Vec::new();
            cli_io.read_to_end(&mut raw).await.unwrap();
            let text = String::from_utf8(raw).unwrap();
            assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"), "got {text}");
            assert!(!text.to_ascii_lowercase().contains("access-control-allow-origin"));
        }
    }

    #[tokio::test]
    async fn test_xhttp_issue32_drop_guard_aborts_waiters_and_orphan_cap_preserves_attached_sessions() {
        let hub = XhttpSessionHub::with_max_orphan_sessions(3);

        // 1. Simulate `attach_downlink` followed by early drop of `XhttpSessionDropGuard` BEFORE
        // `XhttpUploadStream` is constructed (e.g. response header write failure): parked uploaders MUST wake!
        let (q_early, guard_early) = hub.attach_downlink("sid-early-abort", 2).unwrap();
        q_early
            .push_packet(2, Bytes::from_static(b"ooo-2"))
            .await
            .unwrap();
        q_early
            .push_packet(3, Bytes::from_static(b"ooo-3"))
            .await
            .unwrap();
        let q_wait = Arc::clone(&q_early);
        let parked_uploader =
            tokio::spawn(async move { q_wait.push_packet(4, Bytes::from_static(b"ooo-4")).await });
        tokio::task::yield_now().await;

        drop(guard_early);
        assert!(q_early.is_aborted());
        assert!(!hub.pending_sessions.contains_key("sid-early-abort"));
        let res = tokio::time::timeout(Duration::from_secs(2), parked_uploader)
            .await
            .expect("XhttpSessionDropGuard::drop must call queue.abort() to wake blocked uploaders")
            .unwrap();
        assert!(res.is_err());

        // 2. Attached active sessions must NOT be capped by `max_orphan_sessions` (`P6`),
        //    whereas unattached orphan sessions strictly evict the oldest beyond `max_orphan_sessions = 3` (`#32`)!
        let mut attached_guards = Vec::new();
        for idx in 0..8 {
            let sid = format!("sid-attached-{idx}");
            let (_q, g) = hub
                .attach_downlink(&sid, 2)
                .expect("attached sessions must not hit artificial cap");
            attached_guards.push(g);
        }

        let q_o1 = hub.get_or_create_queue("sid-orphan-1", 2).unwrap();
        let _q_o2 = hub.get_or_create_queue("sid-orphan-2", 2).unwrap();
        let _q_o3 = hub.get_or_create_queue("sid-orphan-3", 2).unwrap();
        let _q_o4 = hub.get_or_create_queue("sid-orphan-4", 2).unwrap();
        assert!(q_o1.is_aborted(), "oldest unattached orphan must be evicted at cap");
        assert_eq!(attached_guards.len(), 8);
    }

    #[tokio::test]
    async fn test_xhttp_issue78_header_and_cookie_uplink_chunked_and_server_max_header_bytes() {
        use crate::chain::OutboundTransportLayer;

        // 1. End-to-end `uplink_data_placement = "header"` AND `"cookie"` with small `uplink_chunk_size`!
        for (placement, sess_place, data_key, chunk_sz) in [
            ("header", "path", "X-Custom-Payload", 64u64),
            ("cookie", "cookie", "c_uplink_blob", 48u64),
        ] {
            let mut extra = XhttpExtra::default();
            extra.uplink_data_placement = placement.to_string();
            extra.uplink_data_key = data_key.to_string();
            extra.session_placement = sess_place.to_string();
            extra.uplink_chunk_size = Some(RangeParam::fixed(chunk_sz));

            let cfg = XhttpConfig {
                host: "hdrdata.xhttp.test".to_string(),
                path: "/v1/hc".to_string(),
                mode: "packet-up".to_string(),
                accept_proxy_headers: false,
                extra,
            };

            let inbound = Arc::new(XhttpInbound::new(cfg.clone()));
            let outbound = XhttpOutbound::new(cfg, XmuxPoolConfig::default()).unwrap();
            let target = TargetAddr::new("hdrdata.xhttp.test", 443);

            let (cli_io, srv_io) = tokio::io::duplex(128 * 1024);
            let raw_payload: Vec<u8> = (0..300u16).map(|i| (i & 0xFF) as u8).collect();
            let expected = raw_payload.clone();

            let in_c = Arc::clone(&inbound);
            let srv_task = tokio::spawn(async move {
                let (mut s, _) = in_c
                    .upgrade(
                        Box::new(srv_io),
                        ConnectionMeta::new("127.0.0.1:31220".parse().unwrap(), "tcp"),
                    )
                    .await
                    .unwrap();
                let mut got = Vec::new();
                s.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, expected);
                s.write_all(b"hdr-cookie-downlink-ok").await.unwrap();
                s.shutdown().await.unwrap();
            });

            let mut cli = outbound
                .wrap_stream(
                    Box::new(cli_io),
                    &target,
                    &ConnectionMeta::new("127.0.0.1:31220".parse().unwrap(), "tcp"),
                )
                .await
                .unwrap();
            cli.write_all(&raw_payload).await.unwrap();
            cli.shutdown().await.unwrap();

            let mut down = Vec::new();
            cli.read_to_end(&mut down).await.unwrap();
            assert_eq!(down, b"hdr-cookie-downlink-ok");
            srv_task.await.unwrap();
        }

        // 2. Enforce `server_max_header_bytes = Some(200)` on HTTP/1.1 request headers!
        {
            let mut extra = XhttpExtra::default();
            extra.server_max_header_bytes = Some(200);
            let cfg = XhttpConfig {
                host: "maxhdr.xhttp.test".to_string(),
                path: "/v1/mh".to_string(),
                mode: "stream-one".to_string(),
                accept_proxy_headers: false,
                extra,
            };
            let hub = XhttpSessionHub::new(cfg.clone());

            let (mut cli_big, srv_big) = tokio::io::duplex(8192);
            let big_hdr = format!(
                "POST /v1/mh HTTP/1.1\r\nHost: maxhdr.xhttp.test\r\nX-Big: {}\r\n\r\n",
                "A".repeat(300)
            );
            cli_big.write_all(big_hdr.as_bytes()).await.unwrap();
            let err = hub
                .accept_connection(
                    Box::new(srv_big),
                    ConnectionMeta::new("127.0.0.1:31221".parse().unwrap(), "tcp"),
                    cfg,
                )
                .await
                .expect_err("HTTP/1.1 header exceeding server_max_header_bytes must be rejected");
            assert!(err.to_string().contains("header"));
        }
    }

    #[tokio::test]
    async fn test_xhttp_p9_post_fallback_and_n20_get_uplink_method_packet_up() {
        use crate::chain::OutboundTransportLayer;

        // 1. `P9`: Server configured with `uplink_http_method = "PUT"` still accepts default `"POST"` client!
        {
            let mut srv_extra = XhttpExtra::default();
            srv_extra.uplink_http_method = "PUT".to_string();
            let srv_cfg = XhttpConfig {
                host: "p9.xhttp.test".to_string(),
                path: "/v1/p9".to_string(),
                mode: "packet-up".to_string(),
                accept_proxy_headers: false,
                extra: srv_extra,
            };
            let cli_cfg = XhttpConfig {
                host: "p9.xhttp.test".to_string(),
                path: "/v1/p9".to_string(),
                mode: "packet-up".to_string(),
                accept_proxy_headers: false,
                extra: XhttpExtra::default(), // default POST!
            };
            let inbound = Arc::new(XhttpInbound::new(srv_cfg));
            let outbound = XhttpOutbound::new(cli_cfg, XmuxPoolConfig::default()).unwrap();
            let target = TargetAddr::new("p9.xhttp.test", 443);

            let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
            let in_c = Arc::clone(&inbound);
            let srv_task = tokio::spawn(async move {
                let (mut s, _) = in_c
                    .upgrade(
                        Box::new(srv_io),
                        ConnectionMeta::new("127.0.0.1:31300".parse().unwrap(), "tcp"),
                    )
                    .await
                    .unwrap();
                let mut got = Vec::new();
                s.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, b"default-post-accepted");
                s.write_all(b"p9-ok").await.unwrap();
                s.shutdown().await.unwrap();
            });

            let mut cli = outbound
                .wrap_stream(
                    Box::new(cli_io),
                    &target,
                    &ConnectionMeta::new("127.0.0.1:31300".parse().unwrap(), "tcp"),
                )
                .await
                .unwrap();
            cli.write_all(b"default-post-accepted").await.unwrap();
            cli.shutdown().await.unwrap();
            let mut down = Vec::new();
            cli.read_to_end(&mut down).await.unwrap();
            assert_eq!(down, b"p9-ok");
            srv_task.await.unwrap();
        }

        // 2. `N20`: `uplink_http_method = "GET"` works end-to-end in `packet-up` mode!
        {
            let mut extra = XhttpExtra::default();
            extra.uplink_http_method = "GET".to_string();
            extra.uplink_data_placement = "header".to_string();
            let cfg = XhttpConfig {
                host: "n20get.xhttp.test".to_string(),
                path: "/v1/n20".to_string(),
                mode: "packet-up".to_string(),
                accept_proxy_headers: false,
                extra,
            };
            let inbound = Arc::new(XhttpInbound::new(cfg.clone()));
            let outbound = XhttpOutbound::new(cfg, XmuxPoolConfig::default()).unwrap();
            let target = TargetAddr::new("n20get.xhttp.test", 443);

            let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
            let in_c = Arc::clone(&inbound);
            let srv_task = tokio::spawn(async move {
                let (mut s, _) = in_c
                    .upgrade(
                        Box::new(srv_io),
                        ConnectionMeta::new("127.0.0.1:31301".parse().unwrap(), "tcp"),
                    )
                    .await
                    .unwrap();
                let mut got = Vec::new();
                s.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, b"get-uplink-payload");
                s.write_all(b"n20-get-ok").await.unwrap();
                s.shutdown().await.unwrap();
            });

            let mut cli = outbound
                .wrap_stream(
                    Box::new(cli_io),
                    &target,
                    &ConnectionMeta::new("127.0.0.1:31301".parse().unwrap(), "tcp"),
                )
                .await
                .unwrap();
            cli.write_all(b"get-uplink-payload").await.unwrap();
            cli.shutdown().await.unwrap();
            let mut down = Vec::new();
            cli.read_to_end(&mut down).await.unwrap();
            assert_eq!(down, b"n20-get-ok");
            srv_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_xhttp_q7_non_ascii_cf_header_n20_h1_keepalive_second_get_upload_and_p2_gap_abort() {
        use super::super::range::encode_xhttp_uplink_chunk;

        // 1. `Q7` + `N20`: Single persistent HTTP/1.1 Keep-Alive connection performing TWO consecutive
        //    `GET` uploads (`seq=0` and `seq=1`) + `seq=2` EOF, while carrying raw UTF-8 `CF-IPCity: 北京市`!
        let mut extra = XhttpExtra::default();
        extra.uplink_http_method = "GET".to_string();
        extra.uplink_data_placement = "header".to_string();
        let cfg = XhttpConfig {
            host: "h1getka.xhttp.test".to_string(),
            path: "/v1/h1getka".to_string(),
            mode: "packet-up".to_string(),
            accept_proxy_headers: false,
            extra,
        };
        let hub = XhttpSessionHub::new(cfg.clone());

        let (mut cli_down, srv_down) = tokio::io::duplex(32 * 1024);
        let (mut cli_up, srv_up) = tokio::io::duplex(32 * 1024);

        let hub_d = Arc::clone(&hub);
        let cfg_d = cfg.clone();
        let srv_task = tokio::spawn(async move {
            let mut rx = hub_d
                .accept_connection(
                    Box::new(srv_down),
                    ConnectionMeta::new("127.0.0.1:31400".parse().unwrap(), "tcp"),
                    cfg_d,
                )
                .await
                .unwrap();
            let (mut s, _) = rx.recv().await.unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"part1-part2");
            s.write_all(b"h1-get-ka-ok").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let hub_u = Arc::clone(&hub);
        let cfg_u = cfg.clone();
        tokio::spawn(async move {
            let _ = hub_u
                .accept_connection(
                    Box::new(srv_up),
                    ConnectionMeta::new("127.0.0.1:31401".parse().unwrap(), "tcp"),
                    cfg_u,
                )
                .await;
        });

        // Attach downlink `GET` (no `seq`, no `X-Data-*`)
        cli_down
            .write_all(b"GET /v1/h1getka/sid-q7-n20 HTTP/1.1\r\nHost: h1getka.xhttp.test\r\n\r\n")
            .await
            .unwrap();

        async fn drain_h1_200<R: AsyncRead + Unpin>(r: &mut R) {
            let mut hdr = Vec::new();
            let mut b = [0u8; 1];
            while !hdr.ends_with(b"\r\n\r\n") {
                r.read_exact(&mut b).await.unwrap();
                hdr.push(b[0]);
            }
            let s = String::from_utf8(hdr).unwrap();
            assert!(s.starts_with("HTTP/1.1 200 OK"), "unexpected response: {s}");
        }
        drain_h1_200(&mut cli_down).await;

        // First `GET` upload (`seq = 0`) WITH raw non-ASCII UTF-8 `CF-IPCity: 北京市` header (`Q7`)!
        let enc0 = encode_xhttp_uplink_chunk(b"part1-");
        let mut req0 = format!(
            "GET /v1/h1getka/sid-q7-n20/0 HTTP/1.1\r\nHost: h1getka.xhttp.test\r\nX-Data-0: {enc0}\r\nCF-IPCity: "
        )
        .into_bytes();
        req0.extend_from_slice("北京市\r\n\r\n".as_bytes());
        cli_up.write_all(&req0).await.unwrap();
        drain_h1_200(&mut cli_up).await;

        // Second `GET` upload (`seq = 1`) on the SAME HTTP/1.1 Keep-Alive connection (`N20`)!
        let enc1 = encode_xhttp_uplink_chunk(b"part2");
        let mut req1 = format!(
            "GET /v1/h1getka/sid-q7-n20/1 HTTP/1.1\r\nHost: h1getka.xhttp.test\r\nX-Data-0: {enc1}\r\nCF-IPCity: "
        )
        .into_bytes();
        req1.extend_from_slice("上海市\r\n\r\n".as_bytes());
        cli_up.write_all(&req1).await.unwrap();
        drain_h1_200(&mut cli_up).await;

        // Third `GET` upload (`seq = 2`, empty EOF) on the SAME HTTP/1.1 Keep-Alive connection!
        cli_up
            .write_all(b"GET /v1/h1getka/sid-q7-n20/2 HTTP/1.1\r\nHost: h1getka.xhttp.test\r\n\r\n")
            .await
            .unwrap();
        drain_h1_200(&mut cli_up).await;

        let mut down_body = Vec::new();
        cli_down.read_to_end(&mut down_body).await.unwrap();
        assert_eq!(down_body, b"h1-get-ka-ok");
        srv_task.await.unwrap();

        // 2. `P2` sequence-gap residual: `finish_or_abort_on_gap()` must abort instead of hanging when `seq=1` is missing!
        let q_gap = PacketReorderQueue::new(8);
        q_gap.mark_attached();
        q_gap
            .push_packet(0, Bytes::from_static(b"chunk0"))
            .await
            .unwrap();
        q_gap
            .push_packet(2, Bytes::from_static(b"chunk2-after-hole"))
            .await
            .unwrap();
        let (_r_dummy, w_dummy) = tokio::io::duplex(64);
        let mut stream_gap = XhttpUploadStream::new(Arc::clone(&q_gap), w_dummy);
        let mut first6 = [0u8; 6];
        stream_gap.read_exact(&mut first6).await.unwrap();
        assert_eq!(&first6, b"chunk0");

        // `seq=1` was lost and downlink closed: `finish_or_abort_on_gap()` MUST abort so `read_to_end` errors immediately!
        q_gap.finish_or_abort_on_gap();
        assert!(q_gap.is_aborted());
        let mut tail = Vec::new();
        let err = tokio::time::timeout(Duration::from_secs(1), stream_gap.read_to_end(&mut tail))
            .await
            .expect("finish_or_abort_on_gap must wake reader immediately when seq gap exists")
            .expect_err("missing packet gap must return ConnectionReset instead of hanging");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    }
}
