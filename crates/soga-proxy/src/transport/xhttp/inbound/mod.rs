pub mod upload;

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode};
use parking_lot::Mutex as SyncMutex;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use self::upload::{PacketReorderQueue, XhttpUploadStream};
use super::range::{
    DEFAULT_MAX_BUFFERED_POSTS, DEFAULT_MAX_EACH_POST_BYTES, DEFAULT_SC_STREAM_UP_SERVER_SECS,
    DEFAULT_X_PADDING_RANGE, apply_xhttp_downlink_headers, extract_xhttp_request_meta,
    extract_xhttp_uri_path, match_xhttp_base_path, validate_xhttp_host,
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
#[derive(Default)]
pub struct XhttpSessionHub {
    pending_sessions: DashMap<String, SessionEntry>,
}

impl std::fmt::Debug for XhttpSessionHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpSessionHub")
            .field("pending_sessions", &self.pending_sessions.len())
            .finish()
    }
}

impl XhttpSessionHub {
    pub fn new(_config: XhttpConfig) -> Arc<Self> {
        Arc::new(Self {
            pending_sessions: DashMap::new(),
        })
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

    fn get_or_create_queue(&self, session_id: &str, max_buf: usize) -> Arc<PacketReorderQueue> {
        self.purge_stale_sessions();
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
        *entry.last_active.lock() = now;
        Arc::clone(&entry.queue)
    }

    fn attach_downlink(
        self: &Arc<Self>,
        session_id: &str,
        max_buf: usize,
    ) -> Option<(Arc<PacketReorderQueue>, XhttpSessionDropGuard)> {
        self.purge_stale_sessions();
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
            now.saturating_duration_since(*v.last_active.lock()) <= ORPHAN_SESSION_TTL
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
        base_meta.clear_vision_direct();

        let mut rbuf = SlidingReadBuf::with_capacity(2048);
        let peek = rbuf.fill_exact(&mut stream, 4).await?;

        // 1. HTTP/2 connection preface (`"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"`)
        if peek == b"PRI " {
            let restored = PrefixedStream::boxed(rbuf.take_remaining(), stream);
            let mut conn = h2::server::Builder::new()
                .initial_window_size(1_048_576)
                .initial_connection_window_size(2_097_152)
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

                        // 2. Downlink `GET` (paired with `stream-up` or `packet-up` via `session_id`)
                        if req.method() == Method::GET {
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
                                let writer = H2SendOnlyWriter::new(send_stream);
                                let composite =
                                    XhttpUploadStream::with_drop_guard(queue, writer, drop_guard);
                                let _ = tx.send((Box::new(composite), req_meta)).await;
                            }
                            return;
                        }

                        // 3. `stream-one` (POST/PUT with no `session_id`): full-duplex single H2 stream!
                        if parsed.session_id.is_none() {
                            let mut resp =
                                Response::builder().status(StatusCode::OK).body(()).unwrap();
                            apply_xhttp_downlink_headers(&cfg.extra, resp.headers_mut());
                            if let Ok(send_stream) = respond.send_response(resp, false) {
                                let h2_stream = H2Stream::new(req.into_body(), send_stream);
                                let _ = tx.send((Box::new(h2_stream), req_meta)).await;
                            }
                            return;
                        }

                        // 4. `packet-up` (`session_id` + `seq`) or `stream-up` (`session_id`, no `seq`)
                        let sid = parsed.session_id.unwrap();
                        if let Some(seq) = parsed.seq {
                            // Check Content-Length upfront before allocating/buffering!
                            if let Some(cl_val) = req.headers().get(http::header::CONTENT_LENGTH) {
                                let Ok(cl_str) = cl_val.to_str() else {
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
                                    _ => {}
                                }
                            }

                            let queue = hub.get_or_create_queue(&sid, max_buf);
                            let mut body = req.into_body();
                            let mut acc = BytesMut::new();
                            while let Some(Ok(chunk)) = body.data().await {
                                if acc.len().saturating_add(chunk.len()) > max_post_bytes {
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
                            let ok = queue.push_packet(seq, acc.freeze()).await.is_ok();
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
                            // `stream-up` ( +): immediately send `200 OK`
                            // headers and stream periodic `'X'` padding chunks every
                            // `scStreamUpServerSecs` until the uplink closes.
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

                            let queue = hub.get_or_create_queue(&sid, max_buf);
                            let mut body = req.into_body();
                            while let Some(Ok(chunk)) = body.data().await {
                                let _ = body.flow_control().release_capacity(chunk.len());
                                if queue.push_sequential(chunk).await.is_err() {
                                    break;
                                }
                            }
                            queue.finish();
                            let _ = close_tx.send(());
                        }
                    });
                }
            });

            return Ok(conn_rx);
        }

        // 2. HTTP/1.1 connection (`stream-one` or Split-HTTP `GET` / `POSTpacket-up` / `stream-up`)
        let (conn_tx, conn_rx) = mpsc::channel::<(BoxStream, ConnectionMeta)>(16);
        let max_buf = Self::max_buf_for(&config);
        let max_post_bytes = Self::max_post_bytes_for(&config);

        loop {
            let hdr_end = loop {
                if let Some(pos) = crate::transport::http::find_http_header_end(rbuf.as_slice()) {
                    break pos;
                }
                if rbuf.len() >= 16 * 1024 {
                    bail!("XHTTP HTTP/1.1 header too large");
                }
                if rbuf.read_more(&mut stream, 1024).await? == 0 {
                    bail!("unexpected EOF in XHTTP HTTP/1.1 request");
                }
            };

            let (method_str, raw_uri, hdr_map, body_len_kind, forwarded_ip) = {
                let mut raw_headers = [httparse::EMPTY_HEADER; 64];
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
                        b"HTTP/1.1 404 Not Found\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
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
                let cors = "HTTP/1.1 204 No Content\r\n\
                            Access-Control-Allow-Origin: *\r\n\
                            Access-Control-Allow-Methods: GET, POST, PUT, OPTIONS\r\n\
                            Access-Control-Allow-Headers: *\r\n\
                            Content-Length: 0\r\n\r\n";
                stream.write_all(cors.as_bytes()).await?;
                stream.flush().await?;
                continue;
            }

            let parsed =
                extract_xhttp_request_meta(&config.path, &raw_uri, &hdr_map, &config.extra);

            if method_str == "GET" {
                let Some(sid) = parsed.session_id else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    bail!("XHTTP HTTP/1.1 GET missing session_id");
                };
                let Some((queue, drop_guard)) = self.attach_downlink(&sid, max_buf) else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    bail!("XHTTP HTTP/1.1 GET session already attached");
                };
                let resp_str = format_http11_downlink_response(&config);
                stream.write_all(resp_str.as_bytes()).await?;
                stream.flush().await?;

                let composite = XhttpUploadStream::with_drop_guard(queue, stream, drop_guard);
                let _ = conn_tx.send((Box::new(composite), req_meta)).await;
                return Ok(conn_rx);
            }

            if parsed.session_id.is_none() {
                // HTTP/1.1 `stream-one`
                let resp_str = format_http11_downlink_response(&config);
                let leftover = rbuf.take_remaining();
                stream.write_all(resp_str.as_bytes()).await?;
                stream.flush().await?;

                let out = PrefixedStream::boxed(leftover, stream);
                let _ = conn_tx.send((out, req_meta)).await;
                return Ok(conn_rx);
            }

            // Enforce `max_post_bytes` upfront on the initial HTTP/1.1 `packet-up` request BEFORE spawning!
            if parsed.seq.is_some() {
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

            // HTTP/1.1 Split-HTTP `POST`/`PUT` uplink (`packet-up` or `stream-up`):
            // drive the current & any subsequent keep-alive uplink requests in a background task!
            let hub = Arc::clone(self);
            let cfg = config.clone();
            let first_sid = parsed.session_id.unwrap();
            let first_seq = parsed.seq;
            let first_blen = body_len_kind;
            let first_hdrs = hdr_map;

            tokio::spawn(async move {
                let _keep_tx_alive = conn_tx;
                let mut cur_sid = first_sid;
                let mut cur_seq = first_seq;
                let mut cur_blen = first_blen;
                let mut cur_hdrs = first_hdrs;

                loop {
                    if let Some(seq) = cur_seq {
                        let payload = match cur_blen {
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
                            H1BodyLen::Exact(n) if n > max_post_bytes as u128 => {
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
                                    Err(_) => break,
                                }
                            }
                            H1BodyLen::Chunked => {
                                match read_h1_chunked_packet(&mut rbuf, &mut stream, max_post_bytes)
                                    .await
                                {
                                    Ok(b) => b,
                                    Err(ChunkedReadError::TooLarge) => {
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
                                        let _ = stream
                                            .write_all(
                                                b"HTTP/1.1 400 Bad Request\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                            )
                                            .await;
                                        let _ = stream.flush().await;
                                        let _ = stream.shutdown().await;
                                        break;
                                    }
                                    Err(ChunkedReadError::Io) => break,
                                }
                            }
                        };

                        let queue = hub.get_or_create_queue(&cur_sid, max_buf);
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
                        let queue = hub.get_or_create_queue(&cur_sid, max_buf);
                        let keepalive_enabled =
                            should_send_stream_up_padding(&cfg, &cur_hdrs);
                        let secs_opt = resolve_stream_up_server_secs(&cfg);
                        let resp_hdr = format_http11_stream_up_chunked_response(&cfg);
                        if stream.write_all(resp_hdr.as_bytes()).await.is_err()
                            || stream.flush().await.is_err()
                        {
                            queue.finish();
                            break;
                        }

                        let (mut h1_r, mut h1_w) = tokio::io::split(stream);
                        let (close_tx, close_rx) = oneshot::channel::<()>();
                        let cfg_for_pad = cfg.clone();

                        // `stream-up`: drain buffered + remaining bytes until `Content-Length` or EOF
                        // while concurrently streaming periodic chunked `'X'` keepalives ( +).
                        let uplink_fut = async {
                            match cur_blen {
                                H1BodyLen::Exact(n) => {
                                    let mut remaining = u64::try_from(n).unwrap_or(u64::MAX);
                                    while remaining > 0 {
                                        let want = (remaining.min(8192)) as usize;
                                        if rbuf.is_empty()
                                            && rbuf
                                                .read_more(&mut h1_r, want)
                                                .await
                                                .unwrap_or(0)
                                                == 0
                                        {
                                            break;
                                        }
                                        let take = rbuf.len().min(want);
                                        let chunk =
                                            Bytes::copy_from_slice(&rbuf.as_slice()[..take]);
                                        rbuf.consume(take);
                                        remaining -= take as u64;
                                        if queue.push_sequential(chunk).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                                _ => {
                                    let init = rbuf.take_remaining();
                                    if !init.is_empty() {
                                        let _ = queue.push_sequential(init).await;
                                    }
                                    loop {
                                        match rbuf.read_more(&mut h1_r, 4096).await {
                                            Ok(0) | Err(_) => break,
                                            Ok(_) => {
                                                let chunk = rbuf.take_remaining();
                                                if queue.push_sequential(chunk).await.is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            queue.finish();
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

                    // Attempt to read next keep-alive HTTP/1.1 `packet-up` POST on the same socket
                    let next_hdr_end = loop {
                        if let Some(pos) =
                            crate::transport::http::find_http_header_end(rbuf.as_slice())
                        {
                            break Some(pos);
                        }
                        if rbuf.len() >= 16 * 1024 {
                            break None;
                        }
                        match rbuf.read_more(&mut stream, 1024).await {
                            Ok(0) | Err(_) => break None,
                            Ok(_) => {}
                        }
                    };
                    let Some(hdr_end) = next_hdr_end else {
                        break;
                    };

                    let mut raw_headers = [httparse::EMPTY_HEADER; 64];
                    let mut req = httparse::Request::new(&mut raw_headers);
                    if req.parse(&rbuf.as_slice()[..hdr_end]).is_err() {
                        break;
                    }
                    let Some(uri) = req.path.map(ToOwned::to_owned) else {
                        break;
                    };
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
                    rbuf.consume(hdr_end);

                    let next_host = map.get(http::header::HOST).and_then(|v| v.to_str().ok());
                    let next_path = extract_xhttp_uri_path(&uri);
                    if !validate_xhttp_host(&cfg.host, next_host)
                        || match_xhttp_base_path(&cfg.path, next_path).is_none()
                    {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                        break;
                    }

                    let next_meta =
                        extract_xhttp_request_meta(&cfg.path, &uri, &map, &cfg.extra);
                    let Some(nsid) = next_meta.session_id else {
                        break;
                    };
                    cur_sid = nsid;
                    cur_seq = next_meta.seq;
                    cur_blen = blen;
                    cur_hdrs = map;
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
    closed: bool,
}

impl H2SendOnlyWriter {
    fn new(send: h2::SendStream<Bytes>) -> Self {
        Self {
            send,
            closed: false,
        }
    }
}

impl Drop for H2SendOnlyWriter {
    fn drop(&mut self) {
        if !self.closed {
            self.closed = true;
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
        if this.closed {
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
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XHTTP H2 downlink reset",
            ))),
            Poll::Ready(Some(Err(e))) => {
                Poll::Ready(Err(io::Error::other(format!("XHTTP H2 write error: {e}"))))
            }
            Poll::Ready(Some(Ok(cap))) => {
                let n = cap.min(desired);
                if n == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                this.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(|e| io::Error::other(format!("XHTTP H2 send_data failed: {e}")))?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.closed {
            this.closed = true;
            let _ = this.send.send_data(Bytes::new(), true);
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
        let _orphan_q = hub.get_or_create_queue("orphan-sid", 8);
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
}
