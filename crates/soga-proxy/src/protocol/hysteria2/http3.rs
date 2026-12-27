use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll, ready};

use anyhow::{Result, anyhow, bail};
use bytes::{Buf, Bytes, BytesMut};
use futures_util::stream::{self, Stream, StreamExt};
use h3::error::Code;
use h3::quic::{
    self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf,
};
use tokio::sync::mpsc;
use tokio_util::sync::ReusableBoxFuture;

use crate::protocol::hysteria2::varint::{
    TCP_REQUEST_ID, encode_varint, random_ascii_padding, read_varint,
};
use crate::user::UserSnapshot;

type BoxStreamSync<'a, T> = Pin<Box<dyn Stream<Item = T> + Send + Sync + 'a>>;

/// Result of a Hysteria2 HTTP/3 `POST https://hysteria/auth` handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HysteriaAuthResult {
    pub udp_enabled: bool,
    /// Server-declared RX bandwidth in bytes/sec (`None` when `"auto"`, `Some(0)` when unlimited).
    pub server_rx_bps: Option<u64>,
}

/// Active-probing masquerade fallback behavior when HTTP/3 requests fail Hysteria2 `/auth`.
#[derive(Clone, Debug)]
pub enum MasqueradeConfig {
    /// Return standard `404 Not Found` HTTP/3 response (default).
    NotFound,
    /// Return a static custom HTTP/3 status + content-type + body.
    StaticResponse {
        status: u16,
        content_type: String,
        body: Bytes,
    },
    /// Reverse-proxy the HTTP request to an upstream HTTP/HTTPS website (e.g. `https://example.com`).
    Proxy { upstream_origin: String },
}

impl Default for MasqueradeConfig {
    fn default() -> Self {
        Self::NotFound
    }
}

fn convert_connection_error(e: quinn::ConnectionError) -> ConnectionErrorIncoming {
    match e {
        quinn::ConnectionError::ApplicationClosed(app) => {
            ConnectionErrorIncoming::ApplicationClose {
                error_code: app.error_code.into(),
            }
        }
        quinn::ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        other => ConnectionErrorIncoming::Undefined(Arc::new(other)),
    }
}

fn convert_read_error(error: quinn::ReadError) -> StreamErrorIncoming {
    match error {
        quinn::ReadError::Reset(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        quinn::ReadError::ConnectionLost(ce) => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: convert_connection_error(ce),
        },
        other => StreamErrorIncoming::Unknown(Box::new(other)),
    }
}

fn convert_write_error(error: quinn::WriteError) -> StreamErrorIncoming {
    match error {
        quinn::WriteError::Stopped(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        quinn::WriteError::ConnectionLost(ce) => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: convert_connection_error(ce),
        },
        other => StreamErrorIncoming::Unknown(Box::new(other)),
    }
}

type ReadChunkFut = ReusableBoxFuture<
    'static,
    (
        quinn::RecvStream,
        Result<Option<quinn::Chunk>, quinn::ReadError>,
    ),
>;

/// Quinn `RecvStream` adapter for `h3` that replays an optional peeked varint prefix first.
pub struct PrependQuicRecvStream {
    prefix: Option<Bytes>,
    stream_id: StreamId,
    stream: Option<quinn::RecvStream>,
    read_fut: ReadChunkFut,
}

impl PrependQuicRecvStream {
    pub fn new(prefix: Option<Bytes>, stream: quinn::RecvStream) -> Self {
        let raw_id: u64 = stream.id().into();
        let stream_id: StreamId = raw_id.try_into().expect("valid quic stream id");
        Self {
            prefix: prefix.filter(|b| !b.is_empty()),
            stream_id,
            stream: Some(stream),
            read_fut: ReusableBoxFuture::new(async { unreachable!() }),
        }
    }
}

impl quic::RecvStream for PrependQuicRecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        if let Some(pref) = self.prefix.take() {
            return Poll::Ready(Ok(Some(pref)));
        }
        if let Some(mut stream) = self.stream.take() {
            self.read_fut.set(async move {
                let chunk = stream.read_chunk(usize::MAX, true).await;
                (stream, chunk)
            });
        }
        let (stream, res) = ready!(self.read_fut.poll(cx));
        self.stream = Some(stream);
        Poll::Ready(Ok(res.map_err(convert_read_error)?.map(|c| c.bytes)))
    }

    fn stop_sending(&mut self, error_code: u64) {
        if let Some(ref mut s) = self.stream {
            if let Ok(v) = quinn::VarInt::from_u64(error_code) {
                let _ = s.stop(v);
            }
        }
    }

    fn recv_id(&self) -> StreamId {
        self.stream_id
    }
}

/// Quinn `SendStream` adapter implementing `h3::quic::SendStream` and `SendStreamUnframed`.
pub struct HysteriaQuicSendStream<B: Buf> {
    stream: quinn::SendStream,
    writing: Option<WriteBuf<B>>,
}

impl<B: Buf> HysteriaQuicSendStream<B> {
    pub fn new(stream: quinn::SendStream) -> Self {
        Self {
            stream,
            writing: None,
        }
    }
}

impl<B: Buf> quic::SendStream<B> for HysteriaQuicSendStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(ref mut data) = self.writing {
            while data.has_remaining() {
                let written = ready!(Pin::new(&mut self.stream).poll_write(cx, data.chunk()))
                    .map_err(convert_write_error)?;
                data.advance(written);
            }
        }
        self.writing = None;
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        if self.writing.is_some() {
            return Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "send_data called while previous write pending".to_string(),
                ),
            });
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        Poll::Ready(self.stream.finish().map_err(|e| StreamErrorIncoming::Unknown(Box::new(e))))
    }

    fn reset(&mut self, reset_code: u64) {
        if let Ok(v) = quinn::VarInt::from_u64(reset_code) {
            let _ = self.stream.reset(v);
        }
    }

    fn send_id(&self) -> StreamId {
        let raw_id: u64 = self.stream.id().into();
        raw_id.try_into().expect("valid quic stream id")
    }
}

impl<B: Buf> quic::SendStreamUnframed<B> for HysteriaQuicSendStream<B> {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        if self.writing.is_some() {
            return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "poll_send while framed write pending".to_string(),
                ),
            }));
        }
        let res = ready!(Pin::new(&mut self.stream).poll_write(cx, buf.chunk()));
        match res {
            Ok(n) => {
                buf.advance(n);
                Poll::Ready(Ok(n))
            }
            Err(e) => Poll::Ready(Err(convert_write_error(e))),
        }
    }
}

pub struct HysteriaQuicBidiStream<B: Buf> {
    send: HysteriaQuicSendStream<B>,
    recv: PrependQuicRecvStream,
}

impl<B: Buf> quic::BidiStream<B> for HysteriaQuicBidiStream<B> {
    type SendStream = HysteriaQuicSendStream<B>;
    type RecvStream = PrependQuicRecvStream;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

impl<B: Buf> quic::RecvStream for HysteriaQuicBidiStream<B> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

impl<B: Buf> quic::SendStream<B> for HysteriaQuicBidiStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

impl<B: Buf> quic::SendStreamUnframed<B> for HysteriaQuicBidiStream<B> {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        self.send.poll_send(cx, buf)
    }
}

pub struct HysteriaOpenStreams {
    conn: quinn::Connection,
    opening_bi: Option<BoxStreamSync<'static, Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError>>>,
    opening_uni: Option<BoxStreamSync<'static, Result<quinn::SendStream, quinn::ConnectionError>>>,
}

impl Clone for HysteriaOpenStreams {
    fn clone(&self) -> Self {
        Self {
            conn: self.conn.clone(),
            opening_bi: None,
            opening_uni: None,
        }
    }
}

impl<B: Buf> quic::OpenStreams<B> for HysteriaOpenStreams {
    type BidiStream = HysteriaQuicBidiStream<B>;
    type SendStream = HysteriaQuicSendStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let bi = self.opening_bi.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |c| async {
                Some((c.open_bi().await, c))
            }))
        });
        let (send, recv) = ready!(bi.poll_next_unpin(cx))
            .expect("unfold never ends")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(HysteriaQuicBidiStream {
            send: HysteriaQuicSendStream::new(send),
            recv: PrependQuicRecvStream::new(None, recv),
        }))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let uni = self.opening_uni.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |c| async {
                Some((c.open_uni().await, c))
            }))
        });
        let send = ready!(uni.poll_next_unpin(cx))
            .expect("unfold never ends")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(HysteriaQuicSendStream::new(send)))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        if let Ok(v) = quinn::VarInt::from_u64(code.value()) {
            self.conn.close(v, reason);
        }
    }
}

enum ClassifiedBidi {
    H3 {
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        prefix: Option<Bytes>,
    },
    Closed(quinn::ConnectionError),
}

/// Custom QUIC connection multiplexer for `h3::server::Connection` 
/// that transparently hijacks `0x401` Hysteria2 TCP streams once authenticated.
pub struct HysteriaQuicConnection {
    incoming_h3_bi: mpsc::Receiver<ClassifiedBidi>,
    incoming_uni: BoxStreamSync<'static, Result<quinn::RecvStream, quinn::ConnectionError>>,
    opener: HysteriaOpenStreams,
}

impl HysteriaQuicConnection {
    pub fn new(
        conn: quinn::Connection,
        authenticated: Arc<AtomicBool>,
        tcp_hijack_tx: mpsc::Sender<(quinn::SendStream, quinn::RecvStream)>,
    ) -> Self {
        let (h3_tx, h3_rx) = mpsc::channel::<ClassifiedBidi>(64);
        let conn_accept = conn.clone();

        tokio::spawn(async move {
            loop {
                match conn_accept.accept_bi().await {
                    Ok((send, mut recv)) => {
                        let h3_tx_clone = h3_tx.clone();
                        let tcp_tx_clone = tcp_hijack_tx.clone();
                        let auth_flag = Arc::clone(&authenticated);

                        // Inspect leading varint concurrently per stream so a stalled stream cannot block others!
                        tokio::spawn(async move {
                            match read_varint(&mut recv).await {
                                Ok(id)
                                    if id == TCP_REQUEST_ID
                                        && auth_flag.load(Ordering::Acquire) =>
                                {
                                    let _ = tcp_tx_clone.send((send, recv)).await;
                                }
                                Ok(first_varint) => {
                                    let mut pref = BytesMut::with_capacity(8);
                                    let _ = encode_varint(first_varint, &mut pref);
                                    let _ = h3_tx_clone
                                        .send(ClassifiedBidi::H3 {
                                            send,
                                            recv,
                                            prefix: Some(pref.freeze()),
                                        })
                                        .await;
                                }
                                Err(_) => {
                                    let _ = h3_tx_clone
                                        .send(ClassifiedBidi::H3 {
                                            send,
                                            recv,
                                            prefix: None,
                                        })
                                        .await;
                                }
                            }
                        });
                    }
                    Err(ce) => {
                        let _ = h3_tx.send(ClassifiedBidi::Closed(ce)).await;
                        break;
                    }
                }
            }
        });

        Self {
            incoming_h3_bi: h3_rx,
            incoming_uni: Box::pin(stream::unfold(conn.clone(), |c| async {
                Some((c.accept_uni().await, c))
            })),
            opener: HysteriaOpenStreams {
                conn,
                opening_bi: None,
                opening_uni: None,
            },
        }
    }
}

impl<B: Buf> quic::OpenStreams<B> for HysteriaQuicConnection {
    type BidiStream = HysteriaQuicBidiStream<B>;
    type SendStream = HysteriaQuicSendStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        <HysteriaOpenStreams as quic::OpenStreams<B>>::poll_open_bidi(&mut self.opener, cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        <HysteriaOpenStreams as quic::OpenStreams<B>>::poll_open_send(&mut self.opener, cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        <HysteriaOpenStreams as quic::OpenStreams<B>>::close(&mut self.opener, code, reason);
    }
}

impl<B: Buf> quic::Connection<B> for HysteriaQuicConnection {
    type RecvStream = PrependQuicRecvStream;
    type OpenStreams = HysteriaOpenStreams;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let recv = ready!(self.incoming_uni.poll_next_unpin(cx))
            .expect("unfold never ends")
            .map_err(convert_connection_error)?;
        Poll::Ready(Ok(PrependQuicRecvStream::new(None, recv)))
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        match ready!(self.incoming_h3_bi.poll_recv(cx)) {
            Some(ClassifiedBidi::H3 { send, recv, prefix }) => {
                Poll::Ready(Ok(HysteriaQuicBidiStream {
                    send: HysteriaQuicSendStream::new(send),
                    recv: PrependQuicRecvStream::new(prefix, recv),
                }))
            }
            Some(ClassifiedBidi::Closed(ce)) => Poll::Ready(Err(convert_connection_error(ce))),
            None => Poll::Ready(Err(ConnectionErrorIncoming::ApplicationClose {
                error_code: Code::H3_NO_ERROR.value(),
            })),
        }
    }

    fn opener(&self) -> Self::OpenStreams {
        self.opener.clone()
    }
}

/// Matches a Hysteria2 `Hysteria-Auth` header value (`password` or `id:password`) against [`UserSnapshot`].
pub fn authenticate_hysteria_user(snap: &UserSnapshot, auth_header: &str) -> Option<u32> {
    if auth_header.is_empty() {
        return None;
    }
    if let Some(u) = snap.by_secret.get(auth_header) {
        return Some(u.id);
    }
    if let Some((left, right)) = auth_header.split_once(':') {
        if let Ok(uid) = left.parse::<u32>() {
            if let Some(u) = snap.by_id.get(&uid) {
                if u.credential.as_secret_str() == right {
                    return Some(u.id);
                }
            }
        }
        if let Some(u) = snap
            .by_user_pass
            .get(&(left.to_string(), right.to_string()))
        {
            return Some(u.id);
        }
    }
    None
}

async fn send_masquerade_response<S>(
    req: &http::Request<()>,
    stream: &mut h3::server::RequestStream<S, Bytes>,
    masquerade: &MasqueradeConfig,
) -> Result<()>
where
    S: quic::BidiStream<Bytes>,
{
    match masquerade {
        MasqueradeConfig::NotFound => {
            let body = Bytes::from_static(b"404 page not found\n");
            let resp = http::Response::builder()
                .status(http::StatusCode::NOT_FOUND)
                .header("content-type", "text/plain; charset=utf-8")
                .header("x-content-type-options", "nosniff")
                .header("content-length", body.len().to_string())
                .body(())?;
            stream.send_response(resp).await?;
            stream.send_data(body).await?;
            stream.finish().await?;
        }
        MasqueradeConfig::StaticResponse {
            status,
            content_type,
            body,
        } => {
            let code =
                http::StatusCode::from_u16(*status).unwrap_or(http::StatusCode::NOT_FOUND);
            let resp = http::Response::builder()
                .status(code)
                .header("content-type", content_type.as_str())
                .header("content-length", body.len().to_string())
                .body(())?;
            stream.send_response(resp).await?;
            if !body.is_empty() {
                stream.send_data(body.clone()).await?;
            }
            stream.finish().await?;
        }
        MasqueradeConfig::Proxy { upstream_origin } => {
            let origin = upstream_origin.trim_end_matches('/');
            let pq = req
                .uri()
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/");
            let url = format!("{origin}{pq}");
            let client = soga_common::http::default_client();

            match client.request(req.method().clone(), &url).send().await {
                Ok(up_resp) => {
                    let mut builder =
                        http::Response::builder().status(up_resp.status().as_u16());
                    for (k, v) in up_resp.headers() {
                        let name = k.as_str();
                        if !name.eq_ignore_ascii_case("transfer-encoding")
                            && !name.eq_ignore_ascii_case("connection")
                            && !name.eq_ignore_ascii_case("alt-svc")
                        {
                            builder = builder.header(name, v.as_bytes());
                        }
                    }
                    let body_bytes = up_resp.bytes().await.unwrap_or_default();
                    let resp = builder.body(())?;
                    stream.send_response(resp).await?;
                    if !body_bytes.is_empty() {
                        stream.send_data(body_bytes).await?;
                    }
                    stream.finish().await?;
                }
                Err(_) => {
                    let resp = http::Response::builder()
                        .status(http::StatusCode::BAD_GATEWAY)
                        .body(())?;
                    stream.send_response(resp).await?;
                    stream.finish().await?;
                }
            }
        }
    }
    Ok(())
}

/// Runs the server-side HTTP/3 connection loop handling `POST https://hysteria/auth` (`233`)
/// and masquerade fallback.
#[allow(clippy::too_many_arguments)]
pub async fn serve_hysteria_h3<F>(
    quic_conn: HysteriaQuicConnection,
    load_users: F,
    authenticated: Arc<AtomicBool>,
    authed_user_id: Arc<AtomicU32>,
    udp_enabled: bool,
    server_rx_bps: u64,
    ignore_client_bandwidth: bool,
    masquerade: Arc<MasqueradeConfig>,
    on_authenticated: Box<dyn FnOnce(u32, u64) + Send + Sync>,
) -> Result<()>
where
    F: Fn() -> Arc<UserSnapshot> + Send + Sync + 'static,
{
    let mut h3_conn = h3::server::Connection::new(quic_conn).await?;
    let mut on_auth_cb = Some(on_authenticated);

    while let Some(resolver) = h3_conn.accept().await? {
        let Ok((req, mut stream)) = resolver.resolve_request().await else {
            continue;
        };

        let host_matches = req
            .uri()
            .authority()
            .map(|a| a.host().eq_ignore_ascii_case("hysteria"))
            .or_else(|| {
                req.headers()
                    .get(http::header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(|h| {
                        h.split(':')
                            .next()
                            .unwrap_or("")
                            .eq_ignore_ascii_case("hysteria")
                    })
            })
            .unwrap_or(false);

        let is_auth_endpoint =
            req.method() == http::Method::POST && host_matches && req.uri().path() == "/auth";

        if !is_auth_endpoint {
            let masquerade_clone = Arc::clone(&masquerade);
            tokio::spawn(async move {
                let _ = send_masquerade_response(&req, &mut stream, &masquerade_clone).await;
            });
            continue;
        }

        if authenticated.load(Ordering::Acquire) {
            let cc_rx_val = if ignore_client_bandwidth {
                "auto".to_string()
            } else {
                server_rx_bps.to_string()
            };
            let resp = http::Response::builder()
                .status(http::StatusCode::from_u16(233).expect("233 valid status"))
                .header("Hysteria-UDP", if udp_enabled { "true" } else { "false" })
                .header("Hysteria-CC-RX", cc_rx_val)
                .header("Hysteria-Padding", random_ascii_padding(256, 2048))
                .body(())?;
            let _ = stream.send_response(resp).await;
            let _ = stream.finish().await;
            continue;
        }

        let auth_val = req
            .headers()
            .get("hysteria-auth")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let client_rx_bps = req
            .headers()
            .get("hysteria-cc-rx")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        let snap = load_users();
        if let Some(uid) = authenticate_hysteria_user(&snap, auth_val) {
            authed_user_id.store(uid, Ordering::Release);
            authenticated.store(true, Ordering::Release);

            if let Some(cb) = on_auth_cb.take() {
                cb(uid, client_rx_bps);
            }

            let cc_rx_val = if ignore_client_bandwidth {
                "auto".to_string()
            } else {
                server_rx_bps.to_string()
            };
            let resp = http::Response::builder()
                .status(http::StatusCode::from_u16(233).expect("233 valid status"))
                .header("Hysteria-UDP", if udp_enabled { "true" } else { "false" })
                .header("Hysteria-CC-RX", cc_rx_val)
                .header("Hysteria-Padding", random_ascii_padding(256, 2048))
                .body(())?;
            let _ = stream.send_response(resp).await;
            let _ = stream.finish().await;
        } else {
            let masquerade_clone = Arc::clone(&masquerade);
            tokio::spawn(async move {
                let _ = send_masquerade_response(&req, &mut stream, &masquerade_clone).await;
            });
        }
    }

    Ok(())
}

/// Handle keeping the client-side HTTP/3 control connection open while QUIC streams & datagrams run.
pub struct H3ClientKeepAlive {
    _send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    driver_task: tokio::task::JoinHandle<()>,
}

impl Drop for H3ClientKeepAlive {
    fn drop(&mut self) {
        self.driver_task.abort();
    }
}

/// Performs the client-side Hysteria2 HTTP/3 `POST https://hysteria/auth` handshake,
/// returning `(HysteriaAuthResult, H3ClientKeepAlive)`.
pub async fn client_authenticate_h3(
    conn: quinn::Connection,
    auth_password: &str,
    client_rx_bps: u64,
) -> Result<(HysteriaAuthResult, H3ClientKeepAlive)> {
    let h3_quinn_conn = h3_quinn::Connection::new(conn);
    let (mut driver, mut send_request) = h3::client::new(h3_quinn_conn).await?;

    let driver_handle = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri("https://hysteria/auth")
        .header("Hysteria-Auth", auth_password)
        .header("Hysteria-CC-RX", client_rx_bps.to_string())
        .header("Hysteria-Padding", random_ascii_padding(256, 2048))
        .body(())?;

    let mut req_stream = send_request
        .send_request(req)
        .await
        .map_err(|e| anyhow!("hysteria2 h3 send_request failed: {e}"))?;
    req_stream
        .finish()
        .await
        .map_err(|e| anyhow!("hysteria2 h3 finish request failed: {e}"))?;

    let resp = req_stream
        .recv_response()
        .await
        .map_err(|e| anyhow!("hysteria2 h3 recv_response failed: {e}"))?;

    if resp.status().as_u16() != 233 {
        driver_handle.abort();
        bail!("hysteria2 auth failed: {}", resp.status());
    }

    let udp_enabled = resp
        .headers()
        .get("hysteria-udp")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let server_rx_bps = resp
        .headers()
        .get("hysteria-cc-rx")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            if s.eq_ignore_ascii_case("auto") {
                None
            } else {
                s.parse::<u64>().ok()
            }
        });

    Ok((
        HysteriaAuthResult {
            udp_enabled,
            server_rx_bps,
        },
        H3ClientKeepAlive {
            _send_request: send_request,
            driver_task: driver_handle,
        },
    ))
}
