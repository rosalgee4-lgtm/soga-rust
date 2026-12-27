use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use anyhow::{Result, anyhow, bail};
use bytes::Bytes;
use http::{HeaderMap, Method, Request};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_util::sync::PollSender;
use uuid::Uuid;

use super::XhttpMode;
use super::range::{
    DEFAULT_COOKIE_UPLINK_CHUNK_SIZE, DEFAULT_HEADER_UPLINK_CHUNK_SIZE,
    DEFAULT_MAX_EACH_POST_BYTES, UplinkDataPlacement, apply_xhttp_request_meta,
    apply_xhttp_uplink_data_to_headers,
};
use crate::chain::OutboundTransportLayer;
use crate::transport::h2::H2Stream;
use crate::{BoxFuture, BoxStream, ConnectionMeta, RangeParam, TargetAddr, XhttpConfig};

/// XMUX connection lifecycle & multiplexing pool limits.
#[derive(Clone, Debug)]
pub struct XmuxPoolConfig {
    pub max_concurrency: RangeParam,
    pub max_connections: RangeParam,
    pub c_max_reuse_times: RangeParam,
}

impl Default for XmuxPoolConfig {
    fn default() -> Self {
        Self {
            max_concurrency: RangeParam::range(16, 32),
            max_connections: RangeParam::fixed(0),
            c_max_reuse_times: RangeParam::fixed(0),
        }
    }
}

struct PooledH2Conn {
    sender: h2::client::SendRequest<Bytes>,
    alive: Arc<AtomicBool>,
    used_times: usize,
    max_reuse: usize,
}

/// Outbound XHTTP (`stream-one`, `stream-up`, `packet-up`) + XMUX client layer (, dispatch table).
pub struct XhttpOutbound {
    config: XhttpConfig,
    mode: XhttpMode,
    xmux: XmuxPoolConfig,
    pool: Arc<Mutex<Vec<PooledH2Conn>>>,
    rr_cursor: AtomicUsize,
}

impl XhttpOutbound {
    pub fn new(config: XhttpConfig, xmux: XmuxPoolConfig) -> Result<Self> {
        let mode = XhttpMode::from_name(&config.mode)?;
        Ok(Self {
            config,
            mode,
            xmux,
            pool: Arc::new(Mutex::new(Vec::new())),
            rr_cursor: AtomicUsize::new(0),
        })
    }

    async fn handshake_h2(
        stream: BoxStream,
    ) -> Result<(h2::client::SendRequest<Bytes>, Arc<AtomicBool>)> {
        let (sender, conn) = h2::client::Builder::new()
            .initial_window_size(1_048_576)
            .initial_connection_window_size(2_097_152)
            .handshake::<BoxStream, Bytes>(stream)
            .await
            .map_err(|e| anyhow!("XHTTP H2 client handshake failed: {e}"))?;
        let alive = Arc::new(AtomicBool::new(true));
        let alive_bg = Arc::clone(&alive);
        tokio::spawn(async move {
            let _ = conn.await;
            alive_bg.store(false, Ordering::Release);
        });
        Ok((sender, alive))
    }

    async fn acquire_or_insert_h2(
        &self,
        fresh_stream: BoxStream,
    ) -> Result<h2::client::SendRequest<Bytes>> {
        let max_conns = self.xmux.max_connections.sample() as usize;
        let sampled_max_reuse = self.xmux.c_max_reuse_times.sample() as usize;
        let effective_max_conns = if max_conns > 0 {
            max_conns
        } else if sampled_max_reuse > 1 {
            1
        } else {
            0
        };

        let mut guard = self.pool.lock().await;
        guard.retain(|c| {
            c.alive.load(Ordering::Acquire) && (c.max_reuse == 0 || c.used_times < c.max_reuse)
        });

        while effective_max_conns > 0 && !guard.is_empty() && guard.len() >= effective_max_conns {
            let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % guard.len();
            let candidate = guard[idx].sender.clone();
            match candidate.ready().await {
                Ok(ready_sender) => {
                    guard[idx].used_times += 1;
                    if guard[idx].max_reuse > 0 && guard[idx].used_times >= guard[idx].max_reuse {
                        guard.swap_remove(idx);
                    }
                    return Ok(ready_sender);
                }
                Err(_) => {
                    guard[idx].alive.store(false, Ordering::Release);
                    guard.swap_remove(idx);
                }
            }
        }

        let (sender, alive) = Self::handshake_h2(fresh_stream).await?;
        let should_pool =
            effective_max_conns > 0 && (max_conns > 0 && sampled_max_reuse == 0 || sampled_max_reuse > 1);
        if should_pool {
            guard.push(PooledH2Conn {
                sender: sender.clone(),
                alive,
                used_times: 1,
                max_reuse: sampled_max_reuse,
            });
        }
        Ok(sender)
    }

    /// Opens an XHTTP stream (`stream-one`, `stream-up`, or `packet-up`) over an H2 `SendRequest`.
    pub async fn open_over_h2(
        &self,
        sender: h2::client::SendRequest<Bytes>,
        target: &TargetAddr,
    ) -> Result<BoxStream> {
        let host = if !self.config.host.is_empty() {
            self.config.host.clone()
        } else {
            target.host.host_str()
        };
        let uplink_placement = UplinkDataPlacement::from_extra(&self.config.extra);
        let effective_mode = if uplink_placement != UplinkDataPlacement::Body {
            XhttpMode::PacketUp
        } else {
            match self.mode {
                XhttpMode::Auto => XhttpMode::PacketUp,
                other => other,
            }
        };

        match effective_mode {
            XhttpMode::StreamOne | XhttpMode::Auto => {
                let mut hdrs = HeaderMap::new();
                let uri_path = apply_xhttp_request_meta(
                    &self.config.path,
                    &host,
                    None,
                    None,
                    &self.config.extra,
                    &mut hdrs,
                );
                let method = if self.config.extra.uplink_http_method.is_empty() {
                    Method::POST
                } else {
                    Method::from_bytes(self.config.extra.uplink_http_method.as_bytes())
                        .unwrap_or(Method::POST)
                };

                let mut builder = Request::builder()
                    .method(method)
                    .uri(format!("https://{host}{uri_path}"));
                for (k, v) in hdrs.iter() {
                    builder = builder.header(k, v);
                }
                let req = builder.body(())?;

                let mut ready = sender.ready().await?;
                let (resp_fut, send_stream) = ready.send_request(req, false)?;
                Ok(Box::new(H2Stream::new_client_pending(
                    resp_fut,
                    send_stream,
                )))
            }

            XhttpMode::StreamUp => {
                let session_id = Uuid::new_v4().to_string();

                // 1. Open `GET` downlink
                let mut get_hdrs = HeaderMap::new();
                let get_uri = apply_xhttp_request_meta(
                    &self.config.path,
                    &host,
                    Some(&session_id),
                    None,
                    &self.config.extra,
                    &mut get_hdrs,
                );
                let mut get_builder = Request::builder()
                    .method(Method::GET)
                    .uri(format!("https://{host}{get_uri}"));
                for (k, v) in get_hdrs.iter() {
                    get_builder = get_builder.header(k, v);
                }
                let mut ready_get = sender.clone().ready().await?;
                let (get_resp_fut, _) = ready_get.send_request(get_builder.body(())?, true)?;

                // 2. Open streaming uplink request
                let mut post_hdrs = HeaderMap::new();
                let post_uri = apply_xhttp_request_meta(
                    &self.config.path,
                    &host,
                    Some(&session_id),
                    None,
                    &self.config.extra,
                    &mut post_hdrs,
                );
                let up_method = if self.config.extra.uplink_http_method.is_empty() {
                    Method::POST
                } else {
                    Method::from_bytes(self.config.extra.uplink_http_method.as_bytes())
                        .unwrap_or(Method::POST)
                };
                let mut post_builder = Request::builder()
                    .method(up_method)
                    .uri(format!("https://{host}{post_uri}"));
                for (k, v) in post_hdrs.iter() {
                    post_builder = post_builder.header(k, v);
                }
                let mut ready_post = sender.ready().await?;
                let (post_resp_fut, post_send_stream) =
                    ready_post.send_request(post_builder.body(())?, false)?;
                tokio::spawn(async move {
                    if let Ok(resp) = post_resp_fut.await {
                        let mut body = resp.into_body();
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                        }
                    }
                });

                Ok(Box::new(H2Stream::new_client_pending(
                    get_resp_fut,
                    post_send_stream,
                )))
            }

            XhttpMode::PacketUp => {
                let session_id = Uuid::new_v4().to_string();

                // 1. Open `GET` downlink
                let mut get_hdrs = HeaderMap::new();
                let get_uri = apply_xhttp_request_meta(
                    &self.config.path,
                    &host,
                    Some(&session_id),
                    None,
                    &self.config.extra,
                    &mut get_hdrs,
                );
                let mut get_builder = Request::builder()
                    .method(Method::GET)
                    .uri(format!("https://{host}{get_uri}"));
                for (k, v) in get_hdrs.iter() {
                    get_builder = get_builder.header(k, v);
                }
                let mut ready_get = sender.clone().ready().await?;
                let (get_resp_fut, get_send_guard) =
                    ready_get.send_request(get_builder.body(())?, true)?;
                let get_resp = get_resp_fut.await?;
                if !get_resp.status().is_success() {
                    bail!("XHTTP packet-up GET rejected with {}", get_resp.status());
                }

                // 2. Spawn sequential packet uploader (`seq = 0, 1, 2...`)
                let (pkt_tx, mut pkt_rx) = mpsc::channel::<Bytes>(64);
                let (done_tx, done_rx) = oneshot::channel::<()>();
                let cfg_clone = self.config.clone();
                let host_clone = host.clone();
                let post_sender = sender;

                tokio::spawn(async move {
                    let mut seq: u64 = 0;
                    let method = if cfg_clone.extra.uplink_http_method.is_empty() {
                        Method::POST
                    } else {
                        Method::from_bytes(cfg_clone.extra.uplink_http_method.as_bytes())
                            .unwrap_or(Method::POST)
                    };

                    while let Some(chunk) = pkt_rx.recv().await {
                        let is_eof = chunk.is_empty();
                        let mut hdrs = HeaderMap::new();
                        let uri_path = apply_xhttp_request_meta(
                            &cfg_clone.path,
                            &host_clone,
                            Some(&session_id),
                            Some(seq),
                            &cfg_clone.extra,
                            &mut hdrs,
                        );
                        seq += 1;

                        let placed_in_hdr = if !is_eof {
                            apply_xhttp_uplink_data_to_headers(&chunk, &cfg_clone.extra, &mut hdrs)
                        } else {
                            uplink_placement != UplinkDataPlacement::Body
                        };

                        let body_len = if placed_in_hdr { 0 } else { chunk.len() };
                        let mut builder = Request::builder()
                            .method(method.clone())
                            .uri(format!("https://{host_clone}{uri_path}"))
                            .header(http::header::CONTENT_LENGTH, body_len.to_string());
                        for (k, v) in hdrs.iter() {
                            builder = builder.header(k, v);
                        }
                        let Ok(req) = builder.body(()) else {
                            break;
                        };
                        let Ok(mut ready) = post_sender.clone().ready().await else {
                            break;
                        };
                        if is_eof || placed_in_hdr {
                            if let Ok((resp_fut, _)) = ready.send_request(req, true) {
                                tokio::spawn(async move {
                                    let _ = resp_fut.await;
                                });
                            }
                            if is_eof {
                                break;
                            }
                            continue;
                        }
                        let Ok((resp_fut, mut send_body)) = ready.send_request(req, false) else {
                            break;
                        };
                        if send_body.send_data(chunk, true).is_err() {
                            break;
                        }
                        tokio::spawn(async move {
                            let _ = resp_fut.await;
                        });
                    }
                    let _ = done_tx.send(());
                });

                let max_post = match uplink_placement {
                    UplinkDataPlacement::Body => self
                        .config
                        .extra
                        .sc_max_each_post_bytes
                        .map(|r| r.sample())
                        .unwrap_or(DEFAULT_MAX_EACH_POST_BYTES)
                        .max(1024) as usize,
                    UplinkDataPlacement::Header | UplinkDataPlacement::Cookie => self
                        .config
                        .extra
                        .sc_max_each_post_bytes
                        .map(|r| r.sample().max(1) as usize)
                        .unwrap_or(DEFAULT_MAX_EACH_POST_BYTES as usize),
                };

                let chunk_size_range = match uplink_placement {
                    UplinkDataPlacement::Body => None,
                    UplinkDataPlacement::Header => Some(
                        self.config
                            .extra
                            .uplink_chunk_size
                            .filter(|r| r.max > 0)
                            .unwrap_or_else(|| {
                                RangeParam::fixed(DEFAULT_HEADER_UPLINK_CHUNK_SIZE as u64)
                            }),
                    ),
                    UplinkDataPlacement::Cookie => Some(
                        self.config
                            .extra
                            .uplink_chunk_size
                            .filter(|r| r.max > 0)
                            .unwrap_or_else(|| {
                                RangeParam::fixed(DEFAULT_COOKIE_UPLINK_CHUNK_SIZE as u64)
                            }),
                    ),
                };

                Ok(Box::new(PacketUpClientStream::new(
                    get_resp.into_body(),
                    get_send_guard,
                    pkt_tx,
                    done_rx,
                    max_post,
                    chunk_size_range,
                )))
            }
        }
    }
}

impl OutboundTransportLayer for XhttpOutbound {
    fn name(&self) -> &'static str {
        "xhttp"
    }

    fn wrap_stream<'a>(
        &'a self,
        stream: BoxStream,
        target: &'a TargetAddr,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let sender = self.acquire_or_insert_h2(stream).await?;
            self.open_over_h2(sender, target).await
        })
    }
}

struct PacketUpClientStream {
    recv: h2::RecvStream,
    _get_send_guard: h2::SendStream<Bytes>,
    read_chunk: Bytes,
    poll_sender: PollSender<Bytes>,
    upload_done_rx: Option<oneshot::Receiver<()>>,
    max_each_post: usize,
    chunk_size_range: Option<RangeParam>,
    uplink_closed: bool,
    eof: bool,
}

impl PacketUpClientStream {
    fn new(
        recv: h2::RecvStream,
        get_send_guard: h2::SendStream<Bytes>,
        pkt_tx: mpsc::Sender<Bytes>,
        upload_done_rx: oneshot::Receiver<()>,
        max_each_post: usize,
        chunk_size_range: Option<RangeParam>,
    ) -> Self {
        Self {
            recv,
            _get_send_guard: get_send_guard,
            read_chunk: Bytes::new(),
            poll_sender: PollSender::new(pkt_tx),
            upload_done_rx: Some(upload_done_rx),
            max_each_post,
            chunk_size_range,
            uplink_closed: false,
            eof: false,
        }
    }
}

impl AsyncRead for PacketUpClientStream {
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
            if !this.read_chunk.is_empty() {
                let take = this.read_chunk.len().min(buf.remaining());
                buf.put_slice(&this.read_chunk[..take]);
                bytes::Buf::advance(&mut this.read_chunk, take);
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    if e.reason() == Some(h2::Reason::NO_ERROR) {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::other(format!("XHTTP downlink error: {e}"))));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if !chunk.is_empty() {
                        let _ = this.recv.flow_control().release_capacity(chunk.len());
                        this.read_chunk = chunk;
                    }
                }
            }
        }
    }
}

impl AsyncWrite for PacketUpClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.uplink_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XHTTP packet-up uplink already shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if std::task::ready!(this.poll_sender.poll_reserve(cx)).is_err() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XHTTP packet-up uploader closed",
            )));
        }

        let per_req_limit = match this.chunk_size_range {
            Some(r) => (r.sample().max(1) as usize).min(this.max_each_post),
            None => this.max_each_post,
        };
        let take = buf.len().min(per_req_limit);
        let payload = Bytes::copy_from_slice(&buf[..take]);
        this.poll_sender.send_item(payload).map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP packet-up uploader closed")
        })?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.uplink_closed {
            if std::task::ready!(this.poll_sender.poll_reserve(cx)).is_ok() {
                let _ = this.poll_sender.send_item(Bytes::new());
            }
            this.poll_sender.close();
            this.uplink_closed = true;
        }
        if let Some(rx) = this.upload_done_rx.as_mut() {
            match Pin::new(rx).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(_) => {
                    this.upload_done_rx = None;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::transport::xhttp::XhttpInbound;
    use crate::{InboundTransportLayer, XhttpExtra};

    #[tokio::test]
    async fn test_xhttp_packet_up_and_stream_one_over_h2_roundtrip() {
        for mode_str in ["stream-one", "packet-up"] {
            let (cli_io, srv_io) = tokio::io::duplex(128 * 1024);
            let cfg = XhttpConfig {
                host: "split.example.com".to_string(),
                path: "/api/v1/split".to_string(),
                mode: mode_str.to_string(),
                extra: XhttpExtra::default(),
                ..XhttpConfig::default()
            };

            let inbound = Arc::new(XhttpInbound::new(cfg.clone()));
            let outbound = XhttpOutbound::new(cfg, XmuxPoolConfig::default()).unwrap();

            let target = TargetAddr::new("split.example.com", 443);
            let meta_c = ConnectionMeta::new("127.0.0.1:22222".parse().unwrap(), "tcp");
            let meta_s = meta_c.clone();

            let in_clone = Arc::clone(&inbound);
            let srv_task = tokio::spawn(async move {
                let (mut s, _) = in_clone.upgrade(Box::new(srv_io), meta_s).await.unwrap();
                let mut rbuf = [0u8; 18];
                s.read_exact(&mut rbuf).await.unwrap();
                assert_eq!(&rbuf, b"xhttp-uplink-bytes");
                s.write_all(b"xhttp-downlink-sse").await.unwrap();
                s.flush().await.unwrap();
            });

            let mut cli_stream = outbound
                .wrap_stream(Box::new(cli_io), &target, &meta_c)
                .await
                .unwrap();
            cli_stream.write_all(b"xhttp-uplink-bytes").await.unwrap();
            cli_stream.flush().await.unwrap();

            let mut dbuf = [0u8; 18];
            cli_stream.read_exact(&mut dbuf).await.unwrap();
            assert_eq!(&dbuf, b"xhttp-downlink-sse");

            srv_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_xhttp_packet_up_poll_shutdown_signals_uplink_eof_and_pool_never_leaks() {
        let cfg = XhttpConfig {
            host: "eof-pool.example.com".to_string(),
            path: "/v1/pkt".to_string(),
            mode: "packet-up".to_string(),
            extra: XhttpExtra::default(),
            ..XhttpConfig::default()
        };

        let inbound = Arc::new(XhttpInbound::new(cfg.clone()));
        // Default XmuxPoolConfig has `max_connections = 0` and `c_max_reuse_times = 0`:
        // `outbound.pool` must NEVER accumulate entries across repeated `wrap_stream` calls!
        let outbound = XhttpOutbound::new(cfg, XmuxPoolConfig::default()).unwrap();
        let target = TargetAddr::new("eof-pool.example.com", 443);

        for i in 0..5u8 {
            let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
            let meta = ConnectionMeta::new("127.0.0.1:22333".parse().unwrap(), "tcp");
            let in_c = Arc::clone(&inbound);

            let srv_task = tokio::spawn(async move {
                let (mut s, _) = in_c.upgrade(Box::new(srv_io), meta).await.unwrap();
                // `read_to_end` must finish cleanly when client calls `shutdown().await`!
                let mut up = Vec::new();
                s.read_to_end(&mut up).await.unwrap();
                assert_eq!(up, format!("half-close-{i}").as_bytes());
                s.write_all(b"after-eof-reply").await.unwrap();
                s.shutdown().await.unwrap();
            });

            let meta_c = ConnectionMeta::new("127.0.0.1:22333".parse().unwrap(), "tcp");
            let mut cli = outbound
                .wrap_stream(Box::new(cli_io), &target, &meta_c)
                .await
                .unwrap();
            cli.write_all(format!("half-close-{i}").as_bytes())
                .await
                .unwrap();
            cli.shutdown().await.unwrap();

            let mut down = Vec::new();
            cli.read_to_end(&mut down).await.unwrap();
            assert_eq!(down, b"after-eof-reply");
            srv_task.await.unwrap();

            assert_eq!(
                outbound.pool.lock().await.len(),
                0,
                "single-use max_connections=0 must not leak H2 senders into pool"
            );
        }

        // Also test bounded pooling (`max_connections = 0`, `c_max_reuse_times = 3` -> capped at <= 1 entry, dead evicted!)
        let reuse_outbound = XhttpOutbound::new(
            XhttpConfig {
                host: "eof-pool.example.com".to_string(),
                path: "/v1/pkt".to_string(),
                mode: "stream-one".to_string(),
                ..XhttpConfig::default()
            },
            XmuxPoolConfig {
                max_concurrency: RangeParam::fixed(16),
                max_connections: RangeParam::fixed(0),
                c_max_reuse_times: RangeParam::fixed(3),
            },
        )
        .unwrap();

        let (c1, s1) = tokio::io::duplex(64 * 1024);
        let in_c1 = Arc::clone(&inbound);
        tokio::spawn(async move {
            if let Ok(mut rx) = in_c1
                .accept_multiplexed(
                    Box::new(s1),
                    ConnectionMeta::new("127.0.0.1:22334".parse().unwrap(), "tcp"),
                )
                .await
            {
                let _ = rx.recv().await;
            }
        });
        let meta_c = ConnectionMeta::new("127.0.0.1:22334".parse().unwrap(), "tcp");
        let _s_first = reuse_outbound
            .wrap_stream(Box::new(c1), &target, &meta_c)
            .await
            .unwrap();
        assert_eq!(reuse_outbound.pool.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn test_xhttp_outbound_stream_one_and_stream_up_lazy_response_headers_no_deadlock() {
        use std::time::Duration;
        use http::{Response, StatusCode};
        use tokio::sync::Notify;

        // 1. `stream-one` against a server that delays `200 OK` headers until AFTER reading first uplink bytes!
        {
            let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
            let srv_task = tokio::spawn(async move {
                let mut h2_srv = h2::server::handshake(srv_io).await.unwrap();
                while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                    tokio::spawn(async move {
                        let mut body = req.into_body();
                        let first = body.data().await.unwrap().unwrap();
                        assert_eq!(first.as_ref(), b"first-pkt-unlock");
                        let _ = body.flow_control().release_capacity(first.len());

                        // Only NOW send `200 OK` headers + response data!
                        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        send.send_data(Bytes::from_static(b"lazy-200-one"), true)
                            .unwrap();
                    });
                }
            });

            let outbound = XhttpOutbound::new(
                XhttpConfig {
                    host: "lazy.example.com".to_string(),
                    path: "/v1/lazy".to_string(),
                    mode: "stream-one".to_string(),
                    ..XhttpConfig::default()
                },
                XmuxPoolConfig::default(),
            )
            .unwrap();
            let target = TargetAddr::new("lazy.example.com", 443);
            let meta = ConnectionMeta::new("127.0.0.1:22400".parse().unwrap(), "tcp");

            let mut cli = tokio::time::timeout(
                Duration::from_secs(2),
                outbound.wrap_stream(Box::new(cli_io), &target, &meta),
            )
            .await
            .expect("stream-one wrap_stream must return immediately without awaiting 200 OK")
            .unwrap();

            cli.write_all(b"first-pkt-unlock").await.unwrap();
            cli.flush().await.unwrap();
            let mut reply = Vec::new();
            cli.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"lazy-200-one");
            drop(cli);
            drop(outbound);
            srv_task.await.unwrap();
        }

        // 2. `stream-up` against a server that holds `GET` `200 OK` headers until `POST` delivers first uplink bytes!
        {
            let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
            let unlocked = Arc::new(Notify::new());
            let unlocked_srv = Arc::clone(&unlocked);
            let srv_task = tokio::spawn(async move {
                let mut h2_srv = h2::server::handshake(srv_io).await.unwrap();
                while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                    let unlocked_c = Arc::clone(&unlocked_srv);
                    if req.method() == Method::GET {
                        tokio::spawn(async move {
                            unlocked_c.notified().await;
                            let mut send_get = respond
                                .send_response(
                                    Response::builder().status(StatusCode::OK).body(()).unwrap(),
                                    false,
                                )
                                .unwrap();
                            send_get
                                .send_data(Bytes::from_static(b"lazy-200-up"), true)
                                .unwrap();
                        });
                    } else {
                        tokio::spawn(async move {
                            let mut body = req.into_body();
                            let first = body.data().await.unwrap().unwrap();
                            assert_eq!(first.as_ref(), b"stream-up-unlock");
                            let _ = body.flow_control().release_capacity(first.len());
                            let _ = respond.send_response(
                                Response::builder().status(StatusCode::OK).body(()).unwrap(),
                                true,
                            );
                            unlocked_c.notify_waiters();
                        });
                    }
                }
            });

            let outbound = XhttpOutbound::new(
                XhttpConfig {
                    host: "lazy.example.com".to_string(),
                    path: "/v1/lazy-up".to_string(),
                    mode: "stream-up".to_string(),
                    ..XhttpConfig::default()
                },
                XmuxPoolConfig::default(),
            )
            .unwrap();
            let target = TargetAddr::new("lazy.example.com", 443);
            let meta = ConnectionMeta::new("127.0.0.1:22401".parse().unwrap(), "tcp");

            let mut cli = tokio::time::timeout(
                Duration::from_secs(2),
                outbound.wrap_stream(Box::new(cli_io), &target, &meta),
            )
            .await
            .expect("stream-up wrap_stream must return immediately without awaiting GET 200 OK")
            .unwrap();

            cli.write_all(b"stream-up-unlock").await.unwrap();
            cli.flush().await.unwrap();
            let mut reply = Vec::new();
            cli.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"lazy-200-up");
            drop(cli);
            drop(outbound);
            srv_task.await.unwrap();
        }
    }
}
