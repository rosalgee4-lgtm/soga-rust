use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::buffer::PooledBuf;
use crate::mux::uot::{
    encode_uot_addr, encoded_uot_addr_len, read_uot_addr, try_parse_uot_frame,
};
use crate::protocol::anytls::padding::PaddingScheme;
use crate::protocol::socks::addr::{encode_addr, encoded_addr_len, read_addr};
use crate::{
    AsyncDatagram, BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, InboundOutcome, TargetAddr,
};

pub const ANYTLS_CLIENT_VERSION: &str = "sing-anytls/0.0.11";

/// AnyTLS 7-byte multiplexed frame header size (`[cmd: u8][stream_id: u32 BE][len: u16 BE]`).
pub const FRAME_HEADER_LEN: usize = 7;

/// Maximum concurrent streams per AnyTLS session (`docs/05-proxy-protocols-and-transports.md` §3.7).
pub const MAX_SESSION_STREAMS: usize = 128;

/// Maximum payload per `CMD_PSH` frame.
pub const MAX_PSH_PAYLOAD_LEN: usize = 32 * 1024;

/// Default idle timeout before closing a pooled client session with zero active streams.
pub const DEFAULT_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

const ANYTLS_UOT_READ_BUF_CAP: usize = 16 * 1024;

pub const CMD_WASTE: u8 = 0x00;
pub const CMD_SYN: u8 = 0x01;
pub const CMD_PSH: u8 = 0x02;
pub const CMD_FIN: u8 = 0x03;
pub const CMD_SETTINGS: u8 = 0x04;
pub const CMD_ALERT: u8 = 0x05;
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 0x06;
pub const CMD_SYNACK: u8 = 0x07;
pub const CMD_HEART_REQUEST: u8 = 0x08;
pub const CMD_HEART_RESPONSE: u8 = 0x09;
pub const CMD_SERVER_SETTINGS: u8 = 0x0A;

/// Sing-box UDP-over-TCP v1 magic domain.
pub const UOT_V1_MAGIC_DOMAIN: &str = "sp.udp-over-tcp.arpa";
/// Sing-box UDP-over-TCP v2 magic domain.
pub const UOT_V2_MAGIC_DOMAIN: &str = "sp.v2.udp-over-tcp.arpa";

/// Appends a single 7-byte AnyTLS frame header + payload into `out`.
pub fn encode_frame(out: &mut BytesMut, cmd: u8, stream_id: u32, payload: &[u8]) {
    assert!(payload.len() <= u16::MAX as usize, "frame fits in u16");
    out.reserve(FRAME_HEADER_LEN + payload.len());
    out.put_u8(cmd);
    out.put_u32(stream_id);
    out.put_u16(payload.len() as u16);
    if !payload.is_empty() {
        out.put_slice(payload);
    }
}

/// Parses `key=value` newline-separated settings frames (`CMD_SETTINGS` / `CMD_SERVER_SETTINGS`).
pub fn parse_settings(raw: &[u8]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(text) = std::str::from_utf8(raw) else {
        return map;
    };
    for line in text.split('\n') {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

/// Serializes settings key-value pairs into `k=v\n...` without trailing newline.
pub fn encode_settings(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out.into_bytes()
}

enum OutgoingCmd {
    Frame {
        cmd: u8,
        stream_id: u32,
        payload: Bytes,
    },
    Batch(BytesMut),
    Shutdown,
}

struct StreamSlot {
    data_tx: mpsc::Sender<Bytes>,
    peer_closed: Arc<AtomicBool>,
    synack_tx: Option<oneshot::Sender<Result<(), String>>>,
}

struct SharedSessionState {
    streams: Mutex<HashMap<u32, StreamSlot>>,
    active_count: AtomicUsize,
    idle_notify: Notify,
    peer_version: AtomicU8,
    closed: AtomicBool,
    padding: ArcSwap<PaddingScheme>,
}

impl SharedSessionState {
    fn new(padding: Arc<PaddingScheme>) -> Self {
        Self {
            streams: Mutex::new(HashMap::new()),
            active_count: AtomicUsize::new(0),
            idle_notify: Notify::new(),
            peer_version: AtomicU8::new(1),
            closed: AtomicBool::new(false),
            padding: ArcSwap::from(padding),
        }
    }

    fn remove_stream(&self, stream_id: u32) -> Option<StreamSlot> {
        let removed = self.streams.lock().remove(&stream_id);
        if removed.is_some() {
            let prev = self.active_count.fetch_sub(1, Ordering::AcqRel);
            if prev == 1 {
                self.idle_notify.notify_one();
            }
        }
        removed
    }

    fn remove_stream_from_peer(&self, stream_id: u32) {
        if let Some(slot) = self.remove_stream(stream_id) {
            slot.peer_closed.store(true, Ordering::Release);
        }
    }

    fn close_all(&self) {
        let drained: HashMap<u32, StreamSlot> = {
            let mut guard = self.streams.lock();
            self.closed.store(true, Ordering::Release);
            self.active_count.store(0, Ordering::Release);
            std::mem::take(&mut *guard)
        };
        for (_, slot) in drained {
            slot.peer_closed.store(true, Ordering::Release);
        }
        self.idle_notify.notify_one();
    }

    fn try_close_if_idle(&self) -> bool {
        let guard = self.streams.lock();
        if guard.is_empty() {
            self.closed.store(true, Ordering::Release);
            self.active_count.store(0, Ordering::Release);
            true
        } else {
            false
        }
    }
}

/// Multiplexed AnyTLS logical stream implementing [`AsyncRead`] and [`AsyncWrite`].
pub struct AnyTlsStream {
    stream_id: u32,
    rx: mpsc::Receiver<Bytes>,
    read_buf: Bytes,
    tx: Arc<mpsc::UnboundedSender<OutgoingCmd>>,
    state: Arc<SharedSessionState>,
    peer_closed: Arc<AtomicBool>,
    fin_sent: bool,
}

impl AnyTlsStream {
    fn new(
        stream_id: u32,
        rx: mpsc::Receiver<Bytes>,
        tx: Arc<mpsc::UnboundedSender<OutgoingCmd>>,
        state: Arc<SharedSessionState>,
        peer_closed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            stream_id,
            rx,
            read_buf: Bytes::new(),
            tx,
            state,
            peer_closed,
            fin_sent: false,
        }
    }

    #[inline]
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    fn send_fin_once(&mut self) {
        if !self.fin_sent {
            self.fin_sent = true;
            // Per AnyTLS specification, `CMD_FIN` fully closes the stream in both directions:
            // immediately release the stream slot and drop `data_tx` so the read half cleanly ends.
            let removed = self.state.remove_stream(self.stream_id);
            drop(removed);
            if !self.peer_closed.load(Ordering::Acquire) {
                let _ = self.tx.send(OutgoingCmd::Frame {
                    cmd: CMD_FIN,
                    stream_id: self.stream_id,
                    payload: Bytes::new(),
                });
            }
        }
    }
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        self.send_fin_once();
        self.state.remove_stream(self.stream_id);
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let to_copy = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf[..to_copy]);
                self.read_buf.advance(to_copy);
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.read_buf = chunk;
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.fin_sent
            || self.peer_closed.load(Ordering::Acquire)
            || self.state.closed.load(Ordering::Acquire)
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls stream closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(MAX_PSH_PAYLOAD_LEN);
        let payload = Bytes::copy_from_slice(&buf[..chunk_len]);
        self.tx
            .send(OutgoingCmd::Frame {
                cmd: CMD_PSH,
                stream_id: self.stream_id,
                payload,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "anytls writer closed"))?;
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.peer_closed.load(Ordering::Acquire) || self.state.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls stream closed",
            )));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send_fin_once();
        Poll::Ready(Ok(()))
    }
}

struct AnyTlsUotReaderState {
    rd: tokio::io::ReadHalf<BoxStream>,
    rbuf: BytesMut,
}

/// Sing-box UDP-over-TCP (`sp.udp-over-tcp.arpa` v1 & `sp.v2.udp-over-tcp.arpa` v2) datagram wrapper
/// over an [`AnyTlsStream`].
pub struct AnyTlsUotDatagram {
    reader: AsyncMutex<AnyTlsUotReaderState>,
    write_half: AsyncMutex<tokio::io::WriteHalf<BoxStream>>,
    connected_target: Option<TargetAddr>,
}

pub type SplitUotDatagram = AnyTlsUotDatagram;

impl AnyTlsUotDatagram {
    /// Creates a UoT v1 or v2 datagram adapter over `stream`.
    /// If `connected_target` is `Some(addr)`, uses UoT v2 connect-mode framing (`[len: u16 BE][payload]`);
    /// otherwise uses per-packet Sing `AddrParser` multi-target framing (`[UotAddr][len: u16 BE][payload]`).
    pub fn new(stream: BoxStream, connected_target: Option<TargetAddr>) -> Self {
        let (rh, wh) = tokio::io::split(stream);
        Self {
            reader: AsyncMutex::new(AnyTlsUotReaderState {
                rd: rh,
                rbuf: BytesMut::with_capacity(ANYTLS_UOT_READ_BUF_CAP),
            }),
            write_half: AsyncMutex::new(wh),
            connected_target,
        }
    }
}

impl AsyncDatagram for AnyTlsUotDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if payload.len() > u16::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "udp packet too long",
                ));
            }
            let mut frame = if self.connected_target.is_some() {
                let mut b = BytesMut::with_capacity(2 + payload.len());
                b.put_u16(payload.len() as u16);
                b.put_slice(payload);
                b
            } else {
                let addr_len = encoded_uot_addr_len(target)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                let mut b = BytesMut::with_capacity(addr_len + 2 + payload.len());
                encode_uot_addr(target, &mut b)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                b.put_u16(payload.len() as u16);
                b.put_slice(payload);
                b
            };
            let mut wh = self.write_half.lock().await;
            wh.write_all(&frame).await?;
            wh.flush().await?;
            frame.clear();
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let mut state = self.reader.lock().await;
            let AnyTlsUotReaderState { rd, rbuf } = &mut *state;
            loop {
                if let Some((target, payload_off, total_len)) =
                    try_parse_uot_frame(rbuf, self.connected_target.as_ref())?
                {
                    let mut frame = rbuf.split_to(total_len);
                    frame.advance(payload_off);
                    return Ok((frame.freeze(), target));
                }
                rbuf.reserve(4096);
                let n = rd.read_buf(rbuf).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "anytls uot stream closed by peer",
                    ));
                }
            }
        })
    }
}

async fn run_session_writer<W>(
    mut writer: W,
    mut rx: mpsc::UnboundedReceiver<OutgoingCmd>,
    state: Arc<SharedSessionState>,
    apply_padding_from_pkt1: bool,
    cancel: CancellationToken,
    idle_timeout: Option<Duration>,
) where
    W: AsyncWrite + Unpin,
{
    let mut pkt_counter: u32 = if apply_padding_from_pkt1 { 1 } else { u32::MAX };

    loop {
        let first = loop {
            let idle_notified = state.idle_notify.notified();
            tokio::pin!(idle_notified);
            idle_notified.as_mut().enable();

            let is_idle_now =
                idle_timeout.is_some() && state.active_count.load(Ordering::Acquire) == 0;
            let idle_sleep = async {
                match (idle_timeout, is_idle_now) {
                    (Some(dur), true) => tokio::time::sleep(dur).await,
                    _ => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                _ = cancel.cancelled() => {
                    state.close_all();
                    cancel.cancel();
                    let _ = writer.shutdown().await;
                    return;
                }
                maybe_cmd = rx.recv() => match maybe_cmd {
                    Some(cmd) => break cmd,
                    None => {
                        state.close_all();
                        cancel.cancel();
                        let _ = writer.shutdown().await;
                        return;
                    }
                },
                _ = idle_notified, if !is_idle_now => {
                    continue;
                }
                _ = idle_sleep => {
                    if rx.is_empty() && state.try_close_if_idle() {
                        state.close_all();
                        cancel.cancel();
                        let _ = writer.shutdown().await;
                        return;
                    }
                }
            }
        };

        let mut batch = BytesMut::with_capacity(2048);
        let mut should_shutdown = false;

        match first {
            OutgoingCmd::Frame {
                cmd,
                stream_id,
                payload,
            } => encode_frame(&mut batch, cmd, stream_id, &payload),
            OutgoingCmd::Batch(b) => batch.extend_from_slice(&b),
            OutgoingCmd::Shutdown => should_shutdown = true,
        }

        // Opportunistically coalesce immediately ready frames into the same TLS record batch
        while !should_shutdown && batch.len() < 32 * 1024 {
            match rx.try_recv() {
                Ok(OutgoingCmd::Frame {
                    cmd,
                    stream_id,
                    payload,
                }) => encode_frame(&mut batch, cmd, stream_id, &payload),
                Ok(OutgoingCmd::Batch(b)) => batch.extend_from_slice(&b),
                Ok(OutgoingCmd::Shutdown) => {
                    should_shutdown = true;
                    break;
                }
                Err(_) => break,
            }
        }

        if !batch.is_empty() {
            let scheme = state.padding.load_full();
            if pkt_counter < scheme.stop() {
                let idx = pkt_counter;
                pkt_counter = pkt_counter.saturating_add(1);
                for record in scheme.shape_write_batch(idx, batch) {
                    let write_res = tokio::select! {
                        _ = cancel.cancelled() => {
                            state.close_all();
                            cancel.cancel();
                            let _ = writer.shutdown().await;
                            return;
                        }
                        res = writer.write_all(&record) => res,
                    };
                    if write_res.is_err() {
                        state.close_all();
                        cancel.cancel();
                        return;
                    }
                }
            } else {
                let write_res = tokio::select! {
                    _ = cancel.cancelled() => {
                        state.close_all();
                        cancel.cancel();
                        let _ = writer.shutdown().await;
                        return;
                    }
                    res = writer.write_all(&batch) => res,
                };
                if write_res.is_err() {
                    state.close_all();
                    cancel.cancel();
                    return;
                }
            }
            let flush_res = tokio::select! {
                _ = cancel.cancelled() => {
                    state.close_all();
                    cancel.cancel();
                    let _ = writer.shutdown().await;
                    return;
                }
                res = writer.flush() => res,
            };
            if flush_res.is_err() {
                state.close_all();
                cancel.cancel();
                return;
            }
        }

        if should_shutdown {
            let _ = writer.shutdown().await;
            state.close_all();
            cancel.cancel();
            return;
        }
    }
}

/// Ensures at least `needed` bytes are buffered in `buf` by reading directly into uninitialized
/// spare capacity, eliminating per-frame `vec![0u8; data_len]` heap allocations.
async fn fill_session_buf<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    needed: usize,
) -> io::Result<()> {
    while buf.len() < needed {
        buf.reserve((needed - buf.len()).max(16 * 1024));
        let n = reader.read_buf(buf).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "anytls session early eof",
            ));
        }
    }
    Ok(())
}

/// Spawns a server-side `sing-anytls/0.0.11` multiplexed session loop,
/// emitting newly opened streams and UoT datagram sessions into `sessions_tx`.
pub fn spawn_server_session(
    conn: BoxStream,
    base_meta: ConnectionMeta,
    padding: Arc<PaddingScheme>,
    sessions_tx: mpsc::Sender<InboundOutcome>,
) {
    spawn_server_session_with_cancel(conn, base_meta, padding, sessions_tx, None);
}

/// Spawns a server-side `sing-anytls/0.0.11` multiplexed session loop bound to
/// an optional per-user [`CancellationToken`] so user deletion or credential rotation immediately
/// tears down the outer TLS connection and all multiplexed streams.
pub fn spawn_server_session_with_cancel(
    conn: BoxStream,
    base_meta: ConnectionMeta,
    padding: Arc<PaddingScheme>,
    sessions_tx: mpsc::Sender<InboundOutcome>,
    user_cancel: Option<CancellationToken>,
) {
    let session_cancel = match user_cancel {
        Some(tok) => tok.child_token(),
        None => CancellationToken::new(),
    };
    let state = Arc::new(SharedSessionState::new(padding));
    let (raw_out_tx, out_rx) = mpsc::unbounded_channel::<OutgoingCmd>();
    let out_tx = Arc::new(raw_out_tx);
    let (mut reader, writer) = tokio::io::split(conn);

    let state_writer = Arc::clone(&state);
    let cancel_writer = session_cancel.clone();
    tokio::spawn(async move {
        // Server writes response frames unpadded; padding shaping applies only to client->server packets 1..stop.
        run_session_writer(writer, out_rx, state_writer, false, cancel_writer, None).await;
    });

    tokio::spawn(async move {
        let mut settings_seen = false;
        let mut rbuf = PooledBuf::acquire(32 * 1024);

        loop {
            if state.closed.load(Ordering::Acquire) || session_cancel.is_cancelled() {
                break;
            }
            let hdr_res = tokio::select! {
                _ = session_cancel.cancelled() => break,
                res = fill_session_buf(&mut reader, &mut rbuf, FRAME_HEADER_LEN) => res,
            };
            if hdr_res.is_err() {
                break;
            }
            let cmd = rbuf[0];
            let stream_id = u32::from_be_bytes([rbuf[1], rbuf[2], rbuf[3], rbuf[4]]);
            let data_len = u16::from_be_bytes([rbuf[5], rbuf[6]]) as usize;
            let body_res = tokio::select! {
                _ = session_cancel.cancelled() => break,
                res = fill_session_buf(&mut reader, &mut rbuf, FRAME_HEADER_LEN + data_len) => res,
            };
            if body_res.is_err() {
                break;
            }
            rbuf.advance(FRAME_HEADER_LEN);

            match cmd {
                CMD_WASTE => {
                    if data_len > 0 {
                        rbuf.advance(data_len);
                    }
                }
                CMD_SETTINGS => {
                    let frame_bytes = if data_len > 0 {
                        rbuf.split_to(data_len).freeze()
                    } else {
                        Bytes::new()
                    };
                    let settings = parse_settings(&frame_bytes);
                    let scheme = state.padding.load_full();
                    if settings.get("padding-md5").map(String::as_str) != Some(scheme.md5_hex()) {
                        let _ = out_tx.send(OutgoingCmd::Frame {
                            cmd: CMD_UPDATE_PADDING_SCHEME,
                            stream_id: 0,
                            payload: Bytes::copy_from_slice(scheme.raw_bytes()),
                        });
                    }
                    if let Some(v_str) = settings.get("v")
                        && let Ok(v) = v_str.parse::<u8>()
                        && v >= 2
                    {
                        state.peer_version.store(v, Ordering::Release);
                        let resp = encode_settings(&[("v", "2")]);
                        let _ = out_tx.send(OutgoingCmd::Frame {
                            cmd: CMD_SERVER_SETTINGS,
                            stream_id: 0,
                            payload: Bytes::from(resp),
                        });
                    }
                    settings_seen = true;
                }
                CMD_SYN => {
                    if data_len > 0 {
                        rbuf.advance(data_len);
                    }
                    // Per sing-anytls read.go: SYN has no payload; require client settings first!
                    if !settings_seen {
                        let _ = out_tx.send(OutgoingCmd::Frame {
                            cmd: CMD_ALERT,
                            stream_id: 0,
                            payload: Bytes::from_static(b"client did not send its settings"),
                        });
                        let _ = out_tx.send(OutgoingCmd::Shutdown);
                        break;
                    }

                    if state.active_count.load(Ordering::Acquire) >= MAX_SESSION_STREAMS {
                        if state.peer_version.load(Ordering::Acquire) >= 2 {
                            let _ = out_tx.send(OutgoingCmd::Frame {
                                cmd: CMD_SYNACK,
                                stream_id,
                                payload: Bytes::from_static(b"too many concurrent streams"),
                            });
                        }
                        let _ = out_tx.send(OutgoingCmd::Frame {
                            cmd: CMD_FIN,
                            stream_id,
                            payload: Bytes::new(),
                        });
                        continue;
                    }

                    let (data_tx, data_rx) = mpsc::channel::<Bytes>(256);
                    let peer_closed = Arc::new(AtomicBool::new(false));
                    let inserted = {
                        let mut guard = state.streams.lock();
                        if state.closed.load(Ordering::Acquire) || guard.contains_key(&stream_id) {
                            false
                        } else {
                            guard.insert(
                                stream_id,
                                StreamSlot {
                                    data_tx,
                                    peer_closed: Arc::clone(&peer_closed),
                                    synack_tx: None,
                                },
                            );
                            state.active_count.fetch_add(1, Ordering::AcqRel);
                            true
                        }
                    };

                    if inserted {
                        if state.peer_version.load(Ordering::Acquire) >= 2 {
                            let _ = out_tx.send(OutgoingCmd::Frame {
                                cmd: CMD_SYNACK,
                                stream_id,
                                payload: Bytes::new(),
                            });
                        }

                        let mut sub_stream = AnyTlsStream::new(
                            stream_id,
                            data_rx,
                            Arc::clone(&out_tx),
                            Arc::clone(&state),
                            peer_closed,
                        );
                        let mut stream_meta = base_meta.clone();
                        let sessions_tx_clone = sessions_tx.clone();
                        let cancel_sub = session_cancel.clone();

                        // Spawn target address parse on sub-stream so head-of-line blocking never stalls other streams
                        tokio::spawn(async move {
                            let target_res = tokio::select! {
                                _ = cancel_sub.cancelled() => return,
                                res = read_addr(&mut sub_stream) => res,
                            };
                            let Ok(target) = target_res else {
                                return;
                            };
                            let outcome = match target.host.as_domain() {
                                Some(d) if d.eq_ignore_ascii_case(UOT_V1_MAGIC_DOMAIN) => {
                                    stream_meta.network = "udp";
                                    stream_meta.target = None;
                                    let dgram = SplitUotDatagram::new(Box::new(sub_stream), None);
                                    InboundOutcome::Datagram {
                                        datagram: Box::new(dgram) as BoxDatagram,
                                        meta: stream_meta,
                                    }
                                }
                                Some(d) if d.eq_ignore_ascii_case(UOT_V2_MAGIC_DOMAIN) => {
                                    let is_connect_res = tokio::select! {
                                        _ = cancel_sub.cancelled() => return,
                                        res = sub_stream.read_u8() => res,
                                    };
                                    let Ok(is_connect) = is_connect_res else {
                                        return;
                                    };
                                    // UoT v2 request destination uses Sing `AddrParser` (`0x00`/`0x01`/`0x02`)
                                    let uot_dest_res = tokio::select! {
                                        _ = cancel_sub.cancelled() => return,
                                        res = read_uot_addr(&mut sub_stream) => res,
                                    };
                                    let Ok(uot_dest) = uot_dest_res else {
                                        return;
                                    };
                                    stream_meta.network = "udp";
                                    let connected = if is_connect != 0 {
                                        stream_meta.target = Some(uot_dest.clone());
                                        Some(uot_dest)
                                    } else {
                                        stream_meta.target = None;
                                        None
                                    };
                                    let dgram =
                                        SplitUotDatagram::new(Box::new(sub_stream), connected);
                                    InboundOutcome::Datagram {
                                        datagram: Box::new(dgram) as BoxDatagram,
                                        meta: stream_meta,
                                    }
                                }
                                _ => {
                                    stream_meta.network = "tcp";
                                    stream_meta.target = Some(target);
                                    InboundOutcome::Stream {
                                        stream: Box::new(sub_stream),
                                        meta: stream_meta,
                                    }
                                }
                            };
                            tokio::select! {
                                _ = cancel_sub.cancelled() => {}
                                _ = sessions_tx_clone.send(outcome) => {}
                            }
                        });
                    }
                }
                CMD_PSH => {
                    if data_len == 0 {
                        continue;
                    }
                    let payload = rbuf.split_to(data_len).freeze();
                    let tx_opt = state
                        .streams
                        .lock()
                        .get(&stream_id)
                        .map(|s| s.data_tx.clone());
                    if let Some(tx) = tx_opt {
                        tokio::select! {
                            _ = session_cancel.cancelled() => break,
                            _ = tx.send(payload) => {}
                        }
                    }
                }
                CMD_FIN => {
                    if data_len > 0 {
                        rbuf.advance(data_len);
                    }
                    state.remove_stream_from_peer(stream_id);
                }
                CMD_HEART_REQUEST => {
                    if data_len > 0 {
                        rbuf.advance(data_len);
                    }
                    let _ = out_tx.send(OutgoingCmd::Frame {
                        cmd: CMD_HEART_RESPONSE,
                        stream_id,
                        payload: Bytes::new(),
                    });
                }
                CMD_HEART_RESPONSE | CMD_SYNACK | CMD_SERVER_SETTINGS => {
                    if data_len > 0 {
                        rbuf.advance(data_len);
                    }
                }
                CMD_ALERT => {
                    if data_len > 0 {
                        rbuf.advance(data_len);
                    }
                    break;
                }
                _ => {
                    // Unknown command
                    break;
                }
            }
        }

        state.close_all();
        session_cancel.cancel();
        let _ = out_tx.send(OutgoingCmd::Shutdown);
    });
}

/// Client-side multiplexed `sing-anytls/0.0.11` session handle supporting up to 128 concurrent streams.
pub struct AnyTlsClientSession {
    next_stream_id: AtomicU32,
    out_tx: Arc<mpsc::UnboundedSender<OutgoingCmd>>,
    state: Arc<SharedSessionState>,
    cancel: CancellationToken,
}

impl AnyTlsClientSession {
    /// Authenticates and initializes a new `AnyTlsClientSession` on top of an established transport `conn`,
    /// writing the 32-byte `SHA256(password)`, initial `padding_0`, and `CMD_SETTINGS` preface.
    pub async fn connect(
        conn: BoxStream,
        auth_hash: [u8; 32],
        padding: Arc<PaddingScheme>,
    ) -> Result<Arc<Self>> {
        Self::connect_with_idle_timeout(conn, auth_hash, padding, Some(DEFAULT_SESSION_IDLE_TIMEOUT))
            .await
    }

    /// Connects a client session with an explicit idle timeout when `active_streams() == 0`.
    pub async fn connect_with_idle_timeout(
        mut conn: BoxStream,
        auth_hash: [u8; 32],
        padding: Arc<PaddingScheme>,
        idle_timeout: Option<Duration>,
    ) -> Result<Arc<Self>> {
        let pad0_len = padding.sample_initial_padding_len() as usize;
        let settings_bytes = encode_settings(&[
            ("v", "2"),
            ("client", ANYTLS_CLIENT_VERSION),
            ("padding-md5", padding.md5_hex()),
        ]);

        // Coalesce [auth_hash(32B) || pad0_len(2B) || pad0 || CMD_SETTINGS] into packet 0 / 1!
        let mut init_buf =
            BytesMut::with_capacity(32 + 2 + pad0_len + FRAME_HEADER_LEN + settings_bytes.len());
        init_buf.put_slice(&auth_hash);
        init_buf.put_u16(pad0_len as u16);
        if pad0_len > 0 {
            init_buf.put_bytes(0, pad0_len);
        }
        encode_frame(&mut init_buf, CMD_SETTINGS, 0, &settings_bytes);

        conn.write_all(&init_buf).await?;
        conn.flush().await?;

        let state = Arc::new(SharedSessionState::new(padding));
        let (raw_out_tx, out_rx) = mpsc::unbounded_channel::<OutgoingCmd>();
        let out_tx = Arc::new(raw_out_tx);
        let (mut reader, writer) = tokio::io::split(conn);

        let client_cancel = CancellationToken::new();
        let state_writer = Arc::clone(&state);
        let cancel_writer = client_cancel.clone();
        tokio::spawn(async move {
            run_session_writer(
                writer,
                out_rx,
                state_writer,
                true,
                cancel_writer,
                idle_timeout,
            )
            .await;
        });

        // Hold only a `Weak` sender in the reader task so unpooled overflow sessions automatically
        // drop `UnboundedSender` -> drain writer -> cancel reader & shut down TLS once active streams reach 0!
        let state_reader = Arc::clone(&state);
        let out_tx_weak: Weak<mpsc::UnboundedSender<OutgoingCmd>> = Arc::downgrade(&out_tx);
        let cancel_reader = client_cancel.clone();
        tokio::spawn(async move {
            let mut rbuf = PooledBuf::acquire(32 * 1024);
            loop {
                if state_reader.closed.load(Ordering::Acquire) || cancel_reader.is_cancelled() {
                    break;
                }
                let hdr_res = tokio::select! {
                    _ = cancel_reader.cancelled() => break,
                    res = fill_session_buf(&mut reader, &mut rbuf, FRAME_HEADER_LEN) => res,
                };
                if hdr_res.is_err() {
                    break;
                }
                let cmd = rbuf[0];
                let stream_id = u32::from_be_bytes([rbuf[1], rbuf[2], rbuf[3], rbuf[4]]);
                let data_len = u16::from_be_bytes([rbuf[5], rbuf[6]]) as usize;
                let body_res = tokio::select! {
                    _ = cancel_reader.cancelled() => break,
                    res = fill_session_buf(&mut reader, &mut rbuf, FRAME_HEADER_LEN + data_len) => res,
                };
                if body_res.is_err() {
                    break;
                }
                rbuf.advance(FRAME_HEADER_LEN);

                match cmd {
                    CMD_WASTE => {
                        if data_len > 0 {
                            rbuf.advance(data_len);
                        }
                    }
                    CMD_PSH => {
                        if data_len == 0 {
                            continue;
                        }
                        let payload = rbuf.split_to(data_len).freeze();
                        let tx_opt = state_reader
                            .streams
                            .lock()
                            .get(&stream_id)
                            .map(|s| s.data_tx.clone());
                        if let Some(tx) = tx_opt {
                            tokio::select! {
                                _ = cancel_reader.cancelled() => break,
                                _ = tx.send(payload) => {}
                            }
                        }
                    }
                    CMD_FIN => {
                        if data_len > 0 {
                            rbuf.advance(data_len);
                        }
                        state_reader.remove_stream_from_peer(stream_id);
                    }
                    CMD_SYNACK => {
                        let msg = if data_len > 0 {
                            rbuf.split_to(data_len).freeze()
                        } else {
                            Bytes::new()
                        };
                        let ack_tx = state_reader
                            .streams
                            .lock()
                            .get_mut(&stream_id)
                            .and_then(|s| s.synack_tx.take());
                        if let Some(tx) = ack_tx {
                            if msg.is_empty() {
                                let _ = tx.send(Ok(()));
                            } else {
                                state_reader.remove_stream_from_peer(stream_id);
                                let err_str = String::from_utf8_lossy(&msg).into_owned();
                                let _ = tx.send(Err(err_str));
                            }
                        } else if !msg.is_empty() {
                            state_reader.remove_stream_from_peer(stream_id);
                        }
                    }
                    CMD_UPDATE_PADDING_SCHEME => {
                        let raw_scheme = if data_len > 0 {
                            rbuf.split_to(data_len).freeze()
                        } else {
                            Bytes::new()
                        };
                        if let Ok(parsed) = PaddingScheme::parse(&raw_scheme) {
                            state_reader.padding.store(Arc::new(parsed));
                        }
                    }
                    CMD_SERVER_SETTINGS => {
                        let buf = if data_len > 0 {
                            rbuf.split_to(data_len).freeze()
                        } else {
                            Bytes::new()
                        };
                        let settings = parse_settings(&buf);
                        if let Some(v_str) = settings.get("v")
                            && let Ok(v) = v_str.parse::<u8>()
                        {
                            state_reader.peer_version.store(v, Ordering::Release);
                        }
                    }
                    CMD_HEART_REQUEST => {
                        if data_len > 0 {
                            rbuf.advance(data_len);
                        }
                        if let Some(tx) = out_tx_weak.upgrade() {
                            let _ = tx.send(OutgoingCmd::Frame {
                                cmd: CMD_HEART_RESPONSE,
                                stream_id,
                                payload: Bytes::new(),
                            });
                        }
                    }
                    CMD_HEART_RESPONSE => {
                        if data_len > 0 {
                            rbuf.advance(data_len);
                        }
                    }
                    CMD_ALERT => {
                        let msg = if data_len > 0 {
                            rbuf.split_to(data_len).freeze()
                        } else {
                            Bytes::new()
                        };
                        tracing::warn!(
                            "anytls alert from server: {}",
                            String::from_utf8_lossy(&msg)
                        );
                        break;
                    }
                    _ => break,
                }
            }

            state_reader.close_all();
            cancel_reader.cancel();
            if let Some(tx) = out_tx_weak.upgrade() {
                let _ = tx.send(OutgoingCmd::Shutdown);
            }
        });

        Ok(Arc::new(Self {
            next_stream_id: AtomicU32::new(1),
            out_tx,
            state,
            cancel: client_cancel,
        }))
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.state.closed.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_healthy_with_capacity(&self, max_streams: usize) -> bool {
        !self.state.closed.load(Ordering::Acquire)
            && self.state.active_count.load(Ordering::Acquire) < max_streams
    }

    #[inline]
    pub fn active_streams(&self) -> usize {
        self.state.active_count.load(Ordering::Acquire)
    }

    /// Opens a new 0-RTT multiplexed `AnyTlsStream` targeting `target` (`CMD_SYN` + `CMD_PSH(SOCKS5Addr || extra_header)`).
    pub async fn open_stream(
        &self,
        target: &TargetAddr,
        extra_prefix: &[u8],
    ) -> Result<AnyTlsStream> {
        let addr_len = encoded_addr_len(target)?;
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let (data_tx, data_rx) = mpsc::channel::<Bytes>(256);
        let peer_closed = Arc::new(AtomicBool::new(false));
        let (_synack_tx, _synack_rx) = oneshot::channel();

        {
            let mut guard = self.state.streams.lock();
            if self.state.closed.load(Ordering::Acquire) {
                bail!("anytls client session is closed");
            }
            guard.insert(
                stream_id,
                StreamSlot {
                    data_tx,
                    peer_closed: Arc::clone(&peer_closed),
                    synack_tx: Some(_synack_tx),
                },
            );
            self.state.active_count.fetch_add(1, Ordering::AcqRel);
        }

        let mut initial_psh = BytesMut::with_capacity(addr_len + extra_prefix.len());
        encode_addr(target, &mut initial_psh)?;
        if !extra_prefix.is_empty() {
            initial_psh.put_slice(extra_prefix);
        }

        let mut batch = BytesMut::with_capacity(FRAME_HEADER_LEN * 2 + initial_psh.len());
        encode_frame(&mut batch, CMD_SYN, stream_id, &[]);
        encode_frame(&mut batch, CMD_PSH, stream_id, &initial_psh);

        if self.out_tx.send(OutgoingCmd::Batch(batch)).is_err() {
            self.state.remove_stream(stream_id);
            bail!("anytls session writer closed");
        }

        Ok(AnyTlsStream::new(
            stream_id,
            data_rx,
            Arc::clone(&self.out_tx),
            Arc::clone(&self.state),
            peer_closed,
        ))
    }

    pub fn close(&self) {
        self.state.close_all();
        let _ = self.out_tx.send(OutgoingCmd::Shutdown);
        self.cancel.cancel();
    }
}
