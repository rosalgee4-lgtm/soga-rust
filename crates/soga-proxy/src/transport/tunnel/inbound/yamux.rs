use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll};

use anyhow::{Result, bail};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::PollSender;

use crate::BoxStream;

pub const YAMUX_VERSION: u8 = 0;

pub const YAMUX_TYPE_DATA: u8 = 0x00;
pub const YAMUX_TYPE_WINDOW_UPDATE: u8 = 0x01;
pub const YAMUX_TYPE_PING: u8 = 0x02;
pub const YAMUX_TYPE_GO_AWAY: u8 = 0x03;

pub const YAMUX_FLAG_SYN: u16 = 0x0001;
pub const YAMUX_FLAG_ACK: u16 = 0x0002;
pub const YAMUX_FLAG_FIN: u16 = 0x0004;
pub const YAMUX_FLAG_RST: u16 = 0x0008;

/// Initial Yamux stream window (`256 KiB`).
pub const YAMUX_INITIAL_WINDOW: u32 = 256 * 1024;
/// Maximum per-stream Yamux credit window (`4 MiB = `).
pub const YAMUX_MAX_WINDOW: u32 = 4 * 1024 * 1024;
const YAMUX_MAX_CHUNK: usize = 32 * 1024;

/// 12-byte big-endian Yamux frame (`[ver=0: u8][type: u8][flags: u16 BE][stream_id: u32 BE][length: u32 BE]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YamuxFrame {
    pub frame_type: u8,
    pub flags: u16,
    pub stream_id: u32,
    /// For `Data` (`0x00`): payload length; for `WindowUpdate` (`0x01`): credit delta; for `Ping` (`0x02`): opaque value.
    pub length_or_delta: u32,
    pub payload: Bytes,
}

impl YamuxFrame {
    pub fn data(flags: u16, stream_id: u32, payload: Bytes) -> Self {
        Self {
            frame_type: YAMUX_TYPE_DATA,
            flags,
            stream_id,
            length_or_delta: payload.len() as u32,
            payload,
        }
    }

    pub fn window_update(flags: u16, stream_id: u32, delta: u32) -> Self {
        Self {
            frame_type: YAMUX_TYPE_WINDOW_UPDATE,
            flags,
            stream_id,
            length_or_delta: delta,
            payload: Bytes::new(),
        }
    }

    pub fn ping(flags: u16, opaque: u32) -> Self {
        Self {
            frame_type: YAMUX_TYPE_PING,
            flags,
            stream_id: 0,
            length_or_delta: opaque,
            payload: Bytes::new(),
        }
    }

    pub fn encode(&self, out: &mut BytesMut) {
        let len_field = if self.frame_type == YAMUX_TYPE_DATA {
            self.payload.len() as u32
        } else {
            self.length_or_delta
        };
        out.reserve(12 + self.payload.len());
        out.put_u8(YAMUX_VERSION);
        out.put_u8(self.frame_type);
        out.put_u16(self.flags);
        out.put_u32(self.stream_id);
        out.put_u32(len_field);
        if self.frame_type == YAMUX_TYPE_DATA && !self.payload.is_empty() {
            out.put_slice(&self.payload);
        }
    }

    pub async fn read_from<R: AsyncRead + Unpin + ?Sized>(
        reader: &mut R,
    ) -> io::Result<Option<Self>> {
        let mut hdr = [0u8; 12];
        match reader.read_exact(&mut hdr).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }

        if hdr[0] != YAMUX_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported Yamux version {}", hdr[0]),
            ));
        }

        let frame_type = hdr[1];
        let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
        let stream_id = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let length_or_delta = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);

        let payload = if frame_type == YAMUX_TYPE_DATA && length_or_delta > 0 {
            if length_or_delta > YAMUX_MAX_WINDOW {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Yamux data frame exceeds 4 MiB max window: {length_or_delta}"),
                ));
            }
            let mut body = BytesMut::zeroed(length_or_delta as usize);
            reader.read_exact(&mut body).await?;
            body.freeze()
        } else {
            Bytes::new()
        };

        Ok(Some(Self {
            frame_type,
            flags,
            stream_id,
            length_or_delta,
            payload,
        }))
    }
}

#[derive(Default)]
pub(crate) struct PendingYamuxCloses {
    queue: Mutex<VecDeque<YamuxFrame>>,
    notify: Notify,
}

impl PendingYamuxCloses {
    fn push(&self, frame: YamuxFrame) {
        self.queue.lock().push_back(frame);
        self.notify.notify_one();
    }

    fn pop(&self) -> Option<YamuxFrame> {
        self.queue.lock().pop_front()
    }
}

/// Multiplexed Yamux child stream (, dispatch table) with 4 MiB credit-based window updates.
pub struct YamuxSubStream {
    stream_id: u32,
    rx: mpsc::UnboundedReceiver<io::Result<Bytes>>,
    current: Bytes,
    out_tx: mpsc::Sender<YamuxFrame>,
    poll_sender: PollSender<YamuxFrame>,
    pending_closes: Arc<PendingYamuxCloses>,
    unreplenished_read: u32,
    eof: bool,
    fin_sent: bool,
}

impl YamuxSubStream {
    fn new(
        stream_id: u32,
        rx: mpsc::UnboundedReceiver<io::Result<Bytes>>,
        out_tx: mpsc::Sender<YamuxFrame>,
        pending_closes: Arc<PendingYamuxCloses>,
    ) -> Self {
        let poll_sender = PollSender::new(out_tx.clone());
        Self {
            stream_id,
            rx,
            current: Bytes::new(),
            out_tx,
            poll_sender,
            pending_closes,
            unreplenished_read: 0,
            eof: false,
            fin_sent: false,
        }
    }

    #[inline]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }
}

impl Drop for YamuxSubStream {
    fn drop(&mut self) {
        if !self.fin_sent {
            self.fin_sent = true;
            self.poll_sender.abort_send();
            let fin = YamuxFrame::data(YAMUX_FLAG_FIN, self.stream_id, Bytes::new());
            if let Err(mpsc::error::TrySendError::Full(fin)) = self.out_tx.try_send(fin) {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let tx = self.out_tx.clone();
                    let closes = Arc::clone(&self.pending_closes);
                    handle.spawn(async move {
                        if let Err(mpsc::error::SendError(f)) = tx.send(fin).await {
                            closes.push(f);
                        }
                    });
                } else {
                    self.pending_closes.push(fin);
                }
            }
        }
    }
}

impl AsyncRead for YamuxSubStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if !this.current.is_empty() {
                let take = this.current.len().min(buf.remaining());
                buf.put_slice(&this.current[..take]);
                this.current.advance(take);

                this.unreplenished_read = this.unreplenished_read.saturating_add(take as u32);
                if this.unreplenished_read >= YAMUX_INITIAL_WINDOW / 2 {
                    let delta = this.unreplenished_read.min(YAMUX_MAX_WINDOW);
                    if this
                        .out_tx
                        .try_send(YamuxFrame::window_update(0, this.stream_id, delta))
                        .is_ok()
                    {
                        this.unreplenished_read = 0;
                    }
                }
                return Poll::Ready(Ok(()));
            }

            match this.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    this.eof = true;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if !chunk.is_empty() {
                        this.current = chunk;
                    }
                }
            }
        }
    }
}

impl AsyncWrite for YamuxSubStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if this.fin_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Yamux stream already shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if std::task::ready!(this.poll_sender.poll_reserve(cx)).is_err() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Yamux parent tunnel closed",
            )));
        }

        let take = buf.len().min(YAMUX_MAX_CHUNK);
        let frame = YamuxFrame::data(0, this.stream_id, Bytes::copy_from_slice(&buf[..take]));

        this.poll_sender.send_item(frame).map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "Yamux parent tunnel closed")
        })?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.fin_sent {
            if std::task::ready!(this.poll_sender.poll_reserve(cx)).is_ok() {
                this.fin_sent = true;
                let _ = this.poll_sender.send_item(YamuxFrame::data(
                    YAMUX_FLAG_FIN,
                    this.stream_id,
                    Bytes::new(),
                ));
                this.poll_sender.close();
            } else {
                this.fin_sent = true;
                this.poll_sender.close();
            }
        }
        Poll::Ready(Ok(()))
    }
}

async fn run_yamux_writer_loop<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut out_rx: mpsc::Receiver<YamuxFrame>,
    pending_closes: Arc<PendingYamuxCloses>,
) {
    let mut buf = BytesMut::with_capacity(16 * 1024);
    loop {
        let notified = pending_closes.notify.notified();
        let next_frame = if let Ok(frame) = out_rx.try_recv() {
            Some(frame)
        } else if let Some(close_frame) = pending_closes.pop() {
            Some(close_frame)
        } else {
            tokio::select! {
                _ = notified => match pending_closes.pop() {
                    Some(f) => Some(f),
                    None => continue,
                },
                res = out_rx.recv() => match res {
                    Some(f) => Some(f),
                    None => pending_closes.pop(),
                },
            }
        };

        let Some(frame) = next_frame else {
            break;
        };
        buf.clear();
        frame.encode(&mut buf);
        if writer.write_all(&buf).await.is_err() {
            break;
        }
        if out_rx.is_empty() && pending_closes.queue.lock().is_empty() && writer.flush().await.is_err() {
            break;
        }
    }
    let _ = writer.shutdown().await;
}

/// Spawns an inbound Yamux session demultiplexer over `stream`,
/// returning a receiver of accepted [`BoxStream`] sub-streams.
pub fn accept_yamux(stream: BoxStream) -> mpsc::Receiver<BoxStream> {
    let (accept_tx, accept_rx) = mpsc::channel::<BoxStream>(128);
    let (out_tx, out_rx) = mpsc::channel::<YamuxFrame>(256);
    let pending_closes = Arc::new(PendingYamuxCloses::default());

    let (mut reader, writer) = tokio::io::split(stream);
    let closes_w = Arc::clone(&pending_closes);

    tokio::spawn(async move {
        run_yamux_writer_loop(writer, out_rx, closes_w).await;
    });

    tokio::spawn(async move {
        let mut streams: HashMap<u32, mpsc::UnboundedSender<io::Result<Bytes>>> = HashMap::new();

        while let Ok(Some(frame)) = YamuxFrame::read_from(&mut reader).await {
            if frame.frame_type == YAMUX_TYPE_PING {
                if (frame.flags & YAMUX_FLAG_SYN) != 0 {
                    let _ = out_tx
                        .send(YamuxFrame::ping(YAMUX_FLAG_ACK, frame.length_or_delta))
                        .await;
                }
                continue;
            }
            if frame.frame_type == YAMUX_TYPE_GO_AWAY {
                break;
            }

            if (frame.flags & YAMUX_FLAG_SYN) != 0
                && frame.stream_id != 0
                && !streams.contains_key(&frame.stream_id)
            {
                let (sub_tx, sub_rx) = mpsc::unbounded_channel();
                if !frame.payload.is_empty() {
                    let _ = sub_tx.send(Ok(frame.payload.clone()));
                }
                streams.insert(frame.stream_id, sub_tx);

                // Acknowledge stream creation + grant up to 4 MiB credit window
                let _ = out_tx
                    .send(YamuxFrame::window_update(
                        YAMUX_FLAG_ACK,
                        frame.stream_id,
                        YAMUX_MAX_WINDOW - YAMUX_INITIAL_WINDOW,
                    ))
                    .await;

                let sub = YamuxSubStream::new(
                    frame.stream_id,
                    sub_rx,
                    out_tx.clone(),
                    Arc::clone(&pending_closes),
                );
                if accept_tx.send(Box::new(sub)).await.is_err() {
                    break;
                }
            } else if frame.frame_type == YAMUX_TYPE_DATA
                && !frame.payload.is_empty()
            {
                let closed = if let Some(tx) = streams.get(&frame.stream_id) {
                    tx.send(Ok(frame.payload)).is_err()
                } else {
                    false
                };
                if closed {
                    streams.remove(&frame.stream_id);
                }
            }

            if (frame.flags & YAMUX_FLAG_RST) != 0 {
                if let Some(tx) = streams.remove(&frame.stream_id) {
                    let _ = tx.send(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "Yamux stream reset by peer",
                    )));
                }
            } else if (frame.flags & YAMUX_FLAG_FIN) != 0 {
                streams.remove(&frame.stream_id);
            }
        }
    });

    accept_rx
}

/// Outbound Yamux client session opening odd-numbered client sub-streams (`1, 3, 5...`).
pub struct YamuxClient {
    next_stream_id: AtomicU32,
    out_tx: mpsc::Sender<YamuxFrame>,
    pending_closes: Arc<PendingYamuxCloses>,
    streams: Arc<Mutex<HashMap<u32, mpsc::UnboundedSender<io::Result<Bytes>>>>>,
    alive: Arc<AtomicBool>,
}

impl YamuxClient {
    pub fn new(stream: BoxStream) -> Self {
        let (out_tx, out_rx) = mpsc::channel::<YamuxFrame>(256);
        let pending_closes = Arc::new(PendingYamuxCloses::default());
        let streams: Arc<Mutex<HashMap<u32, mpsc::UnboundedSender<io::Result<Bytes>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));

        let (mut reader, writer) = tokio::io::split(stream);
        let alive_w = Arc::clone(&alive);
        let closes_w = Arc::clone(&pending_closes);
        tokio::spawn(async move {
            run_yamux_writer_loop(writer, out_rx, closes_w).await;
            alive_w.store(false, Ordering::Release);
        });

        let streams_r = Arc::clone(&streams);
        let out_tx_ping = out_tx.clone();
        let alive_r = Arc::clone(&alive);
        tokio::spawn(async move {
            while let Ok(Some(frame)) = YamuxFrame::read_from(&mut reader).await {
                if frame.frame_type == YAMUX_TYPE_PING {
                    if (frame.flags & YAMUX_FLAG_SYN) != 0 {
                        let _ = out_tx_ping
                            .send(YamuxFrame::ping(YAMUX_FLAG_ACK, frame.length_or_delta))
                            .await;
                    }
                    continue;
                }
                if frame.frame_type == YAMUX_TYPE_GO_AWAY {
                    break;
                }
                if frame.frame_type == YAMUX_TYPE_DATA && !frame.payload.is_empty() {
                    let mut guard = streams_r.lock();
                    let closed = if let Some(tx) = guard.get(&frame.stream_id) {
                        tx.send(Ok(frame.payload)).is_err()
                    } else {
                        false
                    };
                    if closed {
                        guard.remove(&frame.stream_id);
                    }
                }
                if (frame.flags & YAMUX_FLAG_RST) != 0 {
                    if let Some(tx) = streams_r.lock().remove(&frame.stream_id) {
                        let _ = tx.send(Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "Yamux stream reset",
                        )));
                    }
                } else if (frame.flags & YAMUX_FLAG_FIN) != 0 {
                    streams_r.lock().remove(&frame.stream_id);
                }
            }
            alive_r.store(false, Ordering::Release);
            streams_r.lock().clear();
        });

        Self {
            next_stream_id: AtomicU32::new(1),
            out_tx,
            pending_closes,
            streams,
            alive,
        }
    }

    pub async fn open_stream(&self) -> Result<YamuxSubStream> {
        if !self.alive.load(Ordering::Acquire) {
            bail!("Yamux client tunnel is closed");
        }
        let sid = self.next_stream_id.fetch_add(2, Ordering::Relaxed);
        let (tx, rx) = mpsc::unbounded_channel();
        self.streams.lock().insert(sid, tx);

        let syn = YamuxFrame::window_update(YAMUX_FLAG_SYN, sid, YAMUX_MAX_WINDOW - YAMUX_INITIAL_WINDOW);
        if self.out_tx.send(syn).await.is_err() {
            self.streams.lock().remove(&sid);
            bail!("failed to send Yamux SYN frame");
        }
        Ok(YamuxSubStream::new(
            sid,
            rx,
            self.out_tx.clone(),
            Arc::clone(&self.pending_closes),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_yamux_window_credit_preserved_and_fin_delivered_when_out_tx_full() {
        let (out_tx, mut out_rx) = mpsc::channel::<YamuxFrame>(1);
        let pending_closes = Arc::new(PendingYamuxCloses::default());
        let (sub_tx, sub_rx) = mpsc::unbounded_channel();

        let mut sub = YamuxSubStream::new(7, sub_rx, out_tx.clone(), Arc::clone(&pending_closes));

        // Saturate out_tx (capacity 1) with a dummy ping frame.
        out_tx.try_send(YamuxFrame::ping(0, 123)).unwrap();

        // Feed >= YAMUX_INITIAL_WINDOW / 2 (128 KiB) bytes into sub and read them while out_tx is FULL!
        let big_len = (YAMUX_INITIAL_WINDOW / 2) as usize + 1024;
        sub_tx.send(Ok(Bytes::from(vec![0x55u8; big_len]))).unwrap();
        let mut read_back = vec![0u8; big_len];
        sub.read_exact(&mut read_back).await.unwrap();

        // Because out_tx was full, unreplenished_read MUST NOT have been wiped to 0!
        assert_eq!(sub.unreplenished_read, big_len as u32);

        // Drain the blocking ping frame, then read 1 more byte: WindowUpdate with full accumulated delta must emit!
        let _ = out_rx.recv().await.unwrap();
        sub_tx.send(Ok(Bytes::from_static(b"x"))).unwrap();
        let mut one = [0u8; 1];
        sub.read_exact(&mut one).await.unwrap();
        assert_eq!(sub.unreplenished_read, 0);

        let win_upd = out_rx.recv().await.unwrap();
        assert_eq!(win_upd.frame_type, YAMUX_TYPE_WINDOW_UPDATE);
        assert_eq!(win_upd.stream_id, 7);
        assert_eq!(win_upd.length_or_delta, (big_len + 1) as u32);

        // Re-saturate out_tx and drop `sub`: FIN must STILL be reliably delivered!
        out_tx.try_send(YamuxFrame::ping(0, 456)).unwrap();
        drop(sub);

        let first = out_rx.recv().await.unwrap();
        assert_eq!(first.frame_type, YAMUX_TYPE_PING);

        let fin = tokio::select! {
            Some(f) = out_rx.recv() => f,
            _ = pending_closes.notify.notified() => pending_closes.pop().unwrap(),
        };
        assert_eq!(fin.stream_id, 7);
        assert_ne!(fin.flags & YAMUX_FLAG_FIN, 0);
    }

    #[tokio::test]
    async fn test_yamux_poll_write_select_cancel_then_smaller_buf_no_panic() {
        let (out_tx, mut out_rx) = mpsc::channel::<YamuxFrame>(1);
        let pending_closes = Arc::new(PendingYamuxCloses::default());
        let (_sub_tx, sub_rx) = mpsc::unbounded_channel();
        let mut sub = YamuxSubStream::new(9, sub_rx, out_tx.clone(), pending_closes);

        // Fill the 1-slot channel so next poll_write blocks on poll_reserve.
        out_tx.try_send(YamuxFrame::ping(0, 1)).unwrap();

        let large = [0xAAu8; 4096];
        // Start and cancel a 4096-byte write via select!
        tokio::select! {
            biased;
            _ = sub.write(&large) => panic!("write should have been pending"),
            _ = std::future::ready(()) => {}
        }

        // Free space, then write a tiny 3-byte slice: must return Ok(3), never Ok(4096)!
        let _ = out_rx.recv().await.unwrap();
        let small = [0xBBu8; 3];
        let n = sub.write(&small).await.unwrap();
        assert_eq!(n, 3);

        let frame = out_rx.recv().await.unwrap();
        assert_eq!(frame.payload.as_ref(), &small[..]);
    }
}
