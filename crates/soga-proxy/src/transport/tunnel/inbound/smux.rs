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

pub const SMUX_CMD_SYN: u8 = 0;
pub const SMUX_CMD_FIN: u8 = 1;
pub const SMUX_CMD_PSH: u8 = 2;
pub const SMUX_CMD_NOP: u8 = 3;
pub const SMUX_CMD_UPD: u8 = 4;

/// Default Smux v2 per-stream receive window (`256 KiB`).
pub const SMUX_DEFAULT_WINDOW: u32 = 256 * 1024;
const SMUX_MAX_FRAME_DATA: usize = 32 * 1024;

/// 8-byte little-endian Smux v1/v2 frame (`[ver: u8][cmd: u8][length: u16 LE][stream_id: u32 LE]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmuxFrame {
    pub version: u8,
    pub cmd: u8,
    pub stream_id: u32,
    pub payload: Bytes,
}

impl SmuxFrame {
    pub fn encode(&self, out: &mut BytesMut) {
        out.reserve(8 + self.payload.len());
        out.put_u8(self.version);
        out.put_u8(self.cmd);
        out.put_u16_le(self.payload.len() as u16);
        out.put_u32_le(self.stream_id);
        out.put_slice(&self.payload);
    }

    pub async fn read_from<R: AsyncRead + Unpin + ?Sized>(
        reader: &mut R,
    ) -> io::Result<Option<Self>> {
        let mut hdr = [0u8; 8];
        match reader.read_exact(&mut hdr).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }

        let version = hdr[0];
        if version != 1 && version != 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported Smux version {version}"),
            ));
        }
        let cmd = hdr[1];
        let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
        let stream_id = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);

        let mut payload = BytesMut::zeroed(len);
        if len > 0 {
            reader.read_exact(&mut payload).await?;
        }

        Ok(Some(Self {
            version,
            cmd,
            stream_id,
            payload: payload.freeze(),
        }))
    }

    pub fn upd_v2(stream_id: u32, consumed: u32, window: u32) -> Self {
        let mut b = BytesMut::with_capacity(8);
        b.put_u32_le(consumed);
        b.put_u32_le(window);
        Self {
            version: 2,
            cmd: SMUX_CMD_UPD,
            stream_id,
            payload: b.freeze(),
        }
    }
}

#[derive(Default)]
pub(crate) struct PendingSmuxCloses {
    queue: Mutex<VecDeque<SmuxFrame>>,
    notify: Notify,
}

impl PendingSmuxCloses {
    fn push(&self, frame: SmuxFrame) {
        self.queue.lock().push_back(frame);
        self.notify.notify_one();
    }

    fn pop(&self) -> Option<SmuxFrame> {
        self.queue.lock().pop_front()
    }
}

/// Multiplexed Smux v1/v2 child stream (, dispatch table).
pub struct SmuxSubStream {
    version: u8,
    stream_id: u32,
    rx: mpsc::UnboundedReceiver<Bytes>,
    current: Bytes,
    out_tx: mpsc::Sender<SmuxFrame>,
    poll_sender: PollSender<SmuxFrame>,
    pending_closes: Arc<PendingSmuxCloses>,
    consumed_bytes: u32,
    last_reported_consumed: u32,
    eof: bool,
    fin_sent: bool,
}

impl SmuxSubStream {
    fn new(
        version: u8,
        stream_id: u32,
        rx: mpsc::UnboundedReceiver<Bytes>,
        out_tx: mpsc::Sender<SmuxFrame>,
        pending_closes: Arc<PendingSmuxCloses>,
    ) -> Self {
        let poll_sender = PollSender::new(out_tx.clone());
        Self {
            version,
            stream_id,
            rx,
            current: Bytes::new(),
            out_tx,
            poll_sender,
            pending_closes,
            consumed_bytes: 0,
            last_reported_consumed: 0,
            eof: false,
            fin_sent: false,
        }
    }

    #[inline]
    pub const fn stream_id(&self) -> u32 {
        self.stream_id
    }
}

impl Drop for SmuxSubStream {
    fn drop(&mut self) {
        if !self.fin_sent {
            self.fin_sent = true;
            self.poll_sender.abort_send();
            let fin = SmuxFrame {
                version: self.version,
                cmd: SMUX_CMD_FIN,
                stream_id: self.stream_id,
                payload: Bytes::new(),
            };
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

impl AsyncRead for SmuxSubStream {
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

                if this.version == 2 {
                    this.consumed_bytes = this.consumed_bytes.wrapping_add(take as u32);
                    if this
                        .consumed_bytes
                        .wrapping_sub(this.last_reported_consumed)
                        >= SMUX_DEFAULT_WINDOW / 2
                        && this
                            .out_tx
                            .try_send(SmuxFrame::upd_v2(
                                this.stream_id,
                                this.consumed_bytes,
                                SMUX_DEFAULT_WINDOW,
                            ))
                            .is_ok()
                    {
                        this.last_reported_consumed = this.consumed_bytes;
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
                Poll::Ready(Some(chunk)) => {
                    if !chunk.is_empty() {
                        this.current = chunk;
                    }
                }
            }
        }
    }
}

impl AsyncWrite for SmuxSubStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if this.fin_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Smux stream already shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if std::task::ready!(this.poll_sender.poll_reserve(cx)).is_err() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Smux parent tunnel closed",
            )));
        }

        let take = buf.len().min(SMUX_MAX_FRAME_DATA);
        let frame = SmuxFrame {
            version: this.version,
            cmd: SMUX_CMD_PSH,
            stream_id: this.stream_id,
            payload: Bytes::copy_from_slice(&buf[..take]),
        };

        this.poll_sender.send_item(frame).map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "Smux parent tunnel closed")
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
                let _ = this.poll_sender.send_item(SmuxFrame {
                    version: this.version,
                    cmd: SMUX_CMD_FIN,
                    stream_id: this.stream_id,
                    payload: Bytes::new(),
                });
                this.poll_sender.close();
            } else {
                this.fin_sent = true;
                this.poll_sender.close();
            }
        }
        Poll::Ready(Ok(()))
    }
}

async fn run_smux_writer_loop<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut out_rx: mpsc::Receiver<SmuxFrame>,
    pending_closes: Arc<PendingSmuxCloses>,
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

/// Spawns an inbound Smux v1/v2 session demultiplexer over `stream`,
/// returning a receiver of accepted [`BoxStream`] sub-streams.
pub fn accept_smux(stream: BoxStream, expected_version: u8) -> mpsc::Receiver<BoxStream> {
    let ver = if expected_version == 2 { 2 } else { 1 };
    let (accept_tx, accept_rx) = mpsc::channel::<BoxStream>(128);
    let (out_tx, out_rx) = mpsc::channel::<SmuxFrame>(256);
    let pending_closes = Arc::new(PendingSmuxCloses::default());

    let (mut reader, writer) = tokio::io::split(stream);
    let closes_w = Arc::clone(&pending_closes);

    tokio::spawn(async move {
        run_smux_writer_loop(writer, out_rx, closes_w).await;
    });

    tokio::spawn(async move {
        let mut streams: HashMap<u32, mpsc::UnboundedSender<Bytes>> = HashMap::new();

        while let Ok(Some(frame)) = SmuxFrame::read_from(&mut reader).await {
            let active_ver = if frame.version == 2 { 2 } else { ver };
            match frame.cmd {
                SMUX_CMD_SYN => {
                    let (sub_tx, sub_rx) = mpsc::unbounded_channel();
                    streams.insert(frame.stream_id, sub_tx);
                    if active_ver == 2 {
                        let _ = out_tx
                            .send(SmuxFrame::upd_v2(frame.stream_id, 0, SMUX_DEFAULT_WINDOW))
                            .await;
                    }
                    let sub = SmuxSubStream::new(
                        active_ver,
                        frame.stream_id,
                        sub_rx,
                        out_tx.clone(),
                        Arc::clone(&pending_closes),
                    );
                    if accept_tx.send(Box::new(sub)).await.is_err() {
                        break;
                    }
                }
                SMUX_CMD_PSH => {
                    let closed = if let Some(tx) = streams.get(&frame.stream_id) {
                        tx.send(frame.payload).is_err()
                    } else {
                        false
                    };
                    if closed {
                        streams.remove(&frame.stream_id);
                    }
                }
                SMUX_CMD_FIN => {
                    streams.remove(&frame.stream_id);
                }
                SMUX_CMD_NOP | SMUX_CMD_UPD => {}
                _ => {}
            }
        }
    });

    accept_rx
}

/// Outbound Smux v1/v2 client session opening odd-numbered client sub-streams (`1, 3, 5...`).
pub struct SmuxClient {
    version: u8,
    next_stream_id: AtomicU32,
    out_tx: mpsc::Sender<SmuxFrame>,
    pending_closes: Arc<PendingSmuxCloses>,
    streams: Arc<Mutex<HashMap<u32, mpsc::UnboundedSender<Bytes>>>>,
    alive: Arc<AtomicBool>,
}

impl SmuxClient {
    pub fn new(stream: BoxStream, version: u8) -> Self {
        let ver = if version == 2 { 2 } else { 1 };
        let (out_tx, out_rx) = mpsc::channel::<SmuxFrame>(256);
        let pending_closes = Arc::new(PendingSmuxCloses::default());
        let streams: Arc<Mutex<HashMap<u32, mpsc::UnboundedSender<Bytes>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));

        let (mut reader, writer) = tokio::io::split(stream);
        let alive_w = Arc::clone(&alive);
        let closes_w = Arc::clone(&pending_closes);

        tokio::spawn(async move {
            run_smux_writer_loop(writer, out_rx, closes_w).await;
            alive_w.store(false, Ordering::Release);
        });

        let streams_r = Arc::clone(&streams);
        let alive_r = Arc::clone(&alive);
        tokio::spawn(async move {
            while let Ok(Some(frame)) = SmuxFrame::read_from(&mut reader).await {
                match frame.cmd {
                    SMUX_CMD_PSH => {
                        let mut guard = streams_r.lock();
                        let closed = if let Some(tx) = guard.get(&frame.stream_id) {
                            tx.send(frame.payload).is_err()
                        } else {
                            false
                        };
                        if closed {
                            guard.remove(&frame.stream_id);
                        }
                    }
                    SMUX_CMD_FIN => {
                        streams_r.lock().remove(&frame.stream_id);
                    }
                    _ => {}
                }
            }
            alive_r.store(false, Ordering::Release);
            streams_r.lock().clear();
        });

        Self {
            version: ver,
            next_stream_id: AtomicU32::new(1),
            out_tx,
            pending_closes,
            streams,
            alive,
        }
    }

    pub async fn open_stream(&self) -> Result<SmuxSubStream> {
        if !self.alive.load(Ordering::Acquire) {
            bail!("Smux client tunnel is closed");
        }
        let sid = self.next_stream_id.fetch_add(2, Ordering::Relaxed);
        let (tx, rx) = mpsc::unbounded_channel();
        self.streams.lock().insert(sid, tx);

        let syn = SmuxFrame {
            version: self.version,
            cmd: SMUX_CMD_SYN,
            stream_id: sid,
            payload: Bytes::new(),
        };
        if self.out_tx.send(syn).await.is_err() {
            self.streams.lock().remove(&sid);
            bail!("failed to send Smux SYN frame");
        }
        Ok(SmuxSubStream::new(
            self.version,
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
    async fn test_smux_fin_delivered_when_out_tx_saturated_on_shutdown_and_drop() {
        let (out_tx, mut out_rx) = mpsc::channel::<SmuxFrame>(2);
        let pending_closes = Arc::new(PendingSmuxCloses::default());

        // Fill all 2 slots of out_tx!
        out_tx
            .try_send(SmuxFrame {
                version: 2,
                cmd: SMUX_CMD_NOP,
                stream_id: 0,
                payload: Bytes::new(),
            })
            .unwrap();
        out_tx
            .try_send(SmuxFrame {
                version: 2,
                cmd: SMUX_CMD_NOP,
                stream_id: 0,
                payload: Bytes::new(),
            })
            .unwrap();

        let (_tx1, rx1) = mpsc::unbounded_channel();
        let sub_drop = SmuxSubStream::new(
            2,
            11,
            rx1,
            out_tx.clone(),
            Arc::clone(&pending_closes),
        );
        // Drop while out_tx is completely full!
        drop(sub_drop);

        let (_tx2, rx2) = mpsc::unbounded_channel();
        let mut sub_shutdown = SmuxSubStream::new(
            2,
            13,
            rx2,
            out_tx,
            Arc::clone(&pending_closes),
        );
        let shutdown_task = tokio::spawn(async move {
            sub_shutdown.shutdown().await.unwrap();
        });

        // Drain the 2 NOPs + both guaranteed FIN frames!
        let mut seen_fins = Vec::new();
        while seen_fins.len() < 2 {
            let f = tokio::select! {
                Some(f) = out_rx.recv() => f,
                _ = pending_closes.notify.notified() => pending_closes.pop().unwrap(),
            };
            if f.cmd == SMUX_CMD_FIN {
                seen_fins.push(f.stream_id);
            }
        }
        shutdown_task.await.unwrap();
        seen_fins.sort_unstable();
        assert_eq!(seen_fins, vec![11, 13]);
    }
}
