use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use dashmap::DashMap;
use tokio::io::{AsyncRead, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{Mutex, mpsc};

use super::MuxFrame;
use crate::buffer::PooledBuf;
use crate::{AsyncDatagram, AsyncStream, BoxDatagram, BoxFuture, TargetAddr};

const DEFAULT_XUDP_GLOBAL_IDLE_TTL: Duration = Duration::from_secs(300);

/// Returns `Some(gid)` only when `gid` is present and contains at least one non-zero byte.
#[inline]
pub fn non_zero_global_id(gid: Option<[u8; 8]>) -> Option<[u8; 8]> {
    gid.filter(|g| *g != [0u8; 8])
}

/// Computes Xray's 8-byte `GlobalID` (`BLAKE3_keyed(base_key, "udp:" + source_socket_addr)[0..8]`)
/// enabling Full-Cone NAT socket reuse across multiplexed XUDP sub-sessions.
pub fn compute_xudp_global_id(base_key: &[u8; 32], source_addr: SocketAddr) -> [u8; 8] {
    let mut hasher = blake3::Hasher::new_keyed(base_key);
    hasher.update(b"udp:");
    hasher.update(source_addr.to_string().as_bytes());
    let digest = hasher.finalize();
    let mut gid = [0u8; 8];
    gid.copy_from_slice(&digest.as_bytes()[..8]);
    gid
}

pub(crate) struct XudpInboundPacket {
    pub payload: Bytes,
    pub target: TargetAddr,
}

/// Multiplexed XUDP [`AsyncDatagram`] session carrying per-packet target addresses and
/// optional 8-byte Full-Cone `GlobalID` (, dispatch table).
///
/// When registered in [`XudpGlobalRegistry`] under a non-zero 8-byte `GlobalID`, `active_session_id`
/// dynamically rebinds to successive Mux.Cool UDP sub-streams sharing that `GlobalID`, preserving
/// the underlying NAT UDP session across sub-stream close & reconnect cycles.
pub struct XudpDatagram {
    active_session_id: Arc<AtomicU16>,
    global_id: Option<[u8; 8]>,
    rx: Mutex<mpsc::Receiver<XudpInboundPacket>>,
    out_tx: mpsc::Sender<MuxFrame>,
}

impl XudpDatagram {
    pub(crate) fn new(
        session_id: u16,
        global_id: Option<[u8; 8]>,
        rx: mpsc::Receiver<XudpInboundPacket>,
        out_tx: mpsc::Sender<MuxFrame>,
    ) -> Self {
        Self::with_shared_session_id(Arc::new(AtomicU16::new(session_id)), global_id, rx, out_tx)
    }

    pub(crate) fn with_shared_session_id(
        active_session_id: Arc<AtomicU16>,
        global_id: Option<[u8; 8]>,
        rx: mpsc::Receiver<XudpInboundPacket>,
        out_tx: mpsc::Sender<MuxFrame>,
    ) -> Self {
        Self {
            active_session_id,
            global_id,
            rx: Mutex::new(rx),
            out_tx,
        }
    }

    #[inline]
    pub fn session_id(&self) -> u16 {
        self.active_session_id.load(Ordering::Acquire)
    }

    #[inline]
    pub const fn global_id(&self) -> Option<[u8; 8]> {
        self.global_id
    }
}

impl Drop for XudpDatagram {
    fn drop(&mut self) {
        let sid = self.active_session_id.swap(0, Ordering::AcqRel);
        if sid != 0 {
            super::enqueue_mux_frame_reliable(&self.out_tx, None, MuxFrame::end(sid, false));
        }
    }
}

impl AsyncDatagram for XudpDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if payload.len() > u16::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("XUDP datagram too large: {}", payload.len()),
                ));
            }
            if self.out_tx.is_closed() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "XUDP parent Mux.Cool stream closed",
                ));
            }
            let sid = self.active_session_id.load(Ordering::Acquire);
            if sid == 0 {
                // Substream is momentarily detached while awaiting reconnect with the same GlobalID.
                return Ok(payload.len());
            }
            let frame = MuxFrame::keep_udp(
                sid,
                target.clone(),
                self.global_id,
                Bytes::copy_from_slice(payload),
            );
            self.out_tx.send(frame).await.map_err(|_| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "XUDP parent Mux.Cool stream closed",
                )
            })?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            match rx.recv().await {
                Some(pkt) => Ok((pkt.payload, pkt.target)),
                None => Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "XUDP session closed by peer",
                )),
            }
        })
    }
}

struct CachedConeSocket {
    socket: Arc<BoxDatagram>,
    last_active: Instant,
}

struct CachedGlobalSession {
    tx: mpsc::Sender<XudpInboundPacket>,
    active_session_id: Arc<AtomicU16>,
    last_active: Instant,
}

#[derive(Clone)]
pub(crate) struct GlobalXudpBinding {
    pub tx: mpsc::Sender<XudpInboundPacket>,
    pub active_session_id: Arc<AtomicU16>,
}

pub(crate) enum GlobalXudpLease {
    Reused(GlobalXudpBinding),
    Created {
        binding: GlobalXudpBinding,
        datagram: XudpDatagram,
    },
}

/// Full-Cone NAT session & socket registry keyed by non-zero 8-byte XUDP `GlobalID`.
///
/// Ensures all XUDP sub-streams sharing a client's 8-byte `GlobalID` attach to the exact same
/// persistent [`XudpDatagram`] session channel (preserving the outbound NAT `UdpSocket` across
/// sub-stream close/reopen cycles for STUN, WebRTC, QUIC, and gaming NAT traversal).
pub struct XudpGlobalRegistry {
    table: DashMap<[u8; 8], CachedConeSocket>,
    sessions: DashMap<[u8; 8], CachedGlobalSession>,
    idle_ttl: Duration,
}

impl Default for XudpGlobalRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl XudpGlobalRegistry {
    pub fn new() -> Self {
        Self::with_ttl(DEFAULT_XUDP_GLOBAL_IDLE_TTL)
    }

    pub fn with_ttl(idle_ttl: Duration) -> Self {
        Self {
            table: DashMap::new(),
            sessions: DashMap::new(),
            idle_ttl,
        }
    }

    /// Attaches `session_id` to an existing live [`XudpDatagram`] registered under `global_id`,
    /// or creates and registers a new persistent session channel when none is active.
    pub(crate) fn attach_or_create_session(
        &self,
        global_id: [u8; 8],
        session_id: u16,
        out_tx: &mpsc::Sender<MuxFrame>,
    ) -> GlobalXudpLease {
        self.purge_expired();
        let now = Instant::now();
        if let Some(mut existing) = self.sessions.get_mut(&global_id)
            && !existing.tx.is_closed()
            && now.saturating_duration_since(existing.last_active) <= self.idle_ttl
        {
            existing.last_active = now;
            existing.active_session_id.store(session_id, Ordering::Release);
            return GlobalXudpLease::Reused(GlobalXudpBinding {
                tx: existing.tx.clone(),
                active_session_id: Arc::clone(&existing.active_session_id),
            });
        }

        let (tx, rx) = mpsc::channel(128);
        let active_session_id = Arc::new(AtomicU16::new(session_id));
        self.sessions.insert(
            global_id,
            CachedGlobalSession {
                tx: tx.clone(),
                active_session_id: Arc::clone(&active_session_id),
                last_active: now,
            },
        );
        let datagram = XudpDatagram::with_shared_session_id(
            Arc::clone(&active_session_id),
            Some(global_id),
            rx,
            out_tx.clone(),
        );
        GlobalXudpLease::Created {
            binding: GlobalXudpBinding {
                tx,
                active_session_id,
            },
            datagram,
        }
    }

    /// Refreshes `last_active` for `global_id` during ongoing packet traffic or sub-stream detach.
    pub(crate) fn touch_session(&self, global_id: &[u8; 8]) {
        if let Some(mut entry) = self.sessions.get_mut(global_id) {
            entry.last_active = Instant::now();
        }
    }

    /// Looks up or inserts an outbound [`BoxDatagram`] associated with `global_id`.
    pub fn get_or_insert_with<F>(&self, global_id: [u8; 8], create: F) -> io::Result<Arc<BoxDatagram>>
    where
        F: FnOnce() -> io::Result<BoxDatagram>,
    {
        let now = Instant::now();
        if let Some(mut existing) = self.table.get_mut(&global_id)
            && now.saturating_duration_since(existing.last_active) <= self.idle_ttl
        {
            existing.last_active = now;
            return Ok(Arc::clone(&existing.socket));
        }

        let sock = Arc::new(create()?);
        self.table.insert(
            global_id,
            CachedConeSocket {
                socket: Arc::clone(&sock),
                last_active: now,
            },
        );
        Ok(sock)
    }

    /// Evicts idle Full-Cone NAT bindings exceeding `idle_ttl` or closed by downstream consumers.
    pub fn purge_expired(&self) {
        let now = Instant::now();
        let ttl = self.idle_ttl;
        self.table
            .retain(|_, entry| now.saturating_duration_since(entry.last_active) <= ttl);
        self.sessions.retain(|_, entry| {
            !entry.tx.is_closed() && now.saturating_duration_since(entry.last_active) <= ttl
        });
    }
}

/// Reads and validates a single Mux/XUDP frame matching the specification / /:
/// emits `"invalid mux metadata length {}"` (`@`, `@`) and
/// `"invalid mux status {}"` (`@`, `@`).
pub async fn read_xudp_frame<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
) -> io::Result<Option<MuxFrame>> {
    MuxFrame::read_from(reader).await
}

/// Validates a raw XUDP/Mux metadata slice length and status byte.
pub fn validate_xudp_metadata_header(meta: &[u8]) -> io::Result<(u16, super::MuxStatus, u8)> {
    if meta.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid mux metadata length {}", meta.len()),
        ));
    }
    let session_id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = super::MuxStatus::from_byte(meta[2])?;
    let option = meta[3];
    Ok((session_id, status, option))
}

/// Split XUDP stream wrapper holding its reader and writer behind independent `tokio::sync::Mutex` locks.
pub struct XudpSplitTransport<S> {
    reader: Mutex<ReadHalf<S>>,
    writer: Mutex<WriteHalf<S>>,
}

impl<S: AsyncStream> XudpSplitTransport<S> {
    pub fn new(stream: S) -> Self {
        let (rh, wh) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(rh),
            writer: Mutex::new(wh),
        }
    }

    pub async fn read_frame(&self) -> io::Result<Option<MuxFrame>> {
        let mut r = self.reader.lock().await;
        read_xudp_frame(&mut *r).await
    }

    pub async fn write_frame(&self, frame: &MuxFrame) -> io::Result<()> {
        let mut buf = PooledBuf::acquire(64 + frame.payload.len());
        frame
            .encode(&mut buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut w = self.writer.lock().await;
        w.write_all(&buf).await?;
        w.flush().await
    }

    pub async fn write_frame_unflushed(&self, frame: &MuxFrame, flush: bool) -> io::Result<()> {
        let mut buf = PooledBuf::acquire(64 + frame.payload.len());
        frame
            .encode(&mut buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut w = self.writer.lock().await;
        w.write_all(&buf).await?;
        if flush {
            w.flush().await?;
        }
        Ok(())
    }

    pub async fn shutdown_writer(&self) -> io::Result<()> {
        let mut w = self.writer.lock().await;
        w.shutdown().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_xudp_frame_validation_error_messages() {
        // Metadata length < 4 -> exact `"invalid mux metadata length {}"`.
        let short_hdr = [0x00u8, 0x02];
        let err = read_xudp_frame(&mut &short_hdr[..]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "invalid mux metadata length 2");

        // Unknown status byte -> exact `"invalid mux status {}"`.
        let bad_status = [0x00u8, 0x04, 0x00, 0x01, 0x09, 0x00];
        let err = read_xudp_frame(&mut &bad_status[..]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "invalid mux status 9");

        // Split writer behind tokio::sync::Mutex roundtrip.
        let (a, b) = tokio::io::duplex(4096);
        let ta = XudpSplitTransport::new(a);
        let tb = XudpSplitTransport::new(b);
        let frame = MuxFrame::keep_alive();
        ta.write_frame(&frame).await.unwrap();
        let got = tb.read_frame().await.unwrap().unwrap();
        assert_eq!(got, frame);
    }
}
