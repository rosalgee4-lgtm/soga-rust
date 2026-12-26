use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};

use anyhow::{Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use parking_lot::Mutex;
use rand::Rng;
use tokio::sync::mpsc;

use crate::protocol::hysteria2::varint::{
    MAX_ADDR_LEN, decode_varint_slice, encode_varint, varint_len,
};
use crate::{AsyncDatagram, BoxDatagram, BoxFuture, ConnectionMeta, InboundOutcome, TargetAddr};

const DEFAULT_MAX_DATAGRAM_PAYLOAD: usize = 1200;
const MAX_REASSEMBLED_UDP_BYTES: usize = 65_535;

/// Wire Hysteria2 QUIC Unreliable Datagram packet:
/// `[session_id: u32 BE][pkt_id: u16 BE][frag_id: u8][frag_count: u8][addr_len: varint][addr][payload]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HysteriaUdpPacket {
    pub session_id: u32,
    pub pkt_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: String,
    pub payload: Bytes,
}

impl HysteriaUdpPacket {
    pub fn header_len(&self) -> Result<usize> {
        let alen = self.addr.len();
        if alen == 0 || alen > MAX_ADDR_LEN {
            bail!("invalid address length");
        }
        Ok(4 + 2 + 1 + 1 + varint_len(alen as u64)? + alen)
    }

    pub fn total_len(&self) -> Result<usize> {
        Ok(self.header_len()? + self.payload.len())
    }

    pub fn encode(&self) -> Result<Bytes> {
        let total = self.total_len()?;
        let mut out = BytesMut::with_capacity(total);
        out.put_u32(self.session_id);
        out.put_u16(self.pkt_id);
        out.put_u8(self.frag_id);
        out.put_u8(self.frag_count);
        encode_varint(self.addr.len() as u64, &mut out)?;
        out.put_slice(self.addr.as_bytes());
        out.put_slice(&self.payload);
        Ok(out.freeze())
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < 10 {
            bail!("hysteria2 udp datagram too short: {}", raw.len());
        }
        let session_id = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let pkt_id = u16::from_be_bytes([raw[4], raw[5]]);
        let frag_id = raw[6];
        let frag_count = raw[7];
        if frag_count == 0 {
            bail!("hysteria2 udp datagram has frag_count=0");
        }
        let (addr_len_u64, vlen) = decode_varint_slice(&raw[8..])?;
        let addr_len = addr_len_u64 as usize;
        if addr_len == 0 || addr_len > MAX_ADDR_LEN {
            bail!("invalid address length");
        }
        let addr_start = 8 + vlen;
        let payload_start = addr_start + addr_len;
        if raw.len() <= payload_start {
            bail!("invalid message length");
        }
        let addr = std::str::from_utf8(&raw[addr_start..payload_start])?.to_string();
        let payload = Bytes::copy_from_slice(&raw[payload_start..]);
        Ok(Self {
            session_id,
            pkt_id,
            frag_id,
            frag_count,
            addr,
            payload,
        })
    }
}

/// Splits an oversized [`HysteriaUdpPacket`] into `<= max_datagram_size` fragments.
pub fn fragment_udp_packet(
    pkt: &HysteriaUdpPacket,
    max_datagram_size: usize,
) -> Result<Vec<HysteriaUdpPacket>> {
    let hdr_len = pkt.header_len()?;
    if hdr_len + pkt.payload.len() <= max_datagram_size {
        let mut single = pkt.clone();
        single.frag_id = 0;
        single.frag_count = 1;
        return Ok(vec![single]);
    }
    if max_datagram_size <= hdr_len {
        bail!(
            "quic max_datagram_size {max_datagram_size} smaller than hysteria2 udp header {hdr_len}"
        );
    }
    let max_chunk = max_datagram_size - hdr_len;
    let num_frags = pkt.payload.len().div_ceil(max_chunk);
    if num_frags > u8::MAX as usize {
        bail!("udp packet requires too many fragments: {num_frags}");
    }
    let frag_count = num_frags as u8;
    let pkt_id = if pkt.pkt_id == 0 {
        rand::thread_rng().gen_range(1..=u16::MAX)
    } else {
        pkt.pkt_id
    };

    let mut out = Vec::with_capacity(num_frags);
    let mut off = 0usize;
    let mut fid = 0u8;
    while off < pkt.payload.len() {
        let end = (off + max_chunk).min(pkt.payload.len());
        out.push(HysteriaUdpPacket {
            session_id: pkt.session_id,
            pkt_id,
            frag_id: fid,
            frag_count,
            addr: pkt.addr.clone(),
            payload: pkt.payload.slice(off..end),
        });
        off = end;
        fid += 1;
    }
    Ok(out)
}

/// Per-session Hysteria2 UDP fragment reassembler.
#[derive(Debug, Default)]
pub struct UdpDefragmenter {
    current_pkt_id: u16,
    slots: Vec<Option<HysteriaUdpPacket>>,
    received_count: u8,
    total_bytes: usize,
}

impl UdpDefragmenter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds an incoming fragment; returns `Some(reassembled)` when complete.
    pub fn feed(&mut self, mut frag: HysteriaUdpPacket) -> Option<HysteriaUdpPacket> {
        if frag.frag_count <= 1 {
            frag.frag_id = 0;
            frag.frag_count = 1;
            return Some(frag);
        }
        if frag.frag_id >= frag.frag_count {
            return None;
        }

        let idx = frag.frag_id as usize;
        let expected_slots = frag.frag_count as usize;

        if self.current_pkt_id != frag.pkt_id || self.slots.len() != expected_slots {
            self.current_pkt_id = frag.pkt_id;
            self.slots.clear();
            self.slots.resize(expected_slots, None);
            self.total_bytes = frag.payload.len();
            if self.total_bytes > MAX_REASSEMBLED_UDP_BYTES {
                self.slots.clear();
                return None;
            }
            self.slots[idx] = Some(frag);
            self.received_count = 1;
            return None;
        }

        if self.slots[idx].is_some() {
            return None;
        }
        let next_total = self.total_bytes.saturating_add(frag.payload.len());
        if next_total > MAX_REASSEMBLED_UDP_BYTES {
            self.slots.clear();
            self.received_count = 0;
            self.total_bytes = 0;
            return None;
        }

        self.total_bytes = next_total;
        self.slots[idx] = Some(frag);
        self.received_count += 1;

        if usize::from(self.received_count) != expected_slots {
            return None;
        }

        let mut combined = BytesMut::with_capacity(self.total_bytes);
        let mut addr = String::new();
        let mut session_id = 0u32;
        let pkt_id = self.current_pkt_id;

        for (i, slot) in self.slots.iter_mut().enumerate() {
            let part = slot.take()?;
            if i == 0 {
                addr = part.addr;
                session_id = part.session_id;
            }
            combined.put_slice(&part.payload);
        }
        self.slots.clear();
        self.received_count = 0;
        self.total_bytes = 0;

        Some(HysteriaUdpPacket {
            session_id,
            pkt_id,
            frag_id: 0,
            frag_count: 1,
            addr,
            payload: combined.freeze(),
        })
    }
}

/// Bidirectional [`AsyncDatagram`] session over Hysteria2 QUIC Unreliable Datagrams.
pub struct Hysteria2UdpSession {
    conn: quinn::Connection,
    session_id: u32,
    next_pkt_id: AtomicU16,
    rx: tokio::sync::Mutex<mpsc::Receiver<HysteriaUdpPacket>>,
    defrag: Mutex<UdpDefragmenter>,
    closed: AtomicBool,
    on_drop: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl Hysteria2UdpSession {
    pub fn new(
        conn: quinn::Connection,
        session_id: u32,
        rx: mpsc::Receiver<HysteriaUdpPacket>,
        on_drop: Option<Box<dyn FnOnce() + Send + Sync>>,
    ) -> Self {
        Self {
            conn,
            session_id,
            next_pkt_id: AtomicU16::new(1),
            rx: tokio::sync::Mutex::new(rx),
            defrag: Mutex::new(UdpDefragmenter::new()),
            closed: AtomicBool::new(false),
            on_drop,
        }
    }

    #[inline]
    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    fn alloc_pkt_id(&self) -> u16 {
        loop {
            let id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }
}

impl Drop for Hysteria2UdpSession {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let Some(cb) = self.on_drop.take() {
            cb();
        }
    }
}

impl AsyncDatagram for Hysteria2UdpSession {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "hysteria2 udp session closed",
                ));
            }
            if payload.is_empty() {
                return Ok(0);
            }

            let pkt = HysteriaUdpPacket {
                session_id: self.session_id,
                pkt_id: self.alloc_pkt_id(),
                frag_id: 0,
                frag_count: 1,
                addr: target.to_string(),
                payload: Bytes::copy_from_slice(payload),
            };

            let max_dgram = self
                .conn
                .max_datagram_size()
                .unwrap_or(DEFAULT_MAX_DATAGRAM_PAYLOAD);

            let encoded_full = pkt
                .encode()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

            if encoded_full.len() <= max_dgram {
                match self.conn.send_datagram(encoded_full) {
                    Ok(()) => return Ok(payload.len()),
                    Err(quinn::SendDatagramError::TooLarge) => {
                        // Fall through to dynamic fragmentation below
                    }
                    Err(e) => {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            format!("quinn send_datagram failed: {e}"),
                        ));
                    }
                }
            }

            let effective_mtu = self
                .conn
                .max_datagram_size()
                .unwrap_or(DEFAULT_MAX_DATAGRAM_PAYLOAD)
                .min(max_dgram);
            let frags = fragment_udp_packet(&pkt, effective_mtu)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

            for frag in frags {
                let raw = frag
                    .encode()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                self.conn.send_datagram(raw).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!("quinn send_datagram fragment failed: {e}"),
                    )
                })?;
            }
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            while let Some(frag) = rx.recv().await {
                let complete = self.defrag.lock().feed(frag);
                let Some(pkt) = complete else {
                    continue;
                };
                let Ok(target) = TargetAddr::from_host_port_str(&pkt.addr) else {
                    continue;
                };
                return Ok((pkt.payload, target));
            }
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "hysteria2 quic datagram channel closed",
            ))
        })
    }
}

/// Spawns the server-side QUIC datagram demultiplexer for an authenticated Hysteria2 connection.
pub fn spawn_server_udp_dispatcher(
    conn: quinn::Connection,
    base_meta: ConnectionMeta,
    outcomes_tx: mpsc::Sender<InboundOutcome>,
) {
    let sessions: Arc<DashMap<u32, mpsc::Sender<HysteriaUdpPacket>>> = Arc::new(DashMap::new());

    tokio::spawn(async move {
        while let Ok(raw) = conn.read_datagram().await {
            let Ok(pkt) = HysteriaUdpPacket::decode(&raw) else {
                continue;
            };
            let sid = pkt.session_id;

            if let Some(existing) = sessions.get(&sid) {
                let tx = existing.value().clone();
                drop(existing);
                let _ = tx.try_send(pkt);
                continue;
            }

            let Ok(initial_target) = TargetAddr::from_host_port_str(&pkt.addr) else {
                continue;
            };

            let (tx, rx) = mpsc::channel::<HysteriaUdpPacket>(128);
            let _ = tx.try_send(pkt);
            sessions.insert(sid, tx);

            let sessions_cleanup = Arc::clone(&sessions);
            let udp_sess = Hysteria2UdpSession::new(
                conn.clone(),
                sid,
                rx,
                Some(Box::new(move || {
                    sessions_cleanup.remove(&sid);
                })),
            );

            let mut meta = base_meta.clone();
            meta.network = "udp";
            meta.target = Some(initial_target);

            if outcomes_tx
                .send(InboundOutcome::Datagram {
                    datagram: Box::new(udp_sess) as BoxDatagram,
                    meta,
                })
                .await
                .is_err()
            {
                break;
            }
        }
        sessions.clear();
    });
}
