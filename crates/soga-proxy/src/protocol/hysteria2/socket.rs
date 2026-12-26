use std::collections::VecDeque;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use dashmap::DashMap;
use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rand::RngCore;
use soga_crypto::aead::blake2b_256;

use crate::transport::proxy_protocol::{ParseStatus, try_parse_proxy_header};

/// Minimum Salamander obfuscation pre-shared key length.
pub const SALAMANDER_MIN_PSK_LEN: usize = 4;

/// 8-byte per-packet Salamander salt prefix length.
pub const SALAMANDER_SALT_LEN: usize = 8;

/// Idle expiration window for cached UDP Proxy Protocol `wire_addr <-> real_peer` bindings.
const PP_CACHE_IDLE_TTL: Duration = Duration::from_secs(300);

/// Maximum cached UDP Proxy Protocol peer mappings before evicting stale/oldest entries.
const PP_CACHE_MAX_ENTRIES: usize = 8192;

/// XORs `data` in place with the 32-byte `BLAKE2b-256(psk || salt)` Salamander keystream.
#[inline]
pub fn apply_salamander_xor(psk: &[u8], salt: &[u8; SALAMANDER_SALT_LEN], data: &mut [u8]) {
    let key32 = blake2b_256(&[psk, salt]);
    let mut chunks = data.chunks_exact_mut(32);
    for chunk in &mut chunks {
        for i in 0..32 {
            chunk[i] ^= key32[i];
        }
    }
    let rem = chunks.into_remainder();
    for (i, byte) in rem.iter_mut().enumerate() {
        *byte ^= key32[i];
    }
}

/// Obfuscates `plain` into `[8B salt || plain ^ BLAKE2b-256(psk || salt)]`.
pub fn salamander_obfuscate(
    psk: &[u8],
    salt: &[u8; SALAMANDER_SALT_LEN],
    plain: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(SALAMANDER_SALT_LEN + plain.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(plain);
    apply_salamander_xor(psk, salt, &mut out[SALAMANDER_SALT_LEN..]);
    out
}

/// Deobfuscates a Salamander wire UDP packet (`len > 8`), returning the recovered QUIC payload.
pub fn salamander_deobfuscate(psk: &[u8], wire: &[u8]) -> Option<Vec<u8>> {
    if wire.len() <= SALAMANDER_SALT_LEN {
        return None;
    }
    let mut salt = [0u8; SALAMANDER_SALT_LEN];
    salt.copy_from_slice(&wire[..SALAMANDER_SALT_LEN]);
    let mut out = wire[SALAMANDER_SALT_LEN..].to_vec();
    apply_salamander_xor(psk, &salt, &mut out);
    Some(out)
}

/// Deobfuscates `buf[..len]` in place, shifting the plaintext to `buf[..len - 8]`.
fn deobfuscate_slice_in_place(psk: &[u8], buf: &mut [u8], len: usize) -> Option<usize> {
    if len <= SALAMANDER_SALT_LEN || len > buf.len() {
        return None;
    }
    let mut salt = [0u8; SALAMANDER_SALT_LEN];
    salt.copy_from_slice(&buf[..SALAMANDER_SALT_LEN]);
    let plain_len = len - SALAMANDER_SALT_LEN;
    buf.copy_within(SALAMANDER_SALT_LEN..len, 0);
    apply_salamander_xor(psk, &salt, &mut buf[..plain_len]);
    Some(plain_len)
}

fn evict_pp_map_if_full(map: &DashMap<SocketAddr, (SocketAddr, Instant)>, now: Instant) {
    if map.len() < PP_CACHE_MAX_ENTRIES {
        return;
    }
    map.retain(|_, (_, ts)| now.saturating_duration_since(*ts) < PP_CACHE_IDLE_TTL);
    while map.len() >= PP_CACHE_MAX_ENTRIES {
        let oldest_key = map
            .iter()
            .min_by_key(|entry| entry.value().1)
            .map(|entry| *entry.key());
        let Some(k) = oldest_key else {
            break;
        };
        map.remove(&k);
    }
}

/// Compacts decoded GRO segments `(payload, effective_addr)` into one or more Quinn-compatible
/// `(packed_bytes, stride, effective_addr)` runs.
///
/// Within each run, all non-final segments have uniform length `stride` and the final tail segment
/// has length `<= stride`, matching `buf[..len].chunks(stride)`.
fn pack_gro_runs(decoded: Vec<(Vec<u8>, SocketAddr)>) -> Vec<(Vec<u8>, usize, SocketAddr)> {
    let mut runs: Vec<(Vec<u8>, usize, SocketAddr)> = Vec::new();
    let mut current: Option<(Vec<u8>, usize, SocketAddr, bool)> = None;

    for (seg, addr) in decoded {
        if seg.is_empty() {
            continue;
        }
        match current {
            None => {
                let stride = seg.len();
                current = Some((seg, stride, addr, false));
            }
            Some((ref mut bytes, stride, cur_addr, ref mut has_short_tail))
                if !*has_short_tail && addr == cur_addr && seg.len() <= stride =>
            {
                if seg.len() < stride {
                    *has_short_tail = true;
                }
                bytes.extend_from_slice(&seg);
            }
            Some((bytes, stride, cur_addr, _)) => {
                runs.push((bytes, stride, cur_addr));
                let next_stride = seg.len();
                current = Some((seg, next_stride, addr, false));
            }
        }
    }

    if let Some((bytes, stride, cur_addr, _)) = current {
        runs.push((bytes, stride, cur_addr));
    }
    runs
}

/// GSO/GRO-aware Salamander UDP socket implementing [`quinn::AsyncUdpSocket`],
/// with optional Proxy Protocol v1/v2 UDP header stripping and `wire_addr -> real_peer` session caching.
///
/// When `obfs_psk` is `None` and Proxy Protocol is disabled, passes all datagrams directly through
/// to the inner runtime socket with zero overhead.
pub struct SalamanderUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    obfs_psk: Option<Arc<[u8]>>,
    udp_proxy_protocol: bool,
    force_proxy_protocol: bool,
    pp_peer_to_wire: DashMap<SocketAddr, (SocketAddr, Instant)>,
    pp_wire_to_peer: DashMap<SocketAddr, (SocketAddr, Instant)>,
    pending_recv: Mutex<VecDeque<(Vec<u8>, RecvMeta)>>,
    salt_counter: AtomicU64,
    salt_secret: u64,
}

impl fmt::Debug for SalamanderUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderUdpSocket")
            .field("obfuscated", &self.obfs_psk.is_some())
            .field("udp_proxy_protocol", &self.udp_proxy_protocol)
            .field("force_proxy_protocol", &self.force_proxy_protocol)
            .finish()
    }
}

impl SalamanderUdpSocket {
    /// Binds a non-blocking UDP socket at `bind_addr` and wraps it for `quinn::Endpoint`.
    pub fn bind(bind_addr: SocketAddr, obfs_password: Option<&str>) -> Result<Arc<Self>> {
        Self::bind_with_options(bind_addr, obfs_password, false, false)
    }

    /// Binds a non-blocking UDP socket at `bind_addr` with `SO_REUSEPORT`, dual-stack IPv6,
    /// optional Salamander obfuscation, and optional UDP Proxy Protocol v1/v2 stripping.
    pub fn bind_with_options(
        bind_addr: SocketAddr,
        obfs_password: Option<&str>,
        udp_proxy_protocol: bool,
        force_proxy_protocol: bool,
    ) -> Result<Arc<Self>> {
        let sock = socket2::Socket::new(
            socket2::Domain::for_address(bind_addr),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        let _ = sock.set_reuse_address(true);
        #[cfg(unix)]
        {
            let _ = sock.set_reuse_port(true);
        }
        if bind_addr.is_ipv6() && bind_addr.ip().is_unspecified() {
            let _ = sock.set_only_v6(false);
        }
        sock.set_nonblocking(true)?;
        sock.bind(&bind_addr.into())?;
        let std_sock: std::net::UdpSocket = sock.into();
        Self::wrap_std_with_options(
            std_sock,
            obfs_password,
            udp_proxy_protocol,
            force_proxy_protocol,
        )
    }

    /// Wraps an existing `std::net::UdpSocket` with optional Salamander obfuscation.
    pub fn wrap_std(
        std_sock: std::net::UdpSocket,
        obfs_password: Option<&str>,
    ) -> Result<Arc<Self>> {
        Self::wrap_std_with_options(std_sock, obfs_password, false, false)
    }

    /// Wraps an existing `std::net::UdpSocket` with optional Salamander obfuscation and UDP Proxy Protocol.
    pub fn wrap_std_with_options(
        std_sock: std::net::UdpSocket,
        obfs_password: Option<&str>,
        udp_proxy_protocol: bool,
        force_proxy_protocol: bool,
    ) -> Result<Arc<Self>> {
        std_sock.set_nonblocking(true)?;
        let inner = quinn::default_runtime()
            .ok_or_else(|| anyhow::anyhow!("no quinn async runtime active"))?
            .wrap_udp_socket(std_sock)?;
        Self::wrap_inner_with_options(
            inner,
            obfs_password,
            udp_proxy_protocol,
            force_proxy_protocol,
        )
    }

    fn wrap_inner_with_options(
        inner: Arc<dyn AsyncUdpSocket>,
        obfs_password: Option<&str>,
        udp_proxy_protocol: bool,
        force_proxy_protocol: bool,
    ) -> Result<Arc<Self>> {
        let obfs_psk = match obfs_password.map(str::trim).filter(|s| !s.is_empty()) {
            None => None,
            Some(pw) if pw.eq_ignore_ascii_case("plain") => None,
            Some(pw) => {
                if pw.len() < SALAMANDER_MIN_PSK_LEN {
                    bail!("PSK must be at least {SALAMANDER_MIN_PSK_LEN} bytes");
                }
                Some(Arc::<[u8]>::from(pw.as_bytes()))
            }
        };

        let mut rng = rand::rngs::OsRng;
        let init_ctr = rng.next_u64();
        let salt_secret = rng.next_u64() | 1;

        Ok(Arc::new(Self {
            inner,
            obfs_psk,
            udp_proxy_protocol: udp_proxy_protocol || force_proxy_protocol,
            force_proxy_protocol,
            pp_peer_to_wire: DashMap::new(),
            pp_wire_to_peer: DashMap::new(),
            pending_recv: Mutex::new(VecDeque::new()),
            salt_counter: AtomicU64::new(init_ctr),
            salt_secret,
        }))
    }

    #[inline]
    fn pp_enabled(&self) -> bool {
        self.udp_proxy_protocol || self.force_proxy_protocol
    }

    fn record_pp_mapping(&self, real_peer: SocketAddr, wire_peer: SocketAddr) {
        let now = Instant::now();
        evict_pp_map_if_full(&self.pp_wire_to_peer, now);
        self.pp_wire_to_peer.insert(wire_peer, (real_peer, now));

        if real_peer != wire_peer {
            evict_pp_map_if_full(&self.pp_peer_to_wire, now);
            self.pp_peer_to_wire.insert(real_peer, (wire_peer, now));
        }
    }

    fn lookup_cached_pp_peer(&self, wire_peer: SocketAddr) -> Option<SocketAddr> {
        let now = Instant::now();
        let real_peer = {
            let mut entry = self.pp_wire_to_peer.get_mut(&wire_peer)?;
            if now.saturating_duration_since(entry.1) >= PP_CACHE_IDLE_TTL {
                drop(entry);
                self.pp_wire_to_peer.remove(&wire_peer);
                return None;
            }
            entry.1 = now;
            entry.0
        };
        if real_peer != wire_peer
            && let Some(mut rev) = self.pp_peer_to_wire.get_mut(&real_peer)
        {
            rev.1 = now;
        }
        Some(real_peer)
    }

    #[inline]
    fn resolve_wire_destination(&self, dst: SocketAddr) -> SocketAddr {
        if !self.pp_enabled() {
            return dst;
        }
        let now = Instant::now();
        if let Some(entry) = self.pp_peer_to_wire.get(&dst) {
            let (wire, ts) = *entry.value();
            drop(entry);
            if now.saturating_duration_since(ts) < PP_CACHE_IDLE_TTL {
                return wire;
            }
            self.pp_peer_to_wire.remove(&dst);
        }
        dst
    }

    /// Processes a single datagram in `buf[..len]` in place:
    /// 1. Strips Proxy Protocol v1/v2 header if present (recording `wire_addr -> real_peer`),
    ///    or resolves subsequent bare QUIC packets from `wire_addr` via the authenticated PP cache;
    /// 2. Deobfuscates Salamander payload if `obfs_psk` is configured.
    /// Returns `(new_len, effective_peer_addr)` or `None` if the packet must be dropped.
    fn process_incoming_datagram(
        &self,
        buf: &mut [u8],
        mut len: usize,
        wire_addr: SocketAddr,
    ) -> Option<(usize, SocketAddr)> {
        if len == 0 || len > buf.len() {
            return None;
        }
        let mut effective_addr = wire_addr;

        if self.pp_enabled() {
            let parse_res = try_parse_proxy_header(&buf[..len]);
            let is_not_pp = matches!(&parse_res, Ok(ParseStatus::NotProxyProtocol));
            if let Ok(ParseStatus::Complete { header, consumed }) = parse_res {
                if consumed >= len {
                    return None;
                }
                if let Some(src) = header.source {
                    effective_addr = src;
                    self.record_pp_mapping(src, wire_addr);
                } else if let Some(cached_peer) = self.lookup_cached_pp_peer(wire_addr) {
                    effective_addr = cached_peer;
                }
                let rem = len - consumed;
                buf.copy_within(consumed..len, 0);
                len = rem;
            } else if let Some(cached_peer) = self.lookup_cached_pp_peer(wire_addr) {
                effective_addr = cached_peer;
            } else if !self.force_proxy_protocol && is_not_pp {
                // Bare UDP datagrams from uncached peers are allowed when `force_proxy_protocol == false`.
            } else {
                return None;
            }
        }

        if let Some(ref psk) = self.obfs_psk {
            let plain_len = deobfuscate_slice_in_place(psk, buf, len)?;
            Some((plain_len, effective_addr))
        } else {
            Some((len, effective_addr))
        }
    }

    #[inline]
    fn next_salt(&self) -> [u8; SALAMANDER_SALT_LEN] {
        // SplitMix64 bijection over monotonic atomic counter seeded from OsRng:
        // lock-free, never repeats within 2^64 packets, and indistinguishable from random 8B salts.
        let mut z = self
            .salt_counter
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(self.salt_secret);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        z.to_le_bytes()
    }
}

impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let destination = self.resolve_wire_destination(transmit.destination);
        let Some(ref psk) = self.obfs_psk else {
            if destination == transmit.destination {
                return self.inner.try_send(transmit);
            }
            let remapped = Transmit {
                destination,
                ecn: transmit.ecn,
                contents: transmit.contents,
                segment_size: transmit.segment_size,
                src_ip: transmit.src_ip,
            };
            return self.inner.try_send(&remapped);
        };

        if let Some(seg_size) = transmit.segment_size
            && seg_size > 0
            && transmit.contents.len() > seg_size
        {
            // Linux GSO batch segmentation: each QUIC segment gets its own 8B salt!
            let num_segs = transmit.contents.len().div_ceil(seg_size);
            let mut obf_batch =
                Vec::with_capacity(transmit.contents.len() + num_segs * SALAMANDER_SALT_LEN);
            for seg in transmit.contents.chunks(seg_size) {
                let salt = self.next_salt();
                obf_batch.extend_from_slice(&salt);
                let start = obf_batch.len();
                obf_batch.extend_from_slice(seg);
                apply_salamander_xor(psk, &salt, &mut obf_batch[start..]);
            }
            let obf_transmit = Transmit {
                destination,
                ecn: transmit.ecn,
                contents: &obf_batch,
                segment_size: Some(seg_size + SALAMANDER_SALT_LEN),
                src_ip: transmit.src_ip,
            };
            return self.inner.try_send(&obf_transmit);
        }

        let salt = self.next_salt();
        let obf = salamander_obfuscate(psk, &salt, transmit.contents);
        let obf_transmit = Transmit {
            destination,
            ecn: transmit.ecn,
            contents: &obf,
            segment_size: transmit.segment_size.map(|s| s + SALAMANDER_SALT_LEN),
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&obf_transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if self.obfs_psk.is_none() && !self.pp_enabled() {
            return self.inner.poll_recv(cx, bufs, meta);
        }

        let slot_cap = bufs.len().min(meta.len());
        if slot_cap == 0 {
            return Poll::Ready(Ok(0));
        }

        {
            let mut pending = self.pending_recv.lock();
            if !pending.is_empty() {
                let mut drained = 0usize;
                while drained < slot_cap {
                    let Some((bytes, m)) = pending.pop_front() else {
                        break;
                    };
                    let copy_len = bytes.len().min(bufs[drained].len());
                    bufs[drained][..copy_len].copy_from_slice(&bytes[..copy_len]);
                    meta[drained] = RecvMeta {
                        len: copy_len,
                        stride: m.stride.min(copy_len.max(1)),
                        ..m
                    };
                    drained += 1;
                }
                if drained > 0 {
                    return Poll::Ready(Ok(drained));
                }
            }
        }

        loop {
            let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
            if count == 0 {
                return Poll::Ready(Ok(0));
            }

            let mut out_idx = 0usize;
            for idx in 0..count {
                let m = meta[idx];
                if m.stride > 0 && m.len > m.stride && !self.pp_enabled() {
                    // GRO multi-segment buffer (non-PP Salamander fast path): deobfuscate each segment
                    // in place, preserving any shorter final tail segment (`seg_len <= m.stride`).
                    let Some(ref psk) = self.obfs_psk else {
                        unreachable!();
                    };
                    if m.stride <= SALAMANDER_SALT_LEN {
                        continue;
                    }
                    let new_stride = m.stride - SALAMANDER_SALT_LEN;
                    let mut read_off = 0usize;
                    let mut write_off = 0usize;
                    let mut valid_any = false;
                    while read_off < m.len {
                        let seg_len = (m.len - read_off).min(m.stride);
                        if seg_len > SALAMANDER_SALT_LEN {
                            let mut salt = [0u8; SALAMANDER_SALT_LEN];
                            salt.copy_from_slice(
                                &bufs[idx][read_off..read_off + SALAMANDER_SALT_LEN],
                            );
                            let plain_len = seg_len - SALAMANDER_SALT_LEN;
                            bufs[idx].copy_within(
                                read_off + SALAMANDER_SALT_LEN..read_off + seg_len,
                                write_off,
                            );
                            apply_salamander_xor(
                                psk,
                                &salt,
                                &mut bufs[idx][write_off..write_off + plain_len],
                            );
                            write_off += plain_len;
                            valid_any = true;
                        }
                        read_off += seg_len;
                    }
                    if valid_any {
                        if out_idx != idx {
                            let (left, right) = bufs.split_at_mut(idx);
                            left[out_idx][..write_off].copy_from_slice(&right[0][..write_off]);
                        }
                        meta[out_idx] = RecvMeta {
                            len: write_off,
                            stride: new_stride.min(write_off),
                            ..m
                        };
                        out_idx += 1;
                    }
                } else if m.stride > 0 && m.len > m.stride && self.pp_enabled() {
                    // GRO multi-segment buffer with Proxy Protocol enabled: decode all segments
                    // (including shorter final tail segments `< m.stride`) and compact into valid GRO runs.
                    let mut read_off = 0usize;
                    let mut decoded = Vec::new();
                    let mut tmp = Vec::new();
                    while read_off < m.len {
                        let seg_len = (m.len - read_off).min(m.stride);
                        tmp.clear();
                        tmp.extend_from_slice(&bufs[idx][read_off..read_off + seg_len]);
                        if let Some((plain_len, parsed_addr)) =
                            self.process_incoming_datagram(&mut tmp, seg_len, m.addr)
                        {
                            decoded.push((tmp[..plain_len].to_vec(), parsed_addr));
                        }
                        read_off += seg_len;
                    }

                    let mut runs = pack_gro_runs(decoded).into_iter();
                    if let Some((first_bytes, first_stride, first_addr)) = runs.next() {
                        let write_len = first_bytes.len().min(bufs[out_idx].len());
                        bufs[out_idx][..write_len].copy_from_slice(&first_bytes[..write_len]);
                        meta[out_idx] = RecvMeta {
                            addr: first_addr,
                            len: write_len,
                            stride: first_stride.min(write_len.max(1)),
                            ..m
                        };
                        out_idx += 1;

                        let mut pending = self.pending_recv.lock();
                        for (extra_bytes, extra_stride, extra_addr) in runs {
                            let extra_len = extra_bytes.len();
                            pending.push_back((
                                extra_bytes,
                                RecvMeta {
                                    addr: extra_addr,
                                    len: extra_len,
                                    stride: extra_stride,
                                    ..m
                                },
                            ));
                        }
                    }
                } else if let Some((plain_len, eff_addr)) =
                    self.process_incoming_datagram(&mut bufs[idx], m.len, m.addr)
                {
                    if out_idx != idx {
                        let (left, right) = bufs.split_at_mut(idx);
                        left[out_idx][..plain_len].copy_from_slice(&right[0][..plain_len]);
                    }
                    meta[out_idx] = RecvMeta {
                        addr: eff_addr,
                        len: plain_len,
                        stride: plain_len,
                        ..m
                    };
                    out_idx += 1;
                }
            }

            if out_idx < slot_cap {
                let mut pending = self.pending_recv.lock();
                while out_idx < slot_cap {
                    let Some((bytes, m)) = pending.pop_front() else {
                        break;
                    };
                    let copy_len = bytes.len().min(bufs[out_idx].len());
                    bufs[out_idx][..copy_len].copy_from_slice(&bytes[..copy_len]);
                    meta[out_idx] = RecvMeta {
                        len: copy_len,
                        stride: m.stride.min(copy_len.max(1)),
                        ..m
                    };
                    out_idx += 1;
                }
            }

            if out_idx > 0 {
                return Poll::Ready(Ok(out_idx));
            }
            // All received packets were dropped (e.g. malformed noise or uncached non-PP with force_proxy_protocol); poll again.
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        if self.obfs_psk.is_some() {
            1
        } else {
            self.inner.max_transmit_segments()
        }
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use super::*;

    #[derive(Debug)]
    struct MockGroUdpSocket {
        local: SocketAddr,
        max_rx_segs: usize,
        rx_queue: Mutex<VecDeque<(Vec<u8>, RecvMeta)>>,
    }

    #[derive(Debug)]
    struct NoopUdpPoller;

    impl UdpPoller for NoopUdpPoller {
        fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncUdpSocket for MockGroUdpSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(NoopUdpPoller)
        }

        fn try_send(&self, _transmit: &Transmit) -> io::Result<()> {
            Ok(())
        }

        fn poll_recv(
            &self,
            _cx: &mut Context,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let mut q = self.rx_queue.lock();
            let Some((data, m)) = q.pop_front() else {
                return Poll::Pending;
            };
            bufs[0][..data.len()].copy_from_slice(&data);
            meta[0] = m;
            Poll::Ready(Ok(1))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local)
        }

        fn max_receive_segments(&self) -> usize {
            self.max_rx_segs
        }
    }

    fn build_ppv2_udp_header(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
        let (SocketAddr::V4(s4), SocketAddr::V4(d4)) = (src, dst) else {
            panic!("ipv4 test helper");
        };
        let mut hdr = Vec::with_capacity(28);
        hdr.extend_from_slice(b"\r\n\r\n\x00\r\nQUIT\n");
        hdr.push(0x21); // v2 | PROXY
        hdr.push(0x12); // AF_INET | DGRAM
        hdr.extend_from_slice(&12u16.to_be_bytes());
        hdr.extend_from_slice(&s4.ip().octets());
        hdr.extend_from_slice(&d4.ip().octets());
        hdr.extend_from_slice(&s4.port().to_be_bytes());
        hdr.extend_from_slice(&d4.port().to_be_bytes());
        hdr
    }

    #[tokio::test]
    async fn test_salamander_gro_pp_tail_segment_and_first_packet_only_force_pp_cache() {
        let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let nginx_wire_addr: SocketAddr = "127.0.0.1:51000".parse().unwrap();
        let attacker_wire_addr: SocketAddr = "127.0.0.1:59999".parse().unwrap();
        let real_client_addr: SocketAddr = "198.51.100.42:60123".parse().unwrap();
        let psk = b"gro-pp-salamander-key";

        let mock = Arc::new(MockGroUdpSocket {
            local: server_addr,
            max_rx_segs: 64,
            rx_queue: Mutex::new(VecDeque::new()),
        });
        let sock = SalamanderUdpSocket::wrap_inner_with_options(
            Arc::clone(&mock) as Arc<dyn AsyncUdpSocket>,
            Some("gro-pp-salamander-key"),
            true,
            true,
        )
        .unwrap();

        // (#84) `max_receive_segments()` must preserve inner GRO segment count (64), NOT return 1!
        assert_eq!(sock.max_receive_segments(), 64);

        let pp_hdr = build_ppv2_udp_header(real_client_addr, server_addr);

        // 1. GRO batch of 3 PP+Salamander segments where the 3rd tail segment is shorter than `stride`!
        let p1 = vec![0xA1u8; 100];
        let p2 = vec![0xB2u8; 100];
        let p3_tail = vec![0xC3u8; 45]; // < 100!

        let mut seg1 = pp_hdr.clone();
        seg1.extend_from_slice(&salamander_obfuscate(psk, &[1; 8], &p1));
        let wire_stride = seg1.len(); // 28 + 8 + 100 = 136

        let mut seg2 = pp_hdr.clone();
        seg2.extend_from_slice(&salamander_obfuscate(psk, &[2; 8], &p2));
        assert_eq!(seg2.len(), wire_stride);

        let mut seg3 = pp_hdr.clone();
        seg3.extend_from_slice(&salamander_obfuscate(psk, &[3; 8], &p3_tail));
        assert!(seg3.len() < wire_stride);

        let mut gro_buf = Vec::new();
        gro_buf.extend_from_slice(&seg1);
        gro_buf.extend_from_slice(&seg2);
        gro_buf.extend_from_slice(&seg3);
        let gro_len = gro_buf.len();

        mock.rx_queue.lock().push_back((
            gro_buf,
            RecvMeta {
                addr: nginx_wire_addr,
                len: gro_len,
                stride: wire_stride,
                ecn: None,
                dst_ip: None,
            },
        ));

        let mut raw0 = vec![0u8; 4096];
        let mut raw1 = vec![0u8; 4096];
        let mut meta = [RecvMeta::default(); 2];
        let n = poll_fn(|cx| {
            let mut slices = [IoSliceMut::new(&mut raw0), IoSliceMut::new(&mut raw1)];
            sock.poll_recv(cx, &mut slices, &mut meta)
        })
        .await
        .unwrap();

        assert_eq!(n, 1);
        assert_eq!(meta[0].addr, real_client_addr);
        assert_eq!(meta[0].stride, 100);
        assert_eq!(meta[0].len, 245); // 100 + 100 + 45 tail preserved!
        let chunks: Vec<&[u8]> = raw0[..meta[0].len].chunks(meta[0].stride).collect();
        assert_eq!(chunks, vec![&p1[..], &p2[..], &p3_tail[..]]);

        // 2. (#116) Unauthenticated `attacker_wire_addr` sending bare packet WITHOUT PP header is dropped,
        //    while subsequent bare packet #2 from already-authenticated `nginx_wire_addr` WITHOUT PP header
        //    hits `pp_wire_to_peer` cache, maps to `real_client_addr`, and succeeds under `force_proxy_protocol = true`!
        let attacker_bare = salamander_obfuscate(psk, &[8; 8], b"forged");
        let legit_bare_pkt2 = salamander_obfuscate(psk, &[9; 8], b"nginx-second-quic-packet");
        mock.rx_queue.lock().push_back((
            attacker_bare.clone(),
            RecvMeta {
                addr: attacker_wire_addr,
                len: attacker_bare.len(),
                stride: attacker_bare.len(),
                ecn: None,
                dst_ip: None,
            },
        ));
        mock.rx_queue.lock().push_back((
            legit_bare_pkt2.clone(),
            RecvMeta {
                addr: nginx_wire_addr,
                len: legit_bare_pkt2.len(),
                stride: legit_bare_pkt2.len(),
                ecn: None,
                dst_ip: None,
            },
        ));

        let n2 = poll_fn(|cx| {
            let mut slices = [IoSliceMut::new(&mut raw0), IoSliceMut::new(&mut raw1)];
            sock.poll_recv(cx, &mut slices, &mut meta)
        })
        .await
        .unwrap();
        assert_eq!(n2, 1);
        assert_eq!(meta[0].addr, real_client_addr);
        assert_eq!(&raw0[..meta[0].len], b"nginx-second-quic-packet");
        assert_eq!(sock.resolve_wire_destination(real_client_addr), nginx_wire_addr);
    }
}
