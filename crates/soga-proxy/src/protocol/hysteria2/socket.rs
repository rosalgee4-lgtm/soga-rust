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
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rand::RngCore;
use soga_crypto::aead::blake2b_256;

use crate::transport::proxy_protocol::try_parse_proxy_header;

/// Minimum Salamander obfuscation pre-shared key length.
pub const SALAMANDER_MIN_PSK_LEN: usize = 4;

/// 8-byte per-packet Salamander salt prefix length.
pub const SALAMANDER_SALT_LEN: usize = 8;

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

/// GSO/GRO-aware Salamander UDP socket implementing [`quinn::AsyncUdpSocket`],
/// with optional Proxy Protocol v1/v2 UDP header stripping.
///
/// When `obfs_psk` is `None` and Proxy Protocol is disabled, passes all datagrams directly through
/// to the inner runtime socket with zero overhead.
pub struct SalamanderUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    obfs_psk: Option<Arc<[u8]>>,
    udp_proxy_protocol: bool,
    force_proxy_protocol: bool,
    pp_peer_to_wire: DashMap<SocketAddr, (SocketAddr, Instant)>,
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

        let runtime = quinn::default_runtime()
            .ok_or_else(|| anyhow::anyhow!("no quinn async runtime active"))?;
        let inner = runtime.wrap_udp_socket(std_sock)?;

        let mut rng = rand::rngs::OsRng;
        let init_ctr = rng.next_u64();
        let salt_secret = rng.next_u64() | 1;

        Ok(Arc::new(Self {
            inner,
            obfs_psk,
            udp_proxy_protocol: udp_proxy_protocol || force_proxy_protocol,
            force_proxy_protocol,
            pp_peer_to_wire: DashMap::new(),
            salt_counter: AtomicU64::new(init_ctr),
            salt_secret,
        }))
    }

    #[inline]
    fn pp_enabled(&self) -> bool {
        self.udp_proxy_protocol || self.force_proxy_protocol
    }

    fn record_pp_mapping(&self, real_peer: SocketAddr, wire_peer: SocketAddr) {
        if real_peer == wire_peer {
            return;
        }
        let now = Instant::now();
        if self.pp_peer_to_wire.len() > 4096 {
            let max_idle = Duration::from_secs(120);
            self.pp_peer_to_wire
                .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < max_idle);
        }
        self.pp_peer_to_wire.insert(real_peer, (wire_peer, now));
    }

    #[inline]
    fn resolve_wire_destination(&self, dst: SocketAddr) -> SocketAddr {
        if !self.pp_enabled() {
            return dst;
        }
        self.pp_peer_to_wire
            .get(&dst)
            .map(|r| r.value().0)
            .unwrap_or(dst)
    }

    /// Processes a single datagram in `buf[..len]` in place:
    /// 1. Strips Proxy Protocol v1/v2 header if enabled (dropping non-PP packets when `force_proxy_protocol`);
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
            match try_parse_proxy_header(&buf[..len]) {
                Ok(crate::transport::proxy_protocol::ParseStatus::Complete {
                    header,
                    consumed,
                }) => {
                    if consumed >= len {
                        return None;
                    }
                    if let Some(src) = header.source {
                        effective_addr = src;
                        self.record_pp_mapping(src, wire_addr);
                    }
                    let rem = len - consumed;
                    buf.copy_within(consumed..len, 0);
                    len = rem;
                }
                Ok(crate::transport::proxy_protocol::ParseStatus::NotProxyProtocol) => {
                    if self.force_proxy_protocol {
                        return None;
                    }
                }
                Ok(crate::transport::proxy_protocol::ParseStatus::NeedMore(_)) | Err(_) => {
                    return None;
                }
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

        if let Some(seg_size) = transmit.segment_size {
            if seg_size > 0 && transmit.contents.len() > seg_size {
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

        loop {
            let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
            if count == 0 {
                return Poll::Ready(Ok(0));
            }

            let mut out_idx = 0usize;
            for idx in 0..count {
                let m = meta[idx];
                if m.stride > 0 && m.len > m.stride && !self.pp_enabled() {
                    // GRO multi-segment buffer (non-PP Salamander fast path): deobfuscate each segment in place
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
                            stride: new_stride,
                            ..m
                        };
                        out_idx += 1;
                    }
                } else if m.stride > 0 && m.len > m.stride && self.pp_enabled() {
                    // GRO with variable-length Proxy Protocol headers: keep first valid decoded segment
                    // or pack equal-length decoded segments safely.
                    let mut read_off = 0usize;
                    let mut write_off = 0usize;
                    let mut uniform_stride: Option<usize> = None;
                    let mut eff_addr = m.addr;
                    let mut tmp = Vec::new();
                    while read_off < m.len {
                        let seg_len = (m.len - read_off).min(m.stride);
                        tmp.clear();
                        tmp.extend_from_slice(&bufs[idx][read_off..read_off + seg_len]);
                        if let Some((plain_len, parsed_addr)) =
                            self.process_incoming_datagram(&mut tmp, seg_len, m.addr)
                        {
                            match uniform_stride {
                                None => {
                                    uniform_stride = Some(plain_len);
                                    eff_addr = parsed_addr;
                                    bufs[idx][write_off..write_off + plain_len]
                                        .copy_from_slice(&tmp[..plain_len]);
                                    write_off += plain_len;
                                }
                                Some(st) if st == plain_len && parsed_addr == eff_addr => {
                                    bufs[idx][write_off..write_off + plain_len]
                                        .copy_from_slice(&tmp[..plain_len]);
                                    write_off += plain_len;
                                }
                                _ => break,
                            }
                        }
                        read_off += seg_len;
                    }
                    if let Some(st) = uniform_stride {
                        if out_idx != idx {
                            let (left, right) = bufs.split_at_mut(idx);
                            left[out_idx][..write_off].copy_from_slice(&right[0][..write_off]);
                        }
                        meta[out_idx] = RecvMeta {
                            addr: eff_addr,
                            len: write_off,
                            stride: st,
                            ..m
                        };
                        out_idx += 1;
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

            if out_idx > 0 {
                return Poll::Ready(Ok(out_idx));
            }
            // All received packets were dropped (e.g. malformed noise or non-PP with force_proxy_protocol); poll again.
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
        if self.pp_enabled() {
            1
        } else {
            self.inner.max_receive_segments()
        }
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}
