use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use bytes::{BufMut, BytesMut};
use rand::{Rng, RngCore};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::buffer::PooledBuf;
use crate::transport::tls::VisionDirectControl;

pub const VISION_CMD_CONTINUE: u8 = 0x00;
pub const VISION_CMD_END: u8 = 0x01;
pub const VISION_CMD_DIRECT: u8 = 0x02;

pub const VISION_SHORT_HANDSHAKE_THRESHOLD: usize = 900;
pub const VISION_PADDED_HANDSHAKE_MIN: usize = 900;
pub const VISION_PADDED_HANDSHAKE_MAX_EXCLUSIVE: usize = 1400;
/// Exact single-frame Vision payload limit matching `soga v3.1.0` and Xray-core:
/// `8192 - 16 (first-frame UUID) - 5 (Vision frame header) = 8171 (0x1FEB)`.
pub const VISION_MAX_CHUNK_CONTENT: usize = 0x1FEB;

/// Computes XTLS-RPRX-Vision padding length:
/// - Short inner TLS handshake frames (`content_len < 900`) are padded to `[900, 1400)` total content+padding bytes.
/// - Transition / large frames receive `[0, 256)` random jitter padding.
pub fn compute_vision_padding_len(content_len: usize, is_tls_handshake: bool, cmd: u8) -> u16 {
    let mut rng = rand::thread_rng();
    if is_tls_handshake
        && cmd == VISION_CMD_CONTINUE
        && content_len < VISION_SHORT_HANDSHAKE_THRESHOLD
    {
        let target =
            rng.gen_range(VISION_PADDED_HANDSHAKE_MIN..VISION_PADDED_HANDSHAKE_MAX_EXCLUSIVE);
        (target - content_len) as u16
    } else {
        let max_pad = 255usize.min(usize::from(u16::MAX).saturating_sub(content_len));
        if max_pad == 0 {
            0
        } else {
            rng.gen_range(0..=max_pad) as u16
        }
    }
}

/// Sniffs inner TLS records to detect TLS handshake (`0x16 0x03`), TLS 1.3 negotiation,
/// and transition to `TLS 1.3 ApplicationData` (`0x17 0x03 0x03`).
#[derive(Clone, Debug)]
pub struct InnerTlsSniffer {
    packets_seen: u8,
    pub is_tls: bool,
    pub is_tls13: bool,
    decided_non_tls: bool,
    pending_app_data_rem: usize,
    pending_other_record_rem: usize,
}

impl Default for InnerTlsSniffer {
    fn default() -> Self {
        Self::new()
    }
}

impl InnerTlsSniffer {
    pub const fn new() -> Self {
        Self {
            packets_seen: 0,
            is_tls: false,
            is_tls13: false,
            decided_non_tls: false,
            pending_app_data_rem: 0,
            pending_other_record_rem: 0,
        }
    }

    /// Inspects an outgoing plaintext buffer and returns `(vision_cmd)` for a single slice.
    pub fn inspect_outbound(&mut self, data: &[u8]) -> u8 {
        self.plan_outbound(data).1
    }

    /// Plans an outbound write:
    /// Returns `(total_bytes_to_frame, terminal_vision_cmd)`:
    /// - Splits cleanly at complete `0x17 0x03 0x03` TLS 1.3 `ApplicationData` record boundaries
    ///   so `VISION_CMD_DIRECT (0x02)` aligns strictly with the outer/inner TLS record boundary.
    /// - Tracks `pending_app_data_rem` across calls when an inner `[0x17, 0x03, 0x03]` record's
    ///   `rec_end > data.len()`, emitting `VISION_CMD_CONTINUE` until all remaining bytes of that
    ///   record are framed, and `VISION_CMD_DIRECT` / `VISION_CMD_END` only on the slice finishing `rec_end`.
    /// - Caller chunks `&data[..total_bytes_to_frame]` in `VISION_MAX_CHUNK_CONTENT` (`0x1FEB` = `8171`)
    ///   increments, emitting `VISION_CMD_CONTINUE (0x00)` on intermediate chunks and `terminal_vision_cmd`
    ///   on the final chunk.
    pub fn plan_outbound(&mut self, data: &[u8]) -> (usize, u8) {
        if data.is_empty() {
            return (0, VISION_CMD_CONTINUE);
        }

        if self.pending_app_data_rem > 0 {
            if data.len() < self.pending_app_data_rem {
                self.pending_app_data_rem -= data.len();
                return (data.len(), VISION_CMD_CONTINUE);
            }
            let take = self.pending_app_data_rem;
            self.pending_app_data_rem = 0;
            let cmd = if self.is_tls13 {
                VISION_CMD_DIRECT
            } else {
                VISION_CMD_END
            };
            return (take, cmd);
        }

        let mut pos = 0usize;
        if self.pending_other_record_rem > 0 {
            if data.len() <= self.pending_other_record_rem {
                let take = data.len().min(VISION_MAX_CHUNK_CONTENT);
                self.pending_other_record_rem -= take;
                return (take, VISION_CMD_CONTINUE);
            }
            pos = self.pending_other_record_rem;
            self.pending_other_record_rem = 0;
        } else {
            self.packets_seen = self.packets_seen.saturating_add(1);
        }

        if !self.is_tls && !self.decided_non_tls {
            if data.len() >= 3 && data[0] == 0x16 && data[1] == 0x03 {
                self.is_tls = true;
            } else {
                self.decided_non_tls = true;
            }
        }

        if self.decided_non_tls {
            let take = data.len().min(VISION_MAX_CHUNK_CONTENT);
            let cmd = if self.packets_seen >= 4 {
                VISION_CMD_END
            } else {
                VISION_CMD_CONTINUE
            };
            return (take, cmd);
        }

        // Scan complete or partial inner TLS records in `data`
        let mut saw_app_data = false;
        let mut app_data_split_end = 0usize;

        while pos + 5 <= data.len() {
            let rec_type = data[pos];
            let ver_major = data[pos + 1];
            let ver_minor = data[pos + 2];
            let rec_len = usize::from(u16::from_be_bytes([data[pos + 3], data[pos + 4]]));
            let rec_end = pos + 5 + rec_len;

            if ver_major != 0x03 {
                break;
            }

            if rec_type == 0x16 {
                let body_end = rec_end.min(data.len());
                let hs_slice = &data[pos + 5..body_end];
                if !hs_slice.is_empty() {
                    if detect_tls13_in_handshake_record(hs_slice) {
                        self.is_tls13 = true;
                    } else if hs_slice[0] == 0x02 && rec_end <= data.len() {
                        self.is_tls13 = false;
                    }
                }
                if rec_end > data.len() {
                    if saw_app_data {
                        break;
                    }
                    let take = if pos > 0 {
                        data.len()
                    } else {
                        data.len().min(VISION_MAX_CHUNK_CONTENT)
                    };
                    self.pending_other_record_rem = rec_end - take;
                    return (take, VISION_CMD_CONTINUE);
                }
            } else if rec_type == 0x17 && ver_minor == 0x03 {
                if rec_end <= data.len() {
                    saw_app_data = true;
                    app_data_split_end = rec_end;
                } else if app_data_split_end > 0 {
                    // Stop at the end of the last complete `0x17 0x03 0x03` record.
                    break;
                } else if pos > 0 {
                    // Preceded by complete handshake/CCS records (`pos > 0`): emit `[0..pos]`
                    // as `VISION_CMD_CONTINUE` first so the next write begins cleanly at `0x17 0x03 0x03`.
                    return (pos, VISION_CMD_CONTINUE);
                } else {
                    // Partial `0x17 0x03 0x03` record starting at `pos == 0`:
                    // Track remaining bytes and emit `VISION_CMD_CONTINUE` until `rec_end` is reached!
                    self.pending_app_data_rem = rec_end - data.len();
                    return (data.len(), VISION_CMD_CONTINUE);
                }
            } else if rec_end > data.len() {
                if saw_app_data {
                    break;
                }
                let take = if pos > 0 {
                    data.len()
                } else {
                    data.len().min(VISION_MAX_CHUNK_CONTENT)
                };
                self.pending_other_record_rem = rec_end - take;
                return (take, VISION_CMD_CONTINUE);
            }

            pos = rec_end;
        }

        if saw_app_data {
            let take = if app_data_split_end > 0 {
                app_data_split_end
            } else {
                data.len()
            };
            let cmd = if self.is_tls13 {
                VISION_CMD_DIRECT
            } else {
                VISION_CMD_END
            };
            (take, cmd)
        } else if pos > 0 && pos < data.len() && data.len() - pos < 5 {
            // Trailing <5-byte partial TLS record header after complete handshake/CCS records:
            // emit `[0..pos]` first so the 5-byte record header is not split.
            (pos, VISION_CMD_CONTINUE)
        } else {
            let take = data.len().min(VISION_MAX_CHUNK_CONTENT);
            let cmd = if self.packets_seen >= 8 {
                VISION_CMD_END
            } else {
                VISION_CMD_CONTINUE
            };
            (take, cmd)
        }
    }

    pub fn observe_inbound(&mut self, data: &[u8]) {
        let mut pos = 0usize;
        while pos + 5 <= data.len() {
            let rec_type = data[pos];
            let ver_major = data[pos + 1];
            let rec_len = usize::from(u16::from_be_bytes([data[pos + 3], data[pos + 4]]));
            if ver_major != 0x03 {
                break;
            }
            if rec_type == 0x16 {
                self.is_tls = true;
                let body_end = (pos + 5 + rec_len).min(data.len());
                let hs_slice = &data[pos + 5..body_end];
                if !hs_slice.is_empty() {
                    if detect_tls13_in_handshake_record(hs_slice) {
                        self.is_tls13 = true;
                    } else if hs_slice[0] == 0x02 && pos + 5 + rec_len <= data.len() {
                        self.is_tls13 = false;
                    }
                }
            }
            if rec_len == 0 || pos + 5 + rec_len > data.len() {
                break;
            }
            pos += 5 + rec_len;
        }
        if !self.is_tls && data.len() >= 3 && data[0] == 0x16 && data[1] == 0x03 {
            self.is_tls = true;
        }
    }
}

/// Scans a TLS Handshake record payload (`ClientHello0x01` or `ServerHello0x02`)
/// for the TLS 1.3 `supported_versions` extension (`0x002B` containing `0x0304`).
pub fn detect_tls13_in_handshake_record(hs: &[u8]) -> bool {
    if hs.len() < 42 {
        return false;
    }
    let hs_type = hs[0];
    if hs_type != 0x01 && hs_type != 0x02 {
        return false;
    }
    // [hs_type:1][hs_len:3][legacy_ver:2][random:32][sess_id_len:1]
    let sess_id_len = hs[38] as usize;
    let mut cursor = 39 + sess_id_len;
    if cursor >= hs.len() {
        return false;
    }

    if hs_type == 0x01 {
        // ClientHello: [cipher_suites_len:2][cipher_suites][comp_methods_len:1][comp_methods]
        if cursor + 2 > hs.len() {
            return false;
        }
        let cs_len = usize::from(u16::from_be_bytes([hs[cursor], hs[cursor + 1]]));
        cursor += 2 + cs_len;
        if cursor >= hs.len() {
            return false;
        }
        let comp_len = hs[cursor] as usize;
        cursor += 1 + comp_len;
    } else {
        // ServerHello: [cipher_suite:2][comp_method:1]
        cursor += 3;
    }

    if cursor + 2 > hs.len() {
        return false;
    }
    let ext_total_len = usize::from(u16::from_be_bytes([hs[cursor], hs[cursor + 1]]));
    cursor += 2;
    let ext_end = (cursor + ext_total_len).min(hs.len());

    while cursor + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[cursor], hs[cursor + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([hs[cursor + 2], hs[cursor + 3]]));
        cursor += 4;
        if cursor + ext_len > ext_end {
            break;
        }
        let ext_body = &hs[cursor..cursor + ext_len];
        if ext_type == 0x002B {
            // `supported_versions`: ServerHello has 2B `0x0304`; ClientHello has `[list_len:1][u16...]`
            if hs_type == 0x02 && ext_len == 2 && ext_body == [0x03, 0x04] {
                return true;
            }
            if hs_type == 0x01 && ext_len >= 3 {
                for pair in ext_body[1..].chunks_exact(2) {
                    if pair == [0x03, 0x04] {
                        return true;
                    }
                }
            }
        }
        cursor += ext_len;
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadPhase {
    ExpectFirstUuid,
    ExpectFrameHeader,
    ReadingFrame {
        cmd: u8,
        content_remaining: usize,
        padding_remaining: usize,
        sniffed: bool,
    },
    Passthrough {
        direct_splice: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WritePhase {
    Filtering { first_frame: bool },
    Passthrough { direct_splice: bool },
}

/// XTLS-RPRX-Vision stream.
pub struct VisionStream<S> {
    inner: S,
    user_uuid: [u8; 16],
    direct_ctrl: Option<Arc<VisionDirectControl>>,
    sniffer: InnerTlsSniffer,
    read_phase: ReadPhase,
    write_phase: WritePhase,
    pending_enable_write_direct: bool,
    read_wire_buf: PooledBuf,
    write_wire_buf: BytesMut,
    write_offset: usize,
    write_waker: Option<Waker>,
}

impl<S> VisionStream<S> {
    pub fn new(inner: S, user_uuid: [u8; 16]) -> Self {
        Self::with_direct_control(inner, user_uuid, None)
    }

    pub fn with_direct_control(
        inner: S,
        user_uuid: [u8; 16],
        direct_ctrl: Option<Arc<VisionDirectControl>>,
    ) -> Self {
        Self {
            inner,
            user_uuid,
            direct_ctrl,
            sniffer: InnerTlsSniffer::new(),
            read_phase: ReadPhase::ExpectFirstUuid,
            write_phase: WritePhase::Filtering { first_frame: true },
            pending_enable_write_direct: false,
            read_wire_buf: PooledBuf::acquire(16 * 1024),
            write_wire_buf: BytesMut::with_capacity(16 * 1024),
            write_offset: 0,
            write_waker: None,
        }
    }

    #[inline]
    fn set_write_waker(&mut self, waker: &Waker) {
        if !self.write_waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            self.write_waker = Some(waker.clone());
        }
    }

    #[inline]
    pub fn direct_control(&self) -> Option<&Arc<VisionDirectControl>> {
        self.direct_ctrl.as_ref()
    }

    #[inline]
    pub fn is_read_direct_splice(&self) -> bool {
        matches!(
            self.read_phase,
            ReadPhase::Passthrough {
                direct_splice: true
            }
        )
    }

    #[inline]
    pub fn is_write_direct_splice(&self) -> bool {
        matches!(
            self.write_phase,
            WritePhase::Passthrough {
                direct_splice: true
            }
        ) && !self.pending_enable_write_direct
    }

    #[inline]
    pub fn is_full_direct_splice(&self) -> bool {
        self.is_read_direct_splice() && self.is_write_direct_splice()
    }

    #[inline]
    fn finish_read_frame(&mut self, cmd: u8) {
        self.read_phase = next_read_phase_after_cmd(cmd);
        if cmd == VISION_CMD_DIRECT
            && let Some(ctrl) = &self.direct_ctrl
        {
            ctrl.enable_read_direct();
        }
    }

    fn encode_vision_frame(&mut self, first_frame: bool, cmd: u8, content: &[u8]) {
        let pad_len = compute_vision_padding_len(content.len(), self.sniffer.is_tls, cmd);
        let extra_uuid = if first_frame { 16 } else { 0 };
        self.write_wire_buf
            .reserve(extra_uuid + 5 + content.len() + usize::from(pad_len));

        if first_frame {
            self.write_wire_buf.extend_from_slice(&self.user_uuid);
        }
        self.write_wire_buf.put_u8(cmd);
        self.write_wire_buf.put_u16(content.len() as u16);
        self.write_wire_buf.put_u16(pad_len);
        self.write_wire_buf.extend_from_slice(content);
        if pad_len > 0 {
            let pad_start = self.write_wire_buf.len();
            self.write_wire_buf
                .resize(pad_start + usize::from(pad_len), 0);
            rand::thread_rng().fill_bytes(&mut self.write_wire_buf[pad_start..]);
        }
    }

    /// Chunks `payload` into `<= VISION_MAX_CHUNK_CONTENT` (`0x1FEB` = `8171`) frames,
    /// assigning `VISION_CMD_CONTINUE` to intermediate chunks and `terminal_cmd` to the last chunk.
    fn encode_vision_chunks(&mut self, mut first_frame: bool, terminal_cmd: u8, payload: &[u8]) {
        if payload.is_empty() {
            self.encode_vision_frame(first_frame, terminal_cmd, &[]);
            return;
        }
        let mut offset = 0usize;
        while offset < payload.len() {
            let rem = payload.len() - offset;
            let chunk_len = rem.min(VISION_MAX_CHUNK_CONTENT);
            let is_last = offset + chunk_len == payload.len();
            let cmd = if is_last {
                terminal_cmd
            } else {
                VISION_CMD_CONTINUE
            };
            self.encode_vision_frame(first_frame, cmd, &payload[offset..offset + chunk_len]);
            first_frame = false;
            offset += chunk_len;
        }
    }
}

impl<S: AsyncWrite + Unpin> VisionStream<S> {
    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_offset < self.write_wire_buf.len() {
            let slice = &self.write_wire_buf[self.write_offset..];
            match Pin::new(&mut self.inner).poll_write(cx, slice) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vision underlying stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_offset += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !self.write_wire_buf.is_empty() {
            self.write_wire_buf.clear();
            self.write_offset = 0;
        }
        Poll::Ready(Ok(()))
    }

    /// Ensures the final `VISION_CMD_DIRECT` frame is completely encrypted and flushed by outer TLS
    /// BEFORE toggling `direct_ctrl.enable_write_direct()` ( ->).
    fn poll_drain_and_complete_direct(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_wire_buf.is_empty() {
            match self.poll_drain_write_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if self.pending_enable_write_direct {
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.pending_enable_write_direct = false;
                    // Release write framing buffer once entering passthrough
                    self.write_wire_buf = BytesMut::new();
                    if let Some(ctrl) = &self.direct_ctrl {
                        ctrl.enable_write_direct();
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VisionStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if (!this.write_wire_buf.is_empty() || this.pending_enable_write_direct)
            && let Some(waker) = &this.write_waker
        {
            waker.wake_by_ref();
        }

        loop {
            match this.read_phase {
                ReadPhase::Passthrough { .. } => {
                    if !this.read_wire_buf.is_empty() {
                        let n = buf.remaining().min(this.read_wire_buf.len());
                        buf.put_slice(&this.read_wire_buf.split_to(n));
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                ReadPhase::ExpectFirstUuid => {
                    if this.read_wire_buf.len() >= 16 {
                        let got_uuid = this.read_wire_buf.split_to(16);
                        if &got_uuid[..] != &this.user_uuid[..] {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "xtls-rprx-vision first-frame UUID mismatch",
                            )));
                        }
                        this.read_phase = ReadPhase::ExpectFrameHeader;
                        continue;
                    }
                }
                ReadPhase::ExpectFrameHeader => {
                    if this.read_wire_buf.len() >= 5 {
                        let hdr = this.read_wire_buf.split_to(5);
                        let cmd = hdr[0];
                        if cmd > VISION_CMD_DIRECT {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unknown vision command {cmd}"),
                            )));
                        }
                        let content_len = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
                        let padding_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                        this.read_phase = ReadPhase::ReadingFrame {
                            cmd,
                            content_remaining: content_len,
                            padding_remaining: padding_len,
                            sniffed: false,
                        };
                        continue;
                    }
                }
                ReadPhase::ReadingFrame {
                    cmd,
                    mut content_remaining,
                    mut padding_remaining,
                    mut sniffed,
                } => {
                    if content_remaining > 0 && !this.read_wire_buf.is_empty() {
                        // Sniff the buffered Vision frame content before slicing to caller `buf`
                        // so small caller reads (e.g. 5-byte TLS record header reads) never split ClientHello/ServerHello.
                        if !sniffed
                            && (this.read_wire_buf.len() >= content_remaining
                                || this.read_wire_buf.len() >= 96)
                        {
                            let inspect_len = content_remaining.min(this.read_wire_buf.len());
                            this.sniffer
                                .observe_inbound(&this.read_wire_buf[..inspect_len]);
                            sniffed = true;
                        }

                        let take = content_remaining
                            .min(this.read_wire_buf.len())
                            .min(buf.remaining());
                        if take > 0 {
                            let chunk = this.read_wire_buf.split_to(take);
                            if !sniffed {
                                this.sniffer.observe_inbound(&chunk);
                            }
                            buf.put_slice(&chunk);
                            content_remaining -= take;
                        }
                        if content_remaining == 0 && padding_remaining <= this.read_wire_buf.len() {
                            let _ = this.read_wire_buf.split_to(padding_remaining);
                            this.finish_read_frame(cmd);
                        } else {
                            this.read_phase = ReadPhase::ReadingFrame {
                                cmd,
                                content_remaining,
                                padding_remaining,
                                sniffed,
                            };
                        }
                        if take > 0 {
                            return Poll::Ready(Ok(()));
                        }
                    } else if content_remaining == 0 && !this.read_wire_buf.is_empty() {
                        let skip = padding_remaining.min(this.read_wire_buf.len());
                        let _ = this.read_wire_buf.split_to(skip);
                        padding_remaining -= skip;
                        if padding_remaining == 0 {
                            this.finish_read_frame(cmd);
                            continue;
                        }
                        this.read_phase = ReadPhase::ReadingFrame {
                            cmd,
                            content_remaining: 0,
                            padding_remaining,
                            sniffed,
                        };
                    } else if content_remaining == 0 && padding_remaining == 0 {
                        this.finish_read_frame(cmd);
                        continue;
                    }
                }
            }

            this.read_wire_buf.reserve(8192);
            match tokio_util::io::poll_read_buf(
                Pin::new(&mut this.inner),
                cx,
                &mut *this.read_wire_buf,
            ) {
                Poll::Ready(Ok(0)) => {
                    if this.read_wire_buf.is_empty()
                        && matches!(
                            this.read_phase,
                            ReadPhase::ExpectFirstUuid | ReadPhase::ExpectFrameHeader
                        )
                    {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated xtls-rprx-vision frame at EOF",
                    )));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

#[inline]
const fn next_read_phase_after_cmd(cmd: u8) -> ReadPhase {
    match cmd {
        VISION_CMD_CONTINUE => ReadPhase::ExpectFrameHeader,
        VISION_CMD_END => ReadPhase::Passthrough {
            direct_splice: false,
        },
        VISION_CMD_DIRECT => ReadPhase::Passthrough {
            direct_splice: true,
        },
        _ => ReadPhase::ExpectFrameHeader,
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VisionStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.write_wire_buf.is_empty() || this.pending_enable_write_direct {
            match this.poll_drain_and_complete_direct(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    this.write_waker = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    this.set_write_waker(cx.waker());
                    return Poll::Pending;
                }
            }
        }

        if buf.is_empty() {
            this.write_waker = None;
            return Poll::Ready(Ok(0));
        }

        match this.write_phase {
            WritePhase::Passthrough { .. } => match Pin::new(&mut this.inner).poll_write(cx, buf) {
                Poll::Pending => {
                    this.set_write_waker(cx.waker());
                    Poll::Pending
                }
                Poll::Ready(res) => {
                    this.write_waker = None;
                    Poll::Ready(res)
                }
            },
            WritePhase::Filtering { first_frame } => {
                let (take, cmd) = this.sniffer.plan_outbound(buf);
                this.encode_vision_chunks(first_frame, cmd, &buf[..take]);

                match cmd {
                    VISION_CMD_CONTINUE => {
                        this.write_phase = WritePhase::Filtering { first_frame: false };
                        if let Poll::Ready(Err(e)) = this.poll_drain_write_buf(cx) {
                            this.write_waker = None;
                            return Poll::Ready(Err(e));
                        }
                    }
                    VISION_CMD_END => {
                        this.write_phase = WritePhase::Passthrough {
                            direct_splice: false,
                        };
                        if let Poll::Ready(Err(e)) = this.poll_drain_write_buf(cx) {
                            this.write_waker = None;
                            return Poll::Ready(Err(e));
                        }
                    }
                    VISION_CMD_DIRECT => {
                        this.write_phase = WritePhase::Passthrough {
                            direct_splice: true,
                        };
                        this.pending_enable_write_direct = true;
                        if let Poll::Ready(Err(e)) = this.poll_drain_and_complete_direct(cx) {
                            this.write_waker = None;
                            return Poll::Ready(Err(e));
                        }
                    }
                    _ => unreachable!(),
                }

                this.write_waker = None;
                Poll::Ready(Ok(take))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.write_wire_buf.is_empty() || this.pending_enable_write_direct {
            match this.poll_drain_and_complete_direct(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    this.write_waker = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    this.set_write_waker(cx.waker());
                    return Poll::Pending;
                }
            }
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => {
                this.set_write_waker(cx.waker());
                Poll::Pending
            }
            Poll::Ready(res) => {
                this.write_waker = None;
                Poll::Ready(res)
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.write_wire_buf.is_empty() || this.pending_enable_write_direct {
            match this.poll_drain_and_complete_direct(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    this.write_waker = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    this.set_write_waker(cx.waker());
                    return Poll::Pending;
                }
            }
        }
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            Poll::Pending => {
                this.set_write_waker(cx.waker());
                Poll::Pending
            }
            Poll::Ready(res) => {
                this.write_waker = None;
                Poll::Ready(res)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn test_vision_stream_split_duplex64_concurrent_read_never_clobbers_write_waker() {
        let uuid = [0x89u8; 16];
        let (c_raw, s_raw) = tokio::io::duplex(64);
        let mut cli = VisionStream::new(c_raw, uuid);
        let srv = VisionStream::new(s_raw, uuid);
        let (mut srv_rd, mut srv_wr) = tokio::io::split(srv);

        let large = vec![0xA7u8; 8192];
        let expected = large.clone();

        let (tx, rx) = tokio::sync::oneshot::channel();
        let w_task = tokio::spawn(async move {
            let _ = tx.send(());
            srv_wr.write_all(&large).await.unwrap();
            srv_wr.flush().await.unwrap();
            srv_wr.shutdown().await.unwrap();
        });
        rx.await.unwrap();
        tokio::task::yield_now().await;

        let r_task = tokio::spawn(async move {
            let mut got = [0u8; 6];
            srv_rd.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"uplink");
            let mut tail = Vec::new();
            srv_rd.read_to_end(&mut tail).await.unwrap();
            assert!(tail.is_empty());
        });
        tokio::task::yield_now().await;

        cli.write_all(b"uplink").await.unwrap();
        cli.flush().await.unwrap();
        cli.shutdown().await.unwrap();
        r_task.await.unwrap();

        let mut downloaded = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), cli.read_to_end(&mut downloaded))
            .await
            .expect("VisionStream split write task deadlocked on clobbered write_waker")
            .unwrap();
        w_task.await.unwrap();
        assert_eq!(downloaded, expected);
    }
}
