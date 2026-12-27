use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use anyhow::{Result, bail};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use rand::RngCore;
use soga_crypto::TimedExactReplayFilter;
use soga_crypto::aead::hmac_sha1;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Default clock skew tolerance for SSR `tls1.2_ticket_auth` (`24h = 86400s`, standard SSR spec).
pub const DEFAULT_TICKET_MAX_TIME_DIFF_SECS: u64 = 86_400;

const MAX_TICKET_APP_CHUNK: usize = 4096;

#[inline]
fn compute_ticket_hmac10(master_key: &[u8], session_id: &[u8; 32], data: &[u8]) -> [u8; 10] {
    let mut hmac_key = Vec::with_capacity(master_key.len() + 32);
    hmac_key.extend_from_slice(master_key);
    hmac_key.extend_from_slice(session_id);
    let mac = hmac_sha1(&hmac_key, data);
    let mut out = [0u8; 10];
    out.copy_from_slice(&mac[..10]);
    out
}

#[inline]
fn constant_time_eq_10(a: &[u8], b: &[u8; 10]) -> bool {
    if a.len() != 10 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..10 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Generates the 32-byte SSR `tls1.2_ticket_auth` signed random field:
/// `[unix_ts: u32 BE (4B)][random: 18B][HMAC-SHA1(key = master_key || session_id, data = prefix_22b)[0..10] (10B)]`.
pub fn generate_ticket_auth_random(master_key: &[u8], session_id: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let ts = (soga_common::ntp::now_secs() as u32).to_be_bytes();
    out[0..4].copy_from_slice(&ts);
    rand::thread_rng().fill_bytes(&mut out[4..22]);

    let mut hmac_key = Vec::with_capacity(master_key.len() + 32);
    hmac_key.extend_from_slice(master_key);
    hmac_key.extend_from_slice(session_id);
    let mac = hmac_sha1(&hmac_key, &out[0..22]);
    out[22..32].copy_from_slice(&mac[..10]);
    out
}

/// Verifies a 32-byte SSR `tls1.2_ticket_auth` random block (`ClientRandom` or `ServerRandom`).
pub fn verify_ticket_auth_random(
    random_32: &[u8; 32],
    master_key: &[u8],
    session_id: &[u8; 32],
    max_time_diff_secs: u64,
    replay_filter: Option<&TimedExactReplayFilter>,
) -> Result<()> {
    let mut hmac_key = Vec::with_capacity(master_key.len() + 32);
    hmac_key.extend_from_slice(master_key);
    hmac_key.extend_from_slice(session_id);
    let expected = hmac_sha1(&hmac_key, &random_32[0..22]);

    // Constant-time 10-byte HMAC tag comparison
    let mut diff = 0u8;
    for i in 0..10 {
        diff |= random_32[22 + i] ^ expected[i];
    }
    if diff != 0 {
        bail!("tls1.2_ticket_auth client hello mismatch");
    }

    let wire_ts = u32::from_be_bytes([random_32[0], random_32[1], random_32[2], random_32[3]]) as u64;
    let now_secs = soga_common::ntp::now_secs();
    if now_secs.abs_diff(wire_ts) > max_time_diff_secs {
        bail!("tls1.2_ticket_auth time out of range");
    }

    if let Some(filter) = replay_filter
        && !filter.check_and_insert(&random_32[0..22], now_secs)
    {
        bail!("tls1.2_ticket_auth client hello replayed");
    }

    Ok(())
}

/// Builds an SSR `tls1.2_ticket_authClientHello` record.
pub fn build_ticket_client_hello(
    master_key: &[u8],
    session_id: &[u8; 32],
    host: &str,
) -> BytesMut {
    let auth_random = generate_ticket_auth_random(master_key, session_id);
    let mut ticket = vec![0u8; 64];
    rand::thread_rng().fill_bytes(&mut ticket);

    let mut exts = BytesMut::with_capacity(128 + host.len());
    exts.put_slice(&[0xFF, 0x01, 0x00, 0x01, 0x00]); // renegotiation_info
    if !host.is_empty() {
        let hb = host.as_bytes();
        let list_len = 3 + hb.len();
        exts.put_u16(0x0000);
        exts.put_u16((2 + list_len) as u16);
        exts.put_u16(list_len as u16);
        exts.put_u8(0x00);
        exts.put_u16(hb.len() as u16);
        exts.put_slice(hb);
    }
    exts.put_u16(0x0023); // SessionTicket
    exts.put_u16(ticket.len() as u16);
    exts.put_slice(&ticket);
    exts.put_slice(&[
        0x00, 0x0D, 0x00, 0x06, 0x00, 0x04, 0x04, 0x01, 0x02, 0x01, // signature_algorithms
        0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D, // x25519
        0x00, 0x0B, 0x00, 0x02, 0x01, 0x00, // ec_point_formats
    ]);

    let suites: &[u8] = &[0xC0, 0x2F, 0xC0, 0x2B, 0xCC, 0xA8, 0xCC, 0xA9];
    let mut body = BytesMut::with_capacity(96 + exts.len());
    body.put_u16(0x0303);
    body.put_slice(&auth_random);
    body.put_u8(32);
    body.put_slice(session_id);
    body.put_u16(suites.len() as u16);
    body.put_slice(suites);
    body.put_u8(1);
    body.put_u8(0x00);
    body.put_u16(exts.len() as u16);
    body.put_slice(&exts);

    let hs_len = body.len();
    let rec_len = 4 + hs_len;
    let mut rec = BytesMut::with_capacity(5 + rec_len);
    rec.put_u8(0x16);
    rec.put_u16(0x0301);
    rec.put_u16(rec_len as u16);
    rec.put_u8(0x01);
    rec.put_u8(((hs_len >> 16) & 0xFF) as u8);
    rec.put_u16((hs_len & 0xFFFF) as u16);
    rec.put_slice(&body);
    rec
}

/// Parses and authenticates an SSR `tls1.2_ticket_authClientHello` record,
/// returning `(client_session_id, optional_sni)`.
pub fn parse_and_verify_ticket_client_hello(
    record_body: &[u8],
    master_key: &[u8],
    replay_filter: Option<&TimedExactReplayFilter>,
) -> Result<([u8; 32], Option<String>)> {
    if record_body.len() < 71 || record_body[0] != 0x01 {
        bail!("malformed SSR tls1.2_ticket_auth ClientHello");
    }
    let hs_len = ((record_body[1] as usize) << 16)
        | ((record_body[2] as usize) << 8)
        | (record_body[3] as usize);
    if record_body.len() < 4 + hs_len {
        bail!("tls1.2_ticket_auth client hello mismatch");
    }
    let body = &record_body[4..4 + hs_len];
    if body.len() < 67 || body[34] != 32 {
        bail!("SSR tls1.2_ticket_auth requires 32-byte ClientHello SessionID");
    }

    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&body[2..34]);
    let mut session_id = [0u8; 32];
    session_id.copy_from_slice(&body[35..67]);

    verify_ticket_auth_random(
        &client_random,
        master_key,
        &session_id,
        DEFAULT_TICKET_MAX_TIME_DIFF_SECS,
        replay_filter,
    )?;

    // Extract optional SNI
    let mut sni = None;
    let mut cursor = 67;
    if cursor + 2 <= body.len() {
        let cs_len = u16::from_be_bytes([body[cursor], body[cursor + 1]]) as usize;
        cursor += 2 + cs_len;
        if cursor < body.len() {
            let comp_len = body[cursor] as usize;
            cursor += 1 + comp_len;
            if cursor + 2 <= body.len() {
                let exts_len = u16::from_be_bytes([body[cursor], body[cursor + 1]]) as usize;
                cursor += 2;
                if cursor + exts_len <= body.len() {
                    let mut exts = &body[cursor..cursor + exts_len];
                    while exts.len() >= 4 {
                        let et = u16::from_be_bytes([exts[0], exts[1]]);
                        let el = u16::from_be_bytes([exts[2], exts[3]]) as usize;
                        if exts.len() < 4 + el {
                            break;
                        }
                        if et == 0x0000 && el >= 5 {
                            let ed = &exts[4..4 + el];
                            let nlen = u16::from_be_bytes([ed[3], ed[4]]) as usize;
                            if ed[2] == 0
                                && ed.len() >= 5 + nlen
                                && let Ok(s) = std::str::from_utf8(&ed[5..5 + nlen])
                            {
                                sni = Some(s.to_string());
                            }
                        }
                        exts = &exts[4 + el..];
                    }
                }
            }
        }
    }

    Ok((session_id, sni))
}

/// Builds the SSR `tls1.2_ticket_auth` `ServerHello + ChangeCipherSpec + EncryptedFinished` response,
/// signing the trailing 10 bytes of `Finished` with `HMAC-SHA1(master_key || session_id, flight[..len - 10])[..10]`.
pub fn build_ticket_server_hello(master_key: &[u8], session_id: &[u8; 32]) -> BytesMut {
    let srv_random = generate_ticket_auth_random(master_key, session_id);
    let sh_exts: &[u8] = &[
        0xFF, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0B, 0x00, 0x02, 0x01, 0x00,
    ];
    let sh_body_len = 2 + 32 + 1 + 32 + 2 + 1 + 2 + sh_exts.len();
    let sh_rec_len = 4 + sh_body_len;

    let mut out = BytesMut::with_capacity(140);
    out.put_u8(0x16);
    out.put_u16(0x0303);
    out.put_u16(sh_rec_len as u16);
    out.put_u8(0x02);
    out.put_u8(0x00);
    out.put_u16(sh_body_len as u16);
    out.put_u16(0x0303);
    out.put_slice(&srv_random);
    out.put_u8(32);
    out.put_slice(session_id);
    out.put_u16(0xC02F);
    out.put_u8(0x00);
    out.put_u16(sh_exts.len() as u16);
    out.put_slice(sh_exts);

    // ChangeCipherSpec (6B) + 32B EncryptedFinished (22B random + 10B HMAC-SHA1 over entire flight[..len - 10])
    out.put_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    let mut rand22 = [0u8; 22];
    rand::thread_rng().fill_bytes(&mut rand22);
    out.put_u8(0x16);
    out.put_u16(0x0303);
    out.put_u16(32);
    out.put_slice(&rand22);
    let mac10 = compute_ticket_hmac10(master_key, session_id, &out);
    out.put_slice(&mac10);
    out
}

/// Verifies the server's `ServerHello (+ optional intermediate 0x16 records) + ChangeCipherSpec + Finished`
/// flight on the client side, strictly validating the trailing 10-byte
/// `HMAC-SHA1(master_key || session_id, flight[..len - 10])[..10]`.
pub fn verify_ticket_server_hello_flight(
    flight: &[u8],
    master_key: &[u8],
    session_id: &[u8; 32],
) -> Result<()> {
    if flight.len() < 5 + 38 + 6 + 15 || flight[0] != 0x16 || flight[1] != 0x03 {
        bail!("tls1.2_ticket_auth server hello flight too short");
    }
    let sh_len = u16::from_be_bytes([flight[3], flight[4]]) as usize;
    if sh_len < 38 || flight.len() < 5 + sh_len + 11 || flight[5] != 0x02 {
        bail!("tls1.2_ticket_auth server hello mismatch");
    }
    let mut cursor = 5 + sh_len;
    while cursor + 5 <= flight.len() && flight[cursor] == 0x16 && flight[cursor + 1] == 0x03 {
        let mid_len = u16::from_be_bytes([flight[cursor + 3], flight[cursor + 4]]) as usize;
        if cursor + 5 + mid_len + 11 > flight.len() {
            bail!("tls1.2_ticket_auth intermediate handshake record truncated");
        }
        cursor += 5 + mid_len;
    }
    if cursor + 6 + 5 > flight.len() {
        bail!("tls1.2_ticket_auth server ChangeCipherSpec truncated");
    }
    let ccs = &flight[cursor..cursor + 6];
    if ccs[0] != 0x14 || ccs[1] != 0x03 || ccs[3] != 0x00 || ccs[4] != 0x01 || ccs[5] != 0x01 {
        bail!("tls1.2_ticket_auth server ChangeCipherSpec mismatch");
    }
    let fin_off = cursor + 6;
    if flight[fin_off] != 0x16 || flight[fin_off + 1] != 0x03 {
        bail!("tls1.2_ticket_auth server Finished header mismatch");
    }
    let fin_len = u16::from_be_bytes([flight[fin_off + 3], flight[fin_off + 4]]) as usize;
    if fin_len < 10 || flight.len() != fin_off + 5 + fin_len {
        bail!("tls1.2_ticket_auth server Finished length mismatch");
    }

    let split = flight.len() - 10;
    let expected = compute_ticket_hmac10(master_key, session_id, &flight[..split]);
    if !constant_time_eq_10(&flight[split..], &expected) {
        bail!("tls1.2_ticket_auth server Finished HMAC-SHA1 mismatch");
    }
    Ok(())
}

/// Verifies the server's `ServerHello` random HMAC-SHA1 signature.
pub fn verify_ticket_server_hello(
    record_body: &[u8],
    master_key: &[u8],
    session_id: &[u8; 32],
) -> Result<()> {
    if record_body.len() < 38 || record_body[0] != 0x02 {
        bail!("tls1.2_ticket_auth server hello mismatch");
    }
    let mut srv_random = [0u8; 32];
    srv_random.copy_from_slice(&record_body[6..38]);
    verify_ticket_auth_random(
        &srv_random,
        master_key,
        session_id,
        DEFAULT_TICKET_MAX_TIME_DIFF_SECS,
        None,
    )
}

/// Builds the client's 43-byte `ChangeCipherSpec (6B) + EncryptedFinished (37B)` flight sent before
/// the first `0x17 0x03 0x03` frame, placing `HMAC-SHA1(master_key || session_id, ccs_fin[..33])[..10]`
/// into the final 10 bytes.
pub fn build_ticket_client_ccs_finished(master_key: &[u8], session_id: &[u8; 32]) -> BytesMut {
    let mut out = BytesMut::with_capacity(43);
    out.put_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    let mut rand22 = [0u8; 22];
    rand::thread_rng().fill_bytes(&mut rand22);
    out.put_u8(0x16);
    out.put_u16(0x0303);
    out.put_u16(32);
    out.put_slice(&rand22);
    debug_assert_eq!(out.len(), 33);
    let mac10 = compute_ticket_hmac10(master_key, session_id, &out);
    out.put_slice(&mac10);
    out
}

/// Verifies the client's `ChangeCipherSpec (6B) + EncryptedFinished (5B + fin_len)` flight on the server side,
/// strictly authenticating the trailing 10-byte `HMAC-SHA1(master_key || session_id, ccs_fin[..len - 10])[..10]`.
pub fn verify_ticket_client_ccs_finished(
    ccs_fin: &[u8],
    master_key: &[u8],
    session_id: &[u8; 32],
) -> Result<()> {
    if ccs_fin.len() < 21
        || ccs_fin[0] != 0x14
        || ccs_fin[1] != 0x03
        || ccs_fin[3] != 0x00
        || ccs_fin[4] != 0x01
        || ccs_fin[5] != 0x01
        || ccs_fin[6] != 0x16
        || ccs_fin[7] != 0x03
    {
        bail!("tls1.2_ticket_auth client CCS+Finished header mismatch");
    }
    let fin_len = u16::from_be_bytes([ccs_fin[9], ccs_fin[10]]) as usize;
    if fin_len < 10 || ccs_fin.len() != 11 + fin_len {
        bail!("tls1.2_ticket_auth client Finished length mismatch");
    }
    let split = ccs_fin.len() - 10;
    let expected = compute_ticket_hmac10(master_key, session_id, &ccs_fin[..split]);
    if !constant_time_eq_10(&ccs_fin[split..], &expected) {
        bail!("tls1.2_ticket_auth client Finished HMAC-SHA1 mismatch");
    }
    Ok(())
}

/// Framed `0x17 0x03 0x03` TLS ApplicationData stream used after SSR `tls1.2_ticket_auth` handshake completes.
pub struct SsrTicketStream<S> {
    inner: S,
    read_raw: BytesMut,
    decoded_queue: VecDeque<Bytes>,
    write_buf: BytesMut,
    pending_client_ccs_auth: Option<(Vec<u8>, [u8; 32])>,
    awaiting_client_ccs_auth: Option<(Vec<u8>, [u8; 32])>,
    replay_keepalive: Option<Arc<TimedExactReplayFilter>>,
    write_waker: Option<Waker>,
    eof: bool,
}

impl<S> SsrTicketStream<S> {
    pub fn new(
        inner: S,
        trailing_wire: Bytes,
        prepend_client_ccs: bool,
        replay_keepalive: Option<Arc<TimedExactReplayFilter>>,
    ) -> Self {
        let mut read_raw = BytesMut::with_capacity(16 * 1024);
        if !trailing_wire.is_empty() {
            read_raw.extend_from_slice(&trailing_wire);
        }
        let pending_client_ccs_auth = if prepend_client_ccs {
            Some((Vec::new(), [0u8; 32]))
        } else {
            None
        };
        Self {
            inner,
            read_raw,
            decoded_queue: VecDeque::new(),
            write_buf: BytesMut::with_capacity(8192),
            pending_client_ccs_auth,
            awaiting_client_ccs_auth: None,
            replay_keepalive,
            write_waker: None,
            eof: false,
        }
    }

    /// Creates an authenticated server-side `SsrTicketStream` that strictly verifies the client's
    /// 43-byte `CCS + Finished` 10-byte HMAC-SHA1 before accepting `0x17` `ApplicationData` frames.
    pub fn new_server(
        inner: S,
        trailing_wire: Bytes,
        master_key: Vec<u8>,
        session_id: [u8; 32],
        replay_keepalive: Option<Arc<TimedExactReplayFilter>>,
    ) -> Self {
        let mut s = Self::new(inner, trailing_wire, false, replay_keepalive);
        s.awaiting_client_ccs_auth = Some((master_key, session_id));
        s
    }

    /// Creates an authenticated client-side `SsrTicketStream` that prepends a 43-byte HMAC-SHA1-signed
    /// `CCS + Finished` flight onto the first outgoing `0x17` `ApplicationData` write.
    pub fn new_client(
        inner: S,
        trailing_wire: Bytes,
        master_key: Vec<u8>,
        session_id: [u8; 32],
    ) -> Self {
        let mut s = Self::new(inner, trailing_wire, false, None);
        s.pending_client_ccs_auth = Some((master_key, session_id));
        s
    }

    #[inline]
    fn set_write_waker(&mut self, waker: &Waker) {
        if !self.write_waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            self.write_waker = Some(waker.clone());
        }
    }

    #[inline]
    pub fn replay_filter(&self) -> Option<&Arc<TimedExactReplayFilter>> {
        self.replay_keepalive.as_ref()
    }

    fn poll_drain_write_buf(
        &mut self,
        cx: &mut Context<'_>,
        zero_msg: &'static str,
    ) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while !self.write_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, zero_msg)));
                }
                Poll::Ready(Ok(n)) => self.write_buf.advance(n),
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SsrTicketStream<S> {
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
            if let Some(front) = this.decoded_queue.front_mut() {
                let take = front.len().min(buf.remaining());
                buf.put_slice(&front[..take]);
                front.advance(take);
                if front.is_empty() {
                    this.decoded_queue.pop_front();
                }
                return Poll::Ready(Ok(()));
            }

            if this.eof {
                return Poll::Ready(Ok(()));
            }

            if this.awaiting_client_ccs_auth.is_some() {
                if this.read_raw.len() >= 11 {
                    if this.read_raw[0] != 0x14
                        || this.read_raw[1] != 0x03
                        || this.read_raw[3] != 0x00
                        || this.read_raw[4] != 0x01
                        || this.read_raw[5] != 0x01
                        || this.read_raw[6] != 0x16
                        || this.read_raw[7] != 0x03
                    {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "missing or malformed SSR tls1.2_ticket_auth client CCS+Finished",
                        )));
                    }
                    let fin_len =
                        u16::from_be_bytes([this.read_raw[9], this.read_raw[10]]) as usize;
                    if !(10..=256).contains(&fin_len) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid SSR tls1.2_ticket_auth client Finished length",
                        )));
                    }
                    let total_ccs_fin = 11 + fin_len;
                    if this.read_raw.len() >= total_ccs_fin {
                        let (mk, sid) = this.awaiting_client_ccs_auth.take().unwrap();
                        if let Err(e) = verify_ticket_client_ccs_finished(
                            &this.read_raw[..total_ccs_fin],
                            &mk,
                            &sid,
                        ) {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                        this.read_raw.advance(total_ccs_fin);
                    }
                }
            }

            if this.awaiting_client_ccs_auth.is_none() {
                while this.read_raw.len() >= 5 {
                    let ctype = this.read_raw[0];
                    let rlen = u16::from_be_bytes([this.read_raw[3], this.read_raw[4]]) as usize;
                    if this.read_raw.len() < 5 + rlen {
                        break;
                    }
                    this.read_raw.advance(5);
                    let payload = this.read_raw.split_to(rlen).freeze();
                    match ctype {
                        0x17 => {
                            if !payload.is_empty() {
                                this.decoded_queue.push_back(payload);
                            }
                        }
                        0x14 | 0x16 => {}
                        other => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("unexpected SSR ticket TLS content type 0x{other:02x}"),
                            )));
                        }
                    }
                }
            }

            if !this.decoded_queue.is_empty() {
                continue;
            }

            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        if !this.read_raw.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated SSR ticket TLS record at EOF",
                            )));
                        }
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.read_raw.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SsrTicketStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if !this.write_buf.is_empty() {
            match this.poll_drain_write_buf(cx, "SSR ticket write zero") {
                Poll::Pending => {
                    this.set_write_waker(cx.waker());
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    this.write_waker = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {}
            }
        }

        if buf.is_empty() {
            this.write_waker = None;
            return Poll::Ready(Ok(0));
        }

        if let Some((mk, sid)) = this.pending_client_ccs_auth.take() {
            this.write_buf
                .extend_from_slice(&build_ticket_client_ccs_finished(&mk, &sid));
        }

        let chunk = buf.len().min(MAX_TICKET_APP_CHUNK);
        this.write_buf.reserve(5 + chunk);
        this.write_buf.put_u8(0x17);
        this.write_buf.put_u16(0x0303);
        this.write_buf.put_u16(chunk as u16);
        this.write_buf.put_slice(&buf[..chunk]);

        if let Poll::Ready(Err(e)) = this.poll_drain_write_buf(cx, "SSR ticket write zero") {
            this.write_waker = None;
            return Poll::Ready(Err(e));
        }
        this.write_waker = None;
        Poll::Ready(Ok(chunk))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write_buf(cx, "SSR ticket flush zero") {
            Poll::Pending => {
                this.set_write_waker(cx.waker());
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => {
                this.write_waker = None;
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(())) => {}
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

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut this = self;
        match this.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let this_mut = this.get_mut();
        match Pin::new(&mut this_mut.inner).poll_shutdown(cx) {
            Poll::Pending => {
                this_mut.set_write_waker(cx.waker());
                Poll::Pending
            }
            Poll::Ready(res) => {
                this_mut.write_waker = None;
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
    async fn test_ssr_ticket_auth_trailing_10b_hmac_sha1_verification_both_directions() {
        let master_key = b"0123456789abcdef".to_vec();
        let sid = [0x5Au8; 32];

        // 1. ServerHello + CCS + Finished flight carries exact trailing 10-byte HMAC-SHA1 and rejects 1-bit tamper
        let mut srv_flight = build_ticket_server_hello(&master_key, &sid);
        verify_ticket_server_hello_flight(&srv_flight, &master_key, &sid).unwrap();
        let last = srv_flight.len() - 1;
        srv_flight[last] ^= 0x01;
        assert!(verify_ticket_server_hello_flight(&srv_flight, &master_key, &sid).is_err());

        // 1b. ServerHello + intermediate 0x16 NewSessionTicket + CCS + Finished flight is accepted and HMAC-checked over entire flight
        let sh_len = u16::from_be_bytes([srv_flight[3], srv_flight[4]]) as usize;
        let mut with_nst = BytesMut::new();
        with_nst.extend_from_slice(&srv_flight[..5 + sh_len]);
        with_nst.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x0A, 0x04, 0, 0, 6, 1, 2, 3, 4, 5, 6]);
        with_nst.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        with_nst.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x20]);
        with_nst.extend_from_slice(&[0x42u8; 22]);
        let mac10 = compute_ticket_hmac10(&master_key, &sid, &with_nst);
        with_nst.extend_from_slice(&mac10);
        verify_ticket_server_hello_flight(&with_nst, &master_key, &sid).unwrap();
        with_nst[5 + sh_len + 8] ^= 0x01; // tamper inside NewSessionTicket
        assert!(verify_ticket_server_hello_flight(&with_nst, &master_key, &sid).is_err());

        // 2. Client 43B CCS + Finished carries exact trailing 10-byte HMAC-SHA1 and server rejects tampered tag
        let mut cli_ccs_fin = build_ticket_client_ccs_finished(&master_key, &sid);
        assert_eq!(cli_ccs_fin.len(), 43);
        verify_ticket_client_ccs_finished(&cli_ccs_fin, &master_key, &sid).unwrap();
        cli_ccs_fin[42] ^= 0x80;
        assert!(verify_ticket_client_ccs_finished(&cli_ccs_fin, &master_key, &sid).is_err());

        let (mut bad_c, bad_s) = tokio::io::duplex(512);
        let mut srv_stream =
            SsrTicketStream::new_server(bad_s, Bytes::new(), master_key.clone(), sid, None);
        bad_c.write_all(&cli_ccs_fin).await.unwrap();
        bad_c
            .write_all(&[0x17, 0x03, 0x03, 0x00, 0x02, b'h', b'i'])
            .await
            .unwrap();
        let mut rbuf = [0u8; 8];
        let err = srv_stream.read(&mut rbuf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn test_ssr_ticket_stream_split_duplex64_concurrent_read_never_clobbers_write_waker() {
        let mk = b"secret-ticket-mk".to_vec();
        let sid = [0x33u8; 32];
        let (c_raw, s_raw) = tokio::io::duplex(64);
        let mut cli = SsrTicketStream::new_client(c_raw, Bytes::new(), mk.clone(), sid);
        let srv = SsrTicketStream::new_server(s_raw, Bytes::new(), mk, sid, None);
        let (mut srv_rd, mut srv_wr) = tokio::io::split(srv);

        let large = vec![0x66u8; 8192];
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
            let mut got = [0u8; 4];
            srv_rd.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"ping");
        });
        tokio::task::yield_now().await;

        cli.write_all(b"ping").await.unwrap();
        cli.flush().await.unwrap();
        r_task.await.unwrap();

        let mut downloaded = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), cli.read_to_end(&mut downloaded))
            .await
            .expect("SsrTicketStream split write task deadlocked on clobbered write_waker")
            .unwrap();
        w_task.await.unwrap();
        assert_eq!(downloaded, expected);
    }
}
