use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::{Result, bail};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use rand::RngCore;
use soga_crypto::TimedExactReplayFilter;
use soga_crypto::aead::hmac_sha1;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Default clock skew tolerance for SSR `tls1.2_ticket_auth` (`24h = 86400s`, standard SSR spec).
pub const DEFAULT_TICKET_MAX_TIME_DIFF_SECS: u64 = 86_400;

const MAX_TICKET_APP_CHUNK: usize = 4096;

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

/// Builds the SSR `tls1.2_ticket_authServerHello + ChangeCipherSpec + EncryptedFinished` response.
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

    // ChangeCipherSpec + 32B dummy EncryptedHandshake
    out.put_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    let mut fin = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut fin);
    out.put_u8(0x16);
    out.put_u16(0x0303);
    out.put_u16(32);
    out.put_slice(&fin);
    out
}

/// Verifies the server's `ServerHello` HMAC-SHA1 signature on the client side.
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
    // Standard SSR ServerHello HMAC verification checks `HMAC-SHA1(master_key || session_id, srv_random[0..22])[0..10]`
    verify_ticket_auth_random(
        &srv_random,
        master_key,
        session_id,
        DEFAULT_TICKET_MAX_TIME_DIFF_SECS,
        None,
    )
}

/// Builds the client's `ChangeCipherSpec + EncryptedFinished` flight sent before the first `0x17 0x03 0x03` frame.
pub fn build_ticket_client_ccs_finished() -> BytesMut {
    let mut out = BytesMut::with_capacity(43);
    out.put_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    let mut fin = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut fin);
    out.put_u8(0x16);
    out.put_u16(0x0303);
    out.put_u16(32);
    out.put_slice(&fin);
    out
}

/// Framed `0x17 0x03 0x03` TLS ApplicationData stream used after SSR `tls1.2_ticket_auth` handshake completes.
pub struct SsrTicketStream<S> {
    inner: S,
    read_raw: BytesMut,
    decoded_queue: VecDeque<Bytes>,
    write_buf: BytesMut,
    prepend_client_ccs: bool,
    replay_keepalive: Option<Arc<TimedExactReplayFilter>>,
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
        Self {
            inner,
            read_raw,
            decoded_queue: VecDeque::new(),
            write_buf: BytesMut::with_capacity(8192),
            prepend_client_ccs,
            replay_keepalive,
            eof: false,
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

        if !this.write_buf.is_empty() {
            let _ = this.poll_drain_write_buf(cx, "SSR ticket write zero");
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
            std::task::ready!(this.poll_drain_write_buf(cx, "SSR ticket write zero"))?;
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if this.prepend_client_ccs {
            this.prepend_client_ccs = false;
            this.write_buf
                .extend_from_slice(&build_ticket_client_ccs_finished());
        }

        let chunk = buf.len().min(MAX_TICKET_APP_CHUNK);
        this.write_buf.reserve(5 + chunk);
        this.write_buf.put_u8(0x17);
        this.write_buf.put_u16(0x0303);
        this.write_buf.put_u16(chunk as u16);
        this.write_buf.put_slice(&buf[..chunk]);

        if let Poll::Ready(Err(e)) = this.poll_drain_write_buf(cx, "SSR ticket write zero") {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(chunk))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_drain_write_buf(cx, "SSR ticket flush zero"))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut this = self;
        std::task::ready!(this.as_mut().poll_flush(cx))?;
        Pin::new(&mut this.get_mut().inner).poll_shutdown(cx)
    }
}
