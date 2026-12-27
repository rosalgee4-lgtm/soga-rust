use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use anyhow::{Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::buffer::{PooledBuf, SlidingReadBuf};

const TLS_CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_CONTENT_APPLICATION_DATA: u8 = 0x17;
const MAX_OBFS_TLS_CHUNK: usize = 16 * 1024;
const OBFS_TLS_BUF_CAP: usize = 18 * 1024;

const OBFS_TLS_CLIENT_CIPHER_SUITES: [u8; 56] = [
    0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0,
    0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67,
    0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00,
    0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
];

const OBFS_TLS_CLIENT_FIXED_EXTS: [u8; 66] = [
    // ec_point_formats (8B)
    0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02,
    // supported_groups (14B)
    0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18,
    // signature_algorithms (36B)
    0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05,
    0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03,
    0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
    // encrypt_then_mac (4B)
    0x00, 0x16, 0x00, 0x00,
    // extended_master_secret (4B)
    0x00, 0x17, 0x00, 0x00,
];

const OBFS_TLS_SERVER_EXTS: [u8; 15] = [
    0xff, 0x01, 0x00, 0x01, 0x00, // renegotiation_info (5B)
    0x00, 0x17, 0x00, 0x00, // extended_master_secret (4B)
    0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, // ec_point_formats (6B)
];

/// Parsed fields from an incoming `simple-obfs` (`obfs=tls`) `ClientHello` record.
#[derive(Clone, Debug)]
pub struct ParsedObfsClientHello {
    pub session_id: [u8; 32],
    pub sni: Option<String>,
    /// Initial Shadowsocks payload embedded in the `SessionTicket` (`0x0023`) extension.
    pub ticket_payload: Bytes,
}

/// Encodes a `simple-obfs` (`obfs=tls`) `ClientHello` record (`217 + host.len() + initial_payload.len()` bytes)
/// embedding `initial_payload` inside the TLS `SessionTicket` (`0x0023`) extension and `host` inside `server_name` (`0x0000`).
pub fn encode_obfs_tls_client_hello(host: &str, initial_payload: &[u8], record: &mut BytesMut) {
    let mut rng = rand::thread_rng();
    let mut random = [0u8; 28];
    rng.fill_bytes(&mut random);
    let ts = (soga_common::ntp::now_secs() as u32).to_be_bytes();

    let mut session_id = [0u8; 32];
    rng.fill_bytes(&mut session_id);

    let hbytes = host.as_bytes();
    let exts_len = 79 + hbytes.len() + initial_payload.len();
    let hs_len = 208 + hbytes.len() + initial_payload.len();
    let rec_len = 212 + hbytes.len() + initial_payload.len();

    record.reserve(5 + rec_len);
    // Outer Record header: 16 03 01 [u16 BE: 212 + host.len() + data.len()]
    record.put_u8(TLS_CONTENT_HANDSHAKE);
    record.put_u16(0x0301);
    record.put_u16(rec_len as u16);

    // Handshake header: 01 00 [u16 BE: 208 + host.len() + data.len()] + 03 03 + 32B rand + 0x20 + 32B sid
    record.put_u8(0x01); // ClientHello
    record.put_u8(((hs_len >> 16) & 0xFF) as u8);
    record.put_u16((hs_len & 0xFFFF) as u16);
    record.put_u16(0x0303); // TLS 1.2
    record.put_slice(&ts);
    record.put_slice(&random);
    record.put_u8(0x20);
    record.put_slice(&session_id);

    // 28 CipherSuites (0x0038 + 56B) + Compression (01 00)
    record.put_u16(OBFS_TLS_CLIENT_CIPHER_SUITES.len() as u16);
    record.put_slice(&OBFS_TLS_CLIENT_CIPHER_SUITES);
    record.put_u8(0x01);
    record.put_u8(0x00);

    // Extensions total length: [u16 BE: 79 + host.len() + data.len()]
    record.put_u16(exts_len as u16);
    // 1. session_ticket (0x0023)
    record.put_u16(0x0023);
    record.put_u16(initial_payload.len() as u16);
    record.put_slice(initial_payload);
    // 2. server_name (0x0000)
    record.put_u16(0x0000);
    record.put_u16((hbytes.len() + 5) as u16);
    record.put_u16((hbytes.len() + 3) as u16);
    record.put_u8(0x00);
    record.put_u16(hbytes.len() as u16);
    record.put_slice(hbytes);
    // 3. 66B fixed 5 extensions
    record.put_slice(&OBFS_TLS_CLIENT_FIXED_EXTS);
}

/// Builds a `simple-obfs` (`obfs=tls`) `ClientHello` record embedding `initial_payload` inside
/// the TLS `SessionTicket` (`0x0023`) extension and `host` inside the `server_name` (`0x0000`) extension.
pub fn build_obfs_tls_client_hello(host: &str, initial_payload: &[u8]) -> BytesMut {
    let mut record = BytesMut::with_capacity(217 + host.len() + initial_payload.len());
    encode_obfs_tls_client_hello(host, initial_payload, &mut record);
    record
}

/// Parses a `simple-obfs` (`obfs=tls`) `ClientHello` record.
pub fn parse_obfs_tls_client_hello(record_body: &[u8]) -> Result<ParsedObfsClientHello> {
    if record_body.len() < 42 || record_body[0] != 0x01 {
        bail!("malformed tls client hello");
    }
    let hs_len = ((record_body[1] as usize) << 16)
        | ((record_body[2] as usize) << 8)
        | (record_body[3] as usize);
    if record_body.len() < 4 + hs_len {
        bail!("malformed tls client hello");
    }

    let body = &record_body[4..4 + hs_len];
    if body.len() < 35 {
        bail!("malformed tls client hello");
    }

    // body[0..2] = client_version, body[2..34] = random
    let sid_len = body[34] as usize;
    let mut cursor = 35;
    if body.len() < cursor + sid_len + 2 {
        bail!("malformed tls client hello");
    }

    let mut session_id = [0u8; 32];
    let copy_sid = sid_len.min(32);
    session_id[..copy_sid].copy_from_slice(&body[cursor..cursor + copy_sid]);
    cursor += sid_len;

    let cs_len = u16::from_be_bytes([body[cursor], body[cursor + 1]]) as usize;
    cursor += 2;
    if body.len() < cursor + cs_len + 1 {
        bail!("malformed tls client hello");
    }
    cursor += cs_len;

    let comp_len = body[cursor] as usize;
    cursor += 1;
    if body.len() < cursor + comp_len {
        bail!("malformed tls client hello");
    }
    cursor += comp_len;

    let mut sni = None;
    let mut ticket_payload = Bytes::new();

    if cursor + 2 <= body.len() {
        let exts_len = u16::from_be_bytes([body[cursor], body[cursor + 1]]) as usize;
        cursor += 2;
        if cursor + exts_len > body.len() {
            bail!("malformed tls client hello");
        }
        let mut ext_slice = &body[cursor..cursor + exts_len];
        while ext_slice.len() >= 4 {
            let ext_type = u16::from_be_bytes([ext_slice[0], ext_slice[1]]);
            let ext_len = u16::from_be_bytes([ext_slice[2], ext_slice[3]]) as usize;
            if ext_slice.len() < 4 + ext_len {
                bail!("malformed tls client hello");
            }
            let ext_data = &ext_slice[4..4 + ext_len];
            match ext_type {
                0x0023 => {
                    ticket_payload = Bytes::copy_from_slice(ext_data);
                }
                0x0000 if ext_data.len() >= 5 => {
                    let name_type = ext_data[2];
                    let name_len = u16::from_be_bytes([ext_data[3], ext_data[4]]) as usize;
                    if name_type == 0x00
                        && name_len > 0
                        && ext_data.len() >= 5 + name_len
                        && let Ok(host) = std::str::from_utf8(&ext_data[5..5 + name_len])
                    {
                        sni = Some(host.to_string());
                    }
                }
                _ => {}
            }
            ext_slice = &ext_slice[4 + ext_len..];
        }
    }

    Ok(ParsedObfsClientHello {
        session_id,
        sni,
        ticket_payload,
    })
}

/// Encodes the standard `simple-obfs` (`obfs=tls`) server response flight:
/// `ServerHello (96B) + ChangeCipherSpec (6B) + HandshakeRecord(0x16 0x03 0x03 [len: u16 BE][first_app_data])`.
///
/// Standard `simple-obfs` clients skip the fixed 105-byte `ServerHello + CCS + 0x16 0x03 0x03` prefix
/// and read `[len: u16 BE][first_app_data]` directly as the initial application payload, while all
/// subsequent server writes use `0x17 0x03 0x03` `ApplicationData` records.
pub fn encode_obfs_tls_server_hello(
    session_id: &[u8; 32],
    first_app_data: &[u8],
    out: &mut BytesMut,
) {
    let mut rng = rand::thread_rng();
    let mut rand28 = [0u8; 28];
    rng.fill_bytes(&mut rand28);
    let ts = (soga_common::ntp::now_secs() as u32).to_be_bytes();

    let sh_body_len = 2 + 32 + 1 + 32 + 2 + 1 + 2 + OBFS_TLS_SERVER_EXTS.len();
    let sh_rec_len = 4 + sh_body_len;

    out.reserve(107 + first_app_data.len());
    // 1. ServerHello (0x16 0x03 0x03, 96 bytes total)
    out.put_u8(TLS_CONTENT_HANDSHAKE);
    out.put_u16(0x0303);
    out.put_u16(sh_rec_len as u16);
    out.put_u8(0x02); // ServerHello
    out.put_u8(0x00);
    out.put_u16(sh_body_len as u16);
    out.put_u16(0x0303);
    out.put_slice(&ts);
    out.put_slice(&rand28);
    out.put_u8(32);
    out.put_slice(session_id);
    out.put_u16(0xCCA8); // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    out.put_u8(0x00);
    out.put_u16(OBFS_TLS_SERVER_EXTS.len() as u16);
    out.put_slice(&OBFS_TLS_SERVER_EXTS);

    // 2. ChangeCipherSpec (0x14 0x03 0x03 0x00 0x01 0x01, 6 bytes)
    out.put_slice(&[TLS_CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);

    // 3. Third record (`0x16 0x03 0x03 [len: u16 BE]`) directly wraps the initial application data!
    out.put_u8(TLS_CONTENT_HANDSHAKE);
    out.put_u16(0x0303);
    out.put_u16(first_app_data.len() as u16);
    out.put_slice(first_app_data);
}

/// Builds the standard `simple-obfs` (`obfs=tls`) `ServerHello + ChangeCipherSpec + 0x16(first_app_data)` flight.
pub fn build_obfs_tls_server_hello(session_id: &[u8; 32], first_app_data: &[u8]) -> BytesMut {
    let mut out = BytesMut::with_capacity(107 + first_app_data.len());
    encode_obfs_tls_server_hello(session_id, first_app_data, &mut out);
    out
}

#[inline]
pub fn encode_app_data_frame(data: &[u8], out: &mut BytesMut) {
    out.reserve(5 + data.len());
    out.put_u8(TLS_CONTENT_APPLICATION_DATA);
    out.put_u16(0x0303);
    out.put_u16(data.len() as u16);
    out.put_slice(data);
}

enum ObfsTlsRole {
    Server { session_id: [u8; 32] },
    Client { host: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObfsTlsRxState {
    ServerAppData,
    ClientAwaitServerHello,
    ClientAwaitChangeCipherSpec,
    ClientAwaitInitialHandshakeData,
    ClientAppData,
}

/// Bidirectional `simple-obfs` (`obfs=tls`) stream framing payloads compatibly with standard
/// `obfs-local` / `obfs-server` (`obfs_tls.c`) and Clash (`tls.go`).
pub struct ObfsTlsStream<S> {
    inner: S,
    role: ObfsTlsRole,
    rx_state: ObfsTlsRxState,
    first_write_done: bool,
    read_buf: SlidingReadBuf,
    leftover: PooledBuf,
    leftover_pos: usize,
    write_buf: PooledBuf,
    write_pos: usize,
    write_waker: Option<Waker>,
    eof: bool,
}

impl<S> ObfsTlsStream<S> {
    pub fn new_server(
        inner: S,
        session_id: [u8; 32],
        initial_ticket_payload: Bytes,
        trailing_wire: Bytes,
    ) -> Self {
        let mut leftover = PooledBuf::acquire(MAX_OBFS_TLS_CHUNK);
        if !initial_ticket_payload.is_empty() {
            leftover.extend_from_slice(&initial_ticket_payload);
        }
        let mut read_buf = SlidingReadBuf::with_capacity(OBFS_TLS_BUF_CAP);
        if !trailing_wire.is_empty() {
            read_buf.extend_from_slice(&trailing_wire);
        }
        Self {
            inner,
            role: ObfsTlsRole::Server { session_id },
            rx_state: ObfsTlsRxState::ServerAppData,
            first_write_done: false,
            read_buf,
            leftover,
            leftover_pos: 0,
            write_buf: PooledBuf::acquire(OBFS_TLS_BUF_CAP),
            write_pos: 0,
            write_waker: None,
            eof: false,
        }
    }

    pub fn new_client(inner: S, host: String) -> Self {
        Self {
            inner,
            role: ObfsTlsRole::Client { host },
            rx_state: ObfsTlsRxState::ClientAwaitServerHello,
            first_write_done: false,
            read_buf: SlidingReadBuf::with_capacity(OBFS_TLS_BUF_CAP),
            leftover: PooledBuf::acquire(MAX_OBFS_TLS_CHUNK),
            leftover_pos: 0,
            write_buf: PooledBuf::acquire(OBFS_TLS_BUF_CAP),
            write_pos: 0,
            write_waker: None,
            eof: false,
        }
    }

    #[inline]
    fn set_write_waker(&mut self, waker: &Waker) {
        if !self.write_waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            self.write_waker = Some(waker.clone());
        }
    }

    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>, zero_msg: &'static str) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, zero_msg)));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                }
            }
        }
        if !self.write_buf.is_empty() {
            self.write_buf.clear();
            self.write_pos = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ObfsTlsStream<S> {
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
            if this.leftover_pos < this.leftover.len() {
                let avail = &this.leftover[this.leftover_pos..];
                let take = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..take]);
                this.leftover_pos += take;
                if this.leftover_pos >= this.leftover.len() {
                    this.leftover.clear();
                    this.leftover_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            if this.eof {
                return Poll::Ready(Ok(()));
            }

            if this.read_buf.len() < 5 {
                match this.read_buf.poll_fill_exact(cx, &mut this.inner, 5) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e))
                        if e.kind() == io::ErrorKind::UnexpectedEof && this.read_buf.is_empty() =>
                    {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
            }

            let (content_type, rec_len) = {
                let s = this.read_buf.as_slice();
                (s[0], u16::from_be_bytes([s[3], s[4]]) as usize)
            };

            match this
                .read_buf
                .poll_fill_exact(cx, &mut this.inner, 5 + rec_len)
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }

            match (this.rx_state, content_type) {
                // Client skips the 1st `0x16` record (`ServerHello`) and any pre-CCS `0x16` records,
                // then consumes `CCS` (`0x14`) and treats the post-CCS `0x16` record as initial server payload.
                (ObfsTlsRxState::ClientAwaitServerHello, TLS_CONTENT_HANDSHAKE) => {
                    this.read_buf.consume(5 + rec_len);
                    this.rx_state = ObfsTlsRxState::ClientAwaitChangeCipherSpec;
                }
                (ObfsTlsRxState::ClientAwaitChangeCipherSpec, TLS_CONTENT_HANDSHAKE) => {
                    this.read_buf.consume(5 + rec_len);
                }
                (ObfsTlsRxState::ClientAwaitChangeCipherSpec, TLS_CONTENT_CHANGE_CIPHER_SPEC) => {
                    this.read_buf.consume(5 + rec_len);
                    this.rx_state = ObfsTlsRxState::ClientAwaitInitialHandshakeData;
                }
                (_, TLS_CONTENT_CHANGE_CIPHER_SPEC) => {
                    this.read_buf.consume(5 + rec_len);
                }
                // Standard `simple-obfs` server wraps its initial application data in the post-CCS `0x16` record!
                (ObfsTlsRxState::ClientAwaitInitialHandshakeData, TLS_CONTENT_HANDSHAKE)
                | (_, TLS_CONTENT_APPLICATION_DATA) => {
                    if matches!(
                        this.rx_state,
                        ObfsTlsRxState::ClientAwaitServerHello
                            | ObfsTlsRxState::ClientAwaitChangeCipherSpec
                            | ObfsTlsRxState::ClientAwaitInitialHandshakeData
                    ) {
                        this.rx_state = ObfsTlsRxState::ClientAppData;
                    }
                    if rec_len == 0 {
                        this.read_buf.consume(5);
                        continue;
                    }
                    let rec_body = &this.read_buf.as_slice()[5..5 + rec_len];
                    let take = rec_body.len().min(buf.remaining());
                    buf.put_slice(&rec_body[..take]);
                    if take < rec_body.len() {
                        this.leftover.clear();
                        this.leftover.extend_from_slice(&rec_body[take..]);
                        this.leftover_pos = 0;
                    }
                    this.read_buf.consume(5 + rec_len);
                    return Poll::Ready(Ok(()));
                }
                (_, other) => {
                    this.read_buf.consume(5 + rec_len);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected simple-obfs TLS content type 0x{other:02x}"),
                    )));
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ObfsTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if this.write_pos < this.write_buf.len() {
            match this.poll_drain_write_buf(cx, "simple-obfs tls write zero") {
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

        let chunk_len = buf.len().min(MAX_OBFS_TLS_CHUNK);
        this.write_pos = 0;
        this.write_buf.clear();
        if !this.first_write_done {
            this.first_write_done = true;
            match &this.role {
                ObfsTlsRole::Client { host } => {
                    encode_obfs_tls_client_hello(host, &buf[..chunk_len], &mut this.write_buf);
                }
                ObfsTlsRole::Server { session_id } => {
                    encode_obfs_tls_server_hello(
                        session_id,
                        &buf[..chunk_len],
                        &mut this.write_buf,
                    );
                }
            }
        } else {
            encode_app_data_frame(&buf[..chunk_len], &mut this.write_buf);
        }

        if let Poll::Ready(Err(e)) = this.poll_drain_write_buf(cx, "simple-obfs tls write zero") {
            this.write_waker = None;
            return Poll::Ready(Err(e));
        }
        this.write_waker = None;
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write_buf(cx, "simple-obfs tls flush zero") {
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
    async fn test_simple_obfs_tls_standard_wire_format_interop_with_clash_and_obfs_local() {
        let sid = [0x42u8; 32];
        let (mut raw_client, raw_server) = tokio::io::duplex(16 * 1024);

        let mut srv = ObfsTlsStream::new_server(
            raw_server,
            sid,
            Bytes::from_static(b"client-ss-init"),
            Bytes::new(),
        );

        let mut init_buf = [0u8; 14];
        srv.read_exact(&mut init_buf).await.unwrap();
        assert_eq!(&init_buf, b"client-ss-init");

        // Server writes 1st chunk (must be wrapped in 3rd record `0x16 0x03 0x03 [len]` right after `ServerHello + CCS`),
        // followed by 2nd chunk (wrapped in `0x17 0x03 0x03 [len]`)!
        srv.write_all(b"ss-first-salt-body").await.unwrap();
        srv.write_all(b"ss-second-body").await.unwrap();
        srv.flush().await.unwrap();

        // Verify exact 105-byte `ServerHello (96B) + CCS (6B) + 0x16 0x03 0x03 (3B)` wire layout!
        let mut prefix_105 = [0u8; 105];
        raw_client.read_exact(&mut prefix_105).await.unwrap();
        // ServerHello (96B): 0x16 0x03 0x03 0x00 0x5b (91) ...
        assert_eq!(&prefix_105[..5], &[0x16, 0x03, 0x03, 0x00, 91]);
        assert_eq!(&prefix_105[5..9], &[0x02, 0x00, 0x00, 87]);
        assert_eq!(&prefix_105[81..96], &OBFS_TLS_SERVER_EXTS);
        // ChangeCipherSpec (6B) at offset 96..102
        assert_eq!(&prefix_105[96..102], &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        // 3rd record starts at offset 102..105 with `0x16 0x03 0x03`!
        assert_eq!(&prefix_105[102..105], &[0x16, 0x03, 0x03]);

        let first_len = raw_client.read_u16().await.unwrap() as usize;
        assert_eq!(first_len, b"ss-first-salt-body".len());
        let mut first_payload = vec![0u8; first_len];
        raw_client.read_exact(&mut first_payload).await.unwrap();
        assert_eq!(first_payload, b"ss-first-salt-body");

        // Subsequent record must be `0x17 0x03 0x03` ApplicationData
        let mut second_hdr = [0u8; 5];
        raw_client.read_exact(&mut second_hdr).await.unwrap();
        assert_eq!(&second_hdr[..3], &[0x17, 0x03, 0x03]);
        let second_len = u16::from_be_bytes([second_hdr[3], second_hdr[4]]) as usize;
        assert_eq!(second_len, b"ss-second-body".len());
        let mut second_payload = vec![0u8; second_len];
        raw_client.read_exact(&mut second_payload).await.unwrap();
        assert_eq!(second_payload, b"ss-second-body");

        // Also verify `ObfsTlsStream::new_client` extracts the 2nd `0x16` record payload without skipping it!
        let (c_wire, mut s_wire) = tokio::io::duplex(16 * 1024);
        let mut obfs_cli = ObfsTlsStream::new_client(c_wire, "example.com".to_string());
        let std_flight = build_obfs_tls_server_hello(&sid, b"first-from-std-srv");
        s_wire.write_all(&std_flight).await.unwrap();
        let mut app2 = BytesMut::new();
        encode_app_data_frame(b"-and-second", &mut app2);
        s_wire.write_all(&app2).await.unwrap();
        s_wire.shutdown().await.unwrap();

        let mut all_cli_read = Vec::new();
        obfs_cli.read_to_end(&mut all_cli_read).await.unwrap();
        assert_eq!(all_cli_read, b"first-from-std-srv-and-second");

        // Verify ClientHello exact wire layout: `217 + host.len() + data.len()` bytes
        for (host, payload) in [("cloudfront.net", &b"ss-init-frame"[..]), ("", &b"no-host"[..])] {
            let ch = build_obfs_tls_client_hello(host, payload);
            assert_eq!(ch.len(), 217 + host.len() + payload.len());
            assert_eq!(&ch[0..3], &[0x16, 0x03, 0x01]);
            assert_eq!(
                u16::from_be_bytes([ch[3], ch[4]]) as usize,
                212 + host.len() + payload.len()
            );
            assert_eq!(&ch[5..7], &[0x01, 0x00]);
            assert_eq!(
                u16::from_be_bytes([ch[7], ch[8]]) as usize,
                208 + host.len() + payload.len()
            );
            assert_eq!(u16::from_be_bytes([ch[76], ch[77]]), 0x0038);
            assert_eq!(&ch[78..134], &OBFS_TLS_CLIENT_CIPHER_SUITES);
            assert_eq!(&ch[134..136], &[0x01, 0x00]);
            assert_eq!(
                u16::from_be_bytes([ch[136], ch[137]]) as usize,
                79 + host.len() + payload.len()
            );
            let parsed = parse_obfs_tls_client_hello(&ch[5..]).unwrap();
            assert_eq!(&parsed.ticket_payload[..], payload);
            if host.is_empty() {
                assert_eq!(parsed.sni, None);
            } else {
                assert_eq!(parsed.sni.as_deref(), Some(host));
            }
        }
    }

    #[tokio::test]
    async fn test_obfs_tls_split_duplex64_concurrent_read_never_clobbers_write_waker() {
        let (c_raw, s_raw) = tokio::io::duplex(64);
        let mut cli = ObfsTlsStream::new_client(c_raw, "waker.test".to_string());
        let srv = ObfsTlsStream::new_server(s_raw, [0x11u8; 32], Bytes::new(), Bytes::new());
        let (mut srv_rd, mut srv_wr) = tokio::io::split(srv);

        let large = vec![0x5Cu8; 8192];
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
            let mut b = [0u8; 6];
            srv_rd.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"uplink");
        });
        tokio::task::yield_now().await;

        // Send a raw 0x17 frame into server read side while `srv_wr` is blocked on 64B pipe
        let mut f = BytesMut::new();
        encode_app_data_frame(b"uplink", &mut f);
        cli.inner.write_all(&f).await.unwrap();
        r_task.await.unwrap();

        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), cli.read_to_end(&mut got))
            .await
            .expect("ObfsTlsStream split write task deadlocked on clobbered write_waker")
            .unwrap();
        w_task.await.unwrap();
        assert_eq!(got, expected);
    }
}
