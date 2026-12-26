use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use anyhow::{Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::buffer::{PooledBuf, SlidingReadBuf};
use crate::deferred::DeferredWriteStream;

const TLS_CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_CONTENT_APPLICATION_DATA: u8 = 0x17;
const MAX_OBFS_TLS_CHUNK: usize = 16 * 1024;
const OBFS_TLS_BUF_CAP: usize = 18 * 1024;

/// Parsed fields from an incoming `simple-obfs` (`obfs=tls`) `ClientHello` record.
#[derive(Clone, Debug)]
pub struct ParsedObfsClientHello {
    pub session_id: [u8; 32],
    pub sni: Option<String>,
    /// Initial Shadowsocks payload embedded in the `SessionTicket` (`0x0023`) extension.
    pub ticket_payload: Bytes,
}

/// Encodes a `simple-obfs` (`obfs=tls`) `ClientHello` record embedding `initial_payload` inside
/// the TLS `SessionTicket` (`0x0023`) extension and `host` inside `server_name` (`0x0000`) into `record`.
pub fn encode_obfs_tls_client_hello(host: &str, initial_payload: &[u8], record: &mut BytesMut) {
    let mut rng = rand::thread_rng();
    let mut random = [0u8; 28];
    rng.fill_bytes(&mut random);
    let ts = (soga_common::ntp::now_secs() as u32).to_be_bytes();

    let mut session_id = [0u8; 32];
    rng.fill_bytes(&mut session_id);

    // Extensions: SessionTicket (0x0023) + ServerName (0x0000) + EC/Signature basics
    let mut exts = PooledBuf::acquire(initial_payload.len() + host.len() + 64);

    // 1. SessionTicket (0x0023) carrying the initial proxy ciphertext
    exts.put_u16(0x0023);
    exts.put_u16(initial_payload.len() as u16);
    exts.put_slice(initial_payload);

    // 2. ServerName (0x0000)
    if !host.is_empty() {
        let hbytes = host.as_bytes();
        let list_len = 3 + hbytes.len();
        exts.put_u16(0x0000);
        exts.put_u16((2 + list_len) as u16);
        exts.put_u16(list_len as u16);
        exts.put_u8(0x00);
        exts.put_u16(hbytes.len() as u16);
        exts.put_slice(hbytes);
    }

    // 3. Supported Groups & Renegotiation Info
    exts.put_slice(&[
        0xFF, 0x01, 0x00, 0x01, 0x00, // renegotiation_info
        0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D, // x25519
        0x00, 0x0B, 0x00, 0x02, 0x01, 0x00, // ec_point_formats
    ]);

    let cipher_suites: &[u8] = &[
        0xC0, 0x2B, 0xC0, 0x2F, 0xCC, 0xA9, 0xCC, 0xA8, 0xC0, 0x2C, 0xC0, 0x30,
    ];

    let hs_len = 2 + 4 + 28 + 1 + 32 + 2 + cipher_suites.len() + 2 + 2 + exts.len();
    let rec_len = 4 + hs_len;

    record.reserve(5 + rec_len);
    record.put_u8(TLS_CONTENT_HANDSHAKE);
    record.put_u16(0x0301);
    record.put_u16(rec_len as u16);
    record.put_u8(0x01); // ClientHello
    record.put_u8(((hs_len >> 16) & 0xFF) as u8);
    record.put_u16((hs_len & 0xFFFF) as u16);
    record.put_u16(0x0303); // TLS 1.2
    record.put_slice(&ts);
    record.put_slice(&random);
    record.put_u8(32);
    record.put_slice(&session_id);
    record.put_u16(cipher_suites.len() as u16);
    record.put_slice(cipher_suites);
    record.put_u8(1); // compression methods len
    record.put_u8(0x00); // null compression
    record.put_u16(exts.len() as u16);
    record.put_slice(&exts);
}

/// Builds a `simple-obfs` (`obfs=tls`) `ClientHello` record embedding `initial_payload` inside
/// the TLS `SessionTicket` (`0x0023`) extension and `host` inside the `server_name` (`0x0000`) extension.
pub fn build_obfs_tls_client_hello(host: &str, initial_payload: &[u8]) -> BytesMut {
    let mut record = BytesMut::with_capacity(160 + host.len() + initial_payload.len());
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

/// Builds the 102-byte `ServerHello + ChangeCipherSpec + EncryptedHandshake` prefix
/// followed immediately by an initial `0x17 0x03 0x03ApplicationData` record.
pub fn build_obfs_tls_server_hello(session_id: &[u8; 32], first_app_data: &[u8]) -> BytesMut {
    let mut rng = rand::thread_rng();
    let mut rand28 = [0u8; 28];
    rng.fill_bytes(&mut rand28);
    let ts = (soga_common::ntp::now_secs() as u32).to_be_bytes();

    let mut sh_exts = BytesMut::new();
    sh_exts.put_slice(&[
        0xFF, 0x01, 0x00, 0x01, 0x00, // renegotiation_info
        0x00, 0x0B, 0x00, 0x02, 0x01, 0x00, // ec_point_formats
    ]);

    let sh_body_len = 2 + 32 + 1 + 32 + 2 + 1 + 2 + sh_exts.len();
    let sh_rec_len = 4 + sh_body_len;

    let mut out = BytesMut::with_capacity(128 + first_app_data.len());
    // 1. ServerHello (0x16 0x03 0x03)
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
    out.put_u16(sh_exts.len() as u16);
    out.put_slice(&sh_exts);

    // 2. ChangeCipherSpec (0x14 0x03 0x03 0x00 0x01 0x01)
    out.put_slice(&[TLS_CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);

    // 3. Encrypted Finished dummy record (0x16 0x03 0x03 0x00 0x20 + 32 random bytes)
    let mut dummy_fin = [0u8; 32];
    rng.fill_bytes(&mut dummy_fin);
    out.put_u8(TLS_CONTENT_HANDSHAKE);
    out.put_u16(0x0303);
    out.put_u16(32);
    out.put_slice(&dummy_fin);

    // 4. First ApplicationData record if non-empty
    if !first_app_data.is_empty() {
        encode_app_data_frame(first_app_data, &mut out);
    }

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
    Server,
    Client { host: String },
}

/// Bidirectional `simple-obfs` (`obfs=tls`) stream framing payloads as `0x17 0x03 0x03`
/// TLS ApplicationData records, backed by [`SlidingReadBuf`], [`PooledBuf`], and [`DeferredWriteStream`].
pub struct ObfsTlsStream<S> {
    inner: DeferredWriteStream<S>,
    role: ObfsTlsRole,
    first_write_done: bool,
    read_buf: SlidingReadBuf,
    leftover: PooledBuf,
    leftover_pos: usize,
    write_buf: PooledBuf,
    write_pos: usize,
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
        // Coalesce the 102-byte `ServerHello + ChangeCipherSpec + EncryptedFinished` flight with
        // the server's first `0x17 ApplicationData` record within the 100ms `DeferredWriteStream` window!
        let server_hello_hdr = build_obfs_tls_server_hello(&session_id, &[]).freeze();
        Self {
            inner: DeferredWriteStream::new(inner, server_hello_hdr),
            role: ObfsTlsRole::Server,
            first_write_done: true,
            read_buf,
            leftover,
            leftover_pos: 0,
            write_buf: PooledBuf::acquire(OBFS_TLS_BUF_CAP),
            write_pos: 0,
            eof: false,
        }
    }

    pub fn new_client(inner: S, host: String) -> Self {
        Self {
            // Empty header skips timer allocation and acts as zero-overhead passthrough while
            // `first_write_done == false` defers & coalesces `ClientHello + SessionTicket(first_payload)`!
            inner: DeferredWriteStream::new(inner, Bytes::new()),
            role: ObfsTlsRole::Client { host },
            first_write_done: false,
            read_buf: SlidingReadBuf::with_capacity(OBFS_TLS_BUF_CAP),
            leftover: PooledBuf::acquire(MAX_OBFS_TLS_CHUNK),
            leftover_pos: 0,
            write_buf: PooledBuf::acquire(OBFS_TLS_BUF_CAP),
            write_pos: 0,
            eof: false,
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

        if this.write_pos < this.write_buf.len() {
            let _ = this.poll_drain_write_buf(cx, "simple-obfs tls write zero");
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

            match content_type {
                TLS_CONTENT_APPLICATION_DATA => {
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
                // Skip ServerHello / ChangeCipherSpec / NewSessionTicket records transparently
                TLS_CONTENT_HANDSHAKE | TLS_CONTENT_CHANGE_CIPHER_SPEC => {
                    this.read_buf.consume(5 + rec_len);
                }
                other => {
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
            std::task::ready!(this.poll_drain_write_buf(cx, "simple-obfs tls write zero"))?;
        }

        if buf.is_empty() {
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
                ObfsTlsRole::Server => {
                    encode_app_data_frame(&buf[..chunk_len], &mut this.write_buf);
                }
            }
        } else {
            encode_app_data_frame(&buf[..chunk_len], &mut this.write_buf);
        }

        if let Poll::Ready(Err(e)) = this.poll_drain_write_buf(cx, "simple-obfs tls write zero") {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write_buf(cx, "simple-obfs tls flush zero") {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut this = self;
        match this.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.get_mut().inner).poll_shutdown(cx)
    }
}
