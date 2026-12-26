use std::io::{self, Cursor, Read, Write};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use bytes::{Buf, BytesMut};
use rustls::{ClientConnection, Connection, ProtocolVersion, ServerConnection};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::BoxStream;

/// Shared lock-free control handle enabling `XTLS-RPRX-Vision` (`protocol/vless/vision.rs`)
/// to transition [`DirectTlsStream`] from outer TLS record encryption/decryption into zero-copy
/// raw TCP direct splice mode upon `CommandPaddingDirect (0x02)`.
#[derive(Debug, Default)]
pub struct VisionDirectControl {
    read_direct: AtomicBool,
    write_direct: AtomicBool,
}

impl VisionDirectControl {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[inline]
    pub fn enable_read_direct(&self) {
        self.read_direct.store(true, Ordering::Release);
    }

    #[inline]
    pub fn enable_write_direct(&self) {
        self.write_direct.store(true, Ordering::Release);
    }

    #[inline]
    pub fn enable_both_direct(&self) {
        self.enable_read_direct();
        self.enable_write_direct();
    }

    #[inline]
    pub fn is_read_direct(&self) -> bool {
        self.read_direct.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_write_direct(&self) -> bool {
        self.write_direct.load(Ordering::Acquire)
    }
}

/// Maximum wire size of a single TLS record (`5`-byte header + `u16::MAX` payload = `65,540` bytes).
pub const MAX_TLS_RECORD_WIRE_LEN: usize = 5 + (u16::MAX as usize);

/// Standard maximum encrypted TLS record size (`5` + `16384` + `2048` = `18,437` bytes).
/// Any transient buffer larger than this is freed immediately after feeding `rustls`.
const REUSABLE_TLS_RECORD_CAP: usize = 5 + 16_384 + 2_048;

/// Custom `rustls::Connection` driver stream exposing zero-copy raw TCP
/// passthrough once `XTLS-RPRX-Vision` signals `CommandPaddingDirect (0x02)`.
///
/// Unlike black-box `tokio_rustls::TlsStream`, `DirectTlsStream` reads strictly one TLS record at
/// a time (`5`-byte header + `u16` length, bounded by [`MAX_TLS_RECORD_WIRE_LEN`]) when
/// `rustls::Connection::wants_read()` is true, preventing unbounded ciphertext buffering and
/// halting socket reads immediately upon TLS `close_notify`.
pub struct DirectTlsStream<S = BoxStream> {
    inner: S,
    conn: Connection,
    rx_hdr: [u8; 5],
    rx_hdr_filled: u8,
    rx_record: Vec<u8>,
    rx_record_filled: usize,
    rx_direct_consumed: usize,
    tls_tx_buf: BytesMut,
    write_waker: Option<Waker>,
    direct_ctrl: Arc<VisionDirectControl>,
    tls_eof: bool,
}

impl<S> DirectTlsStream<S> {
    pub fn new_server(inner: S, server_conn: ServerConnection) -> Self {
        Self::from_connection(inner, Connection::Server(server_conn))
    }

    pub fn new_client(inner: S, client_conn: ClientConnection) -> Self {
        Self::from_connection(inner, Connection::Client(client_conn))
    }

    pub fn from_connection(inner: S, conn: Connection) -> Self {
        Self {
            inner,
            conn,
            rx_hdr: [0u8; 5],
            rx_hdr_filled: 0,
            rx_record: Vec::new(),
            rx_record_filled: 0,
            rx_direct_consumed: 0,
            tls_tx_buf: BytesMut::with_capacity(16 * 1024),
            write_waker: None,
            direct_ctrl: VisionDirectControl::new(),
            tls_eof: false,
        }
    }

    #[inline]
    fn set_write_waker(&mut self, waker: &Waker) {
        if !self.write_waker.as_ref().is_some_and(|w| w.will_wake(waker)) {
            self.write_waker = Some(waker.clone());
        }
    }

    /// Returns the shared [`VisionDirectControl`] switch handle.
    #[inline]
    pub fn direct_control(&self) -> Arc<VisionDirectControl> {
        Arc::clone(&self.direct_ctrl)
    }

    #[inline]
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    #[inline]
    pub fn is_tls13(&self) -> bool {
        self.conn.protocol_version() == Some(ProtocolVersion::TLSv1_3)
    }

    #[inline]
    pub fn negotiated_alpn(&self) -> Option<String> {
        self.conn
            .alpn_protocol()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(ToOwned::to_owned)
    }

    #[inline]
    pub fn server_name(&self) -> Option<String> {
        match &self.conn {
            Connection::Server(srv) => srv.server_name().map(ToOwned::to_owned),
            Connection::Client(_) => None,
        }
    }

    #[inline]
    pub fn inner(&self) -> &S {
        &self.inner
    }

    #[inline]
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> DirectTlsStream<S> {
    /// Drives the TLS handshake to completion asynchronously before handing the stream to upper layers.
    pub async fn complete_handshake(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_handshake(cx)).await
    }

    fn pull_rustls_tx(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            let mut vec_adapt = BytesMutWriter(&mut self.tls_tx_buf);
            let n = self.conn.write_tls(&mut vec_adapt)?;
            if n == 0 {
                break;
            }
        }
        Ok(())
    }

    fn poll_drain_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.pull_rustls_tx()?;
        while !self.tls_tx_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tls_tx_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS write_tls underlying transport returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tls_tx_buf.advance(n),
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Reads strictly one TLS record (`5`-byte header + `u16` body length, `<= 65540` bytes) from
    /// `self.inner` and feeds it into `self.conn.read_tls` + `self.conn.process_new_packets()`.
    ///
    /// Returns `Ok(true)` when a record was read and processed, or `Ok(false)` on clean TCP EOF at a
    /// record boundary.
    fn poll_read_single_record(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        while (self.rx_hdr_filled as usize) < 5 {
            let start = self.rx_hdr_filled as usize;
            let mut rb = ReadBuf::new(&mut self.rx_hdr[start..5]);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        if self.rx_hdr_filled == 0 {
                            self.tls_eof = true;
                            self.rx_record = Vec::new();
                            self.conn.read_tls(&mut Cursor::new(&[]))?;
                            let _ = self.conn.process_new_packets();
                            return Poll::Ready(Ok(false));
                        }
                        self.rx_record = Vec::new();
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated TLS record header at EOF",
                        )));
                    }
                    self.rx_hdr_filled += n as u8;
                }
            }
        }

        let record_len = u16::from_be_bytes([self.rx_hdr[3], self.rx_hdr[4]]) as usize;
        let total_wire_len = 5 + record_len;
        debug_assert!(total_wire_len <= MAX_TLS_RECORD_WIRE_LEN);

        if self.rx_record_filled == 0 {
            if self.rx_record.capacity() < total_wire_len {
                self.rx_record
                    .reserve_exact(total_wire_len - self.rx_record.capacity());
            }
            self.rx_record.resize(total_wire_len, 0);
            self.rx_record[..5].copy_from_slice(&self.rx_hdr);
            self.rx_record_filled = 5;
        }

        while self.rx_record_filled < total_wire_len {
            let mut rb = ReadBuf::new(&mut self.rx_record[self.rx_record_filled..total_wire_len]);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        self.rx_record = Vec::new();
                        self.rx_hdr_filled = 0;
                        self.rx_record_filled = 0;
                        self.rx_direct_consumed = 0;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated TLS record body at EOF",
                        )));
                    }
                    self.rx_record_filled += n;
                }
            }
        }

        let mut fed = 0usize;
        let feed_res: io::Result<()> = (|| {
            while fed < total_wire_len {
                let mut cursor = Cursor::new(&self.rx_record[fed..total_wire_len]);
                let consumed = self.conn.read_tls(&mut cursor)?;
                fed += consumed;
                let io_state = self.conn.process_new_packets().map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("TLS error: {e}"))
                })?;
                if io_state.peer_has_closed() {
                    self.tls_eof = true;
                    break;
                }
                if consumed == 0 {
                    break;
                }
            }
            Ok(())
        })();

        self.rx_hdr_filled = 0;
        self.rx_record_filled = 0;
        self.rx_direct_consumed = 0;
        if self.tls_eof
            || self.rx_record.capacity() > REUSABLE_TLS_RECORD_CAP
            || feed_res.is_err()
        {
            self.rx_record = Vec::new();
        } else {
            self.rx_record.clear();
        }

        feed_res?;
        Poll::Ready(Ok(true))
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match self.poll_drain_tx(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            if !self.conn.is_handshaking() {
                let _ = Pin::new(&mut self.inner).poll_flush(cx);
                return Poll::Ready(Ok(()));
            }
            if self.tls_eof || !self.conn.wants_read() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during TLS handshake",
                )));
            }

            match self.poll_read_single_record(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(false)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF during TLS handshake",
                    )));
                }
                Poll::Ready(Ok(true)) => {}
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for DirectTlsStream<S> {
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
            // 1. Always drain any already-decrypted plaintext bytes buffered inside `rustls` first!
            let unfilled = buf.initialize_unfilled();
            match this.conn.reader().read(unfilled) {
                Ok(n) if n > 0 => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Ok(0) => {
                    if !this.direct_ctrl.is_read_direct() && this.tls_eof {
                        return Poll::Ready(Ok(()));
                    }
                }
                Ok(_) => unreachable!(),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }

            // 2. Vision Direct-Splice mode: bypass outer TLS record decryption completely!
            if this.direct_ctrl.is_read_direct() {
                if this.rx_record_filled > 0 {
                    let avail = &this.rx_record[this.rx_direct_consumed..this.rx_record_filled];
                    if !avail.is_empty() {
                        let take = avail.len().min(buf.remaining());
                        buf.put_slice(&avail[..take]);
                        this.rx_direct_consumed += take;
                        if this.rx_direct_consumed >= this.rx_record_filled {
                            this.rx_record = Vec::new();
                            this.rx_hdr_filled = 0;
                            this.rx_record_filled = 0;
                            this.rx_direct_consumed = 0;
                        }
                        return Poll::Ready(Ok(()));
                    }
                } else if this.rx_hdr_filled > 0 {
                    let hdr_len = this.rx_hdr_filled as usize;
                    let avail = &this.rx_hdr[this.rx_direct_consumed..hdr_len];
                    if !avail.is_empty() {
                        let take = avail.len().min(buf.remaining());
                        buf.put_slice(&avail[..take]);
                        this.rx_direct_consumed += take;
                        if this.rx_direct_consumed >= hdr_len {
                            this.rx_hdr_filled = 0;
                            this.rx_direct_consumed = 0;
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            // 3. Once `close_notify` (or clean EOF) has been observed and all plaintext drained,
            // return EOF immediately without reading post-`close_notify` trailing garbage!
            if this.tls_eof {
                return Poll::Ready(Ok(()));
            }

            if !this.conn.wants_read() {
                this.tls_eof = true;
                this.rx_record = Vec::new();
                return Poll::Ready(Ok(()));
            }

            match this.poll_read_single_record(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(false)) => continue,
                Poll::Ready(Ok(true)) => {
                    // Only handle spontaneous TLS post-handshake responses (e.g. KeyUpdate):
                    // never clobber an active suspended writer's waker on `inner`!
                    if this.conn.wants_write() {
                        this.pull_rustls_tx()?;
                        if let Some(ref w) = this.write_waker {
                            w.wake_by_ref();
                        } else {
                            let _ = this.poll_drain_tx(cx);
                        }
                    }
                    continue;
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for DirectTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        // Drain any pending TLS records before writing new data or switching to direct mode.
        match this.poll_drain_tx(cx) {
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

        if buf.is_empty() {
            this.write_waker = None;
            return Poll::Ready(Ok(0));
        }

        // Vision Direct-Splice mode: write directly to the underlying TCP socket with zero outer encryption!
        if this.direct_ctrl.is_write_direct() {
            return match Pin::new(&mut this.inner).poll_write(cx, buf) {
                Poll::Pending => {
                    this.set_write_waker(cx.waker());
                    Poll::Pending
                }
                Poll::Ready(res) => {
                    this.write_waker = None;
                    Poll::Ready(res)
                }
            };
        }

        let written = this.conn.writer().write(buf)?;
        this.pull_rustls_tx()?;
        if let Poll::Ready(Err(e)) = this.poll_drain_tx(cx) {
            this.write_waker = None;
            return Poll::Ready(Err(e));
        }
        this.write_waker = None;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_tx(cx) {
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
        let this = self.get_mut();
        if !this.direct_ctrl.is_write_direct() {
            this.conn.send_close_notify();
        }
        match this.poll_drain_tx(cx) {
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

struct BytesMutWriter<'a>(&'a mut BytesMut);

impl Write for BytesMutWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rustls::RootCertStore;
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::transport::tls::{
        build_server_tls_config, ensure_rustls_crypto_provider, generate_self_signed_cert,
        ring_crypto_provider,
    };

    #[tokio::test]
    async fn test_direct_tls_stream_handshake_and_vision_raw_tcp_splice() {
        ensure_rustls_crypto_provider();
        let (certs, key) = generate_self_signed_cert(&["vision.example.com".to_string()]).unwrap();
        let srv_cfg = build_server_tls_config(certs.clone(), key, &["h2".to_string()]).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(certs[0].clone()).unwrap();
        let mut cli_cfg =
            rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        cli_cfg.alpn_protocols = vec![b"h2".to_vec()];

        let (c_raw, s_raw) = tokio::io::duplex(32 * 1024);
        let s_conn = ServerConnection::new(srv_cfg).unwrap();
        let c_conn = ClientConnection::new(
            Arc::new(cli_cfg),
            ServerName::try_from("vision.example.com").unwrap(),
        )
        .unwrap();

        let mut srv = DirectTlsStream::new_server(s_raw, s_conn);
        let mut cli = DirectTlsStream::new_client(c_raw, c_conn);

        tokio::try_join!(srv.complete_handshake(), cli.complete_handshake()).unwrap();
        assert!(srv.is_tls13());
        assert_eq!(srv.negotiated_alpn().as_deref(), Some("h2"));
        assert_eq!(srv.server_name().as_deref(), Some("vision.example.com"));

        // Phase 1: Encrypted TLS 1.3 payload exchange
        cli.write_all(b"vision-padding-cmd-02").await.unwrap();
        cli.flush().await.unwrap();
        let mut p1 = [0u8; 21];
        srv.read_exact(&mut p1).await.unwrap();
        assert_eq!(&p1, b"vision-padding-cmd-02");

        // Phase 2: Both sides activate Vision Direct raw TCP splice!
        cli.direct_control().enable_both_direct();
        srv.direct_control().enable_both_direct();

        cli.write_all(b"\x17\x03\x03\x00\x08rawslice").await.unwrap();
        let mut raw_spliced = [0u8; 13];
        srv.read_exact(&mut raw_spliced).await.unwrap();
        assert_eq!(&raw_spliced, b"\x17\x03\x03\x00\x08rawslice");
    }

    #[tokio::test]
    async fn test_direct_tls_close_notify_stops_before_256kib_trailing_garbage() {
        ensure_rustls_crypto_provider();
        let (certs, key) = generate_self_signed_cert(&["bounded.example.com".to_string()]).unwrap();
        let srv_cfg = build_server_tls_config(certs.clone(), key, &["h2".to_string()]).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(certs[0].clone()).unwrap();
        let mut cli_cfg =
            rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        cli_cfg.alpn_protocols = vec![b"h2".to_vec()];

        // 512 KiB pipe so client can flood 256 KiB of post-`close_notify` garbage without blocking or closing TCP!
        let (c_raw, s_raw) = tokio::io::duplex(512 * 1024);
        let s_conn = ServerConnection::new(srv_cfg).unwrap();
        let c_conn = ClientConnection::new(
            Arc::new(cli_cfg),
            ServerName::try_from("bounded.example.com").unwrap(),
        )
        .unwrap();

        let mut srv = DirectTlsStream::new_server(s_raw, s_conn);
        let mut cli = DirectTlsStream::new_client(c_raw, c_conn);

        tokio::try_join!(srv.complete_handshake(), cli.complete_handshake()).unwrap();

        // Client sends application payload, followed by TLS `close_notify`, followed by 256 KiB of raw garbage
        // while keeping the underlying TCP stream open!
        cli.write_all(b"final-app-frame").await.unwrap();
        cli.conn.send_close_notify();
        cli.flush().await.unwrap();

        let garbage = vec![0xDEu8; 256 * 1024];
        cli.inner_mut().write_all(&garbage).await.unwrap();
        cli.inner_mut().flush().await.unwrap();

        // Server drains the decrypted payload, then must immediately observe clean EOF (`Ok(0)`) upon `close_notify`.
        let mut buf = [0u8; 64];
        let n1 = srv.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], b"final-app-frame");
        assert!(srv.rx_record.capacity() <= MAX_TLS_RECORD_WIRE_LEN);

        let n2 = srv.read(&mut buf).await.unwrap();
        assert_eq!(n2, 0, "expected clean EOF immediately after TLS close_notify");
        assert!(srv.tls_eof);
        assert_eq!(
            srv.rx_record.capacity(),
            0,
            "receive record buffer must be released upon close_notify"
        );
        assert_eq!(srv.rx_hdr_filled, 0);

        // Subsequent reads also immediately return `Ok(0)` without pulling trailing garbage.
        assert_eq!(srv.read(&mut buf).await.unwrap(), 0);

        // Verify ALL 256 KiB of trailing garbage remained untouched in the underlying transport!
        let mut untouched = vec![0u8; 256 * 1024];
        srv.inner_mut().read_exact(&mut untouched).await.unwrap();
        assert!(untouched.iter().all(|&b| b == 0xDE));
    }

    #[tokio::test]
    async fn test_direct_tls_stream_split_duplex64_concurrent_read_never_clobbers_write_waker() {
        use std::time::Duration;

        ensure_rustls_crypto_provider();
        let (certs, key) = generate_self_signed_cert(&["split.waker.local".to_string()]).unwrap();
        let mut srv_cfg_raw =
            (*build_server_tls_config(certs.clone(), key, &["h2".to_string()]).unwrap()).clone();
        srv_cfg_raw.send_tls13_tickets = 0;
        let srv_cfg = Arc::new(srv_cfg_raw);

        let mut roots = RootCertStore::empty();
        roots.add(certs[0].clone()).unwrap();
        let cli_cfg = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        // Tiny 64-byte duplex pipe forces multi-poll `Poll::Pending` backpressure on TLS records!
        let (c_raw, s_raw) = tokio::io::duplex(64);
        let mut srv = DirectTlsStream::new_server(s_raw, ServerConnection::new(srv_cfg).unwrap());
        let mut cli = DirectTlsStream::new_client(
            c_raw,
            ClientConnection::new(
                Arc::new(cli_cfg),
                ServerName::try_from("split.waker.local").unwrap(),
            )
            .unwrap(),
        );
        tokio::try_join!(srv.complete_handshake(), cli.complete_handshake()).unwrap();

        let (mut srv_rd, mut srv_wr) = tokio::io::split(srv);
        let large = vec![0x88u8; 16 * 1024];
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
            .expect("DirectTlsStream split write task deadlocked on clobbered write_waker")
            .unwrap();
        w_task.await.unwrap();
        assert_eq!(downloaded, expected);
    }
}
