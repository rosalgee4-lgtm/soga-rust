use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use crate::{
    BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, OutboundConnector, TargetAddr, TargetHost,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HTTP_RESPONSE_HEADER_BYTES: usize = 16 * 1024;

/// Configuration for the HTTP `CONNECT` outbound proxy connector.
#[derive(Clone, Debug, Default)]
pub struct HttpConnectConfig {
    /// Upstream HTTP proxy server address (optional when `lower` transport already targets a fixed server).
    pub server: Option<TargetAddr>,
    /// Optional Basic authentication username.
    pub username: Option<String>,
    /// Optional Basic authentication password.
    pub password: Option<String>,
    /// Optional extra static HTTP headers (`Header-Name: value`).
    pub headers: Vec<(String, String)>,
    /// Handshake timeout (defaults to 5 seconds, matching).
    pub handshake_timeout: Option<Duration>,
}

/// Stream wrapper replaying pre-read tunnel bytes that arrived coalesced with the HTTP `200` response header.
pub struct HttpPrefixedStream {
    prefix: Bytes,
    inner: BoxStream,
}

impl HttpPrefixedStream {
    pub fn new(prefix: Bytes, inner: BoxStream) -> Self {
        Self { prefix, inner }
    }
}

impl AsyncRead for HttpPrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let to_copy = self.prefix.len().min(buf.remaining());
            if to_copy > 0 {
                buf.put_slice(&self.prefix[..to_copy]);
                self.prefix.advance(to_copy);
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for HttpPrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Validates target domain characters against CRLF / control-character / non-ASCII header injection.
pub fn validate_http_target(target: &TargetAddr) -> Result<()> {
    if let TargetHost::Domain(domain) = &target.host {
        if domain.is_empty() {
            bail!("invalid destination domain");
        }
        for &b in domain.as_bytes() {
            // Printable visible ASCII strictly in 0x21..=0x7E (no spaces, CR, LF, NUL, DEL, or >= 0x80)
            if !(0x21..=0x7E).contains(&b) {
                bail!("invalid destination domain");
            }
        }
    }
    Ok(())
}

pub fn parse_http_status_line(line: &[u8]) -> Result<(u16, &str)> {
    let line_str = std::str::from_utf8(line).map_err(|_| anyhow!("malformed http status line"))?;
    let line_str = line_str.strip_suffix('\r').unwrap_or(line_str);
    if !line_str.starts_with("HTTP/") {
        bail!("malformed http status line");
    }
    let Some((ver_part, after_sp)) = line_str.split_once(' ') else {
        bail!("malformed http status line");
    };
    if ver_part.len() < 5 {
        bail!("malformed http status line");
    }
    let rest = after_sp.trim_start_matches(' ');
    let rest_bytes = rest.as_bytes();
    let Some(code_bytes) = rest_bytes.get(..3) else {
        bail!("malformed http status line");
    };
    if !code_bytes[0].is_ascii_digit()
        || !code_bytes[1].is_ascii_digit()
        || !code_bytes[2].is_ascii_digit()
    {
        bail!("malformed http status line");
    }
    if !rest_bytes.get(3).is_none_or(|b| b.is_ascii_whitespace()) {
        bail!("malformed http status line");
    }
    let code = u16::from(code_bytes[0] - b'0') * 100
        + u16::from(code_bytes[1] - b'0') * 10
        + u16::from(code_bytes[2] - b'0');
    let reason = match rest_bytes.get(3..) {
        Some(tail) if !tail.is_empty() => std::str::from_utf8(tail)
            .map_err(|_| anyhow!("malformed http status line"))?
            .trim(),
        _ => "",
    };
    Ok((code, reason))
}

/// Builds the wire `CONNECT host:port HTTP/1.1` request bytes.
pub fn build_connect_request(
    target: &TargetAddr,
    auth_header: Option<&str>,
    extra_headers: &[(String, String)],
) -> Result<Vec<u8>> {
    validate_http_target(target)?;
    let authority = target.to_string();
    let mut req = String::with_capacity(128 + authority.len() * 2);
    req.push_str("CONNECT ");
    req.push_str(&authority);
    req.push_str(" HTTP/1.1\r\nHost: ");
    req.push_str(&authority);
    req.push_str("\r\n");
    if let Some(auth) = auth_header {
        req.push_str("Proxy-Authorization: Basic ");
        req.push_str(auth);
        req.push_str("\r\n");
    }
    for (k, v) in extra_headers {
        if k.bytes().any(|b| b == b'\r' || b == b'\n')
            || v.bytes().any(|b| b == b'\r' || b == b'\n')
        {
            bail!("invalid http header value");
        }
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    Ok(req.into_bytes())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

/// HTTP `CONNECT` proxy outbound connector (, dispatch table).
pub struct HttpConnectOutbound {
    config: HttpConnectConfig,
    auth_base64: Option<String>,
    lower: Option<Arc<dyn OutboundConnector>>,
}

impl HttpConnectOutbound {
    pub fn new(config: HttpConnectConfig) -> Self {
        Self::build(config, None)
    }

    pub fn with_transport(config: HttpConnectConfig, lower: Arc<dyn OutboundConnector>) -> Self {
        Self::build(config, Some(lower))
    }

    fn build(config: HttpConnectConfig, lower: Option<Arc<dyn OutboundConnector>>) -> Self {
        let user = config.username.as_deref().unwrap_or("");
        let pass = config.password.as_deref().unwrap_or("");
        let auth_base64 = if !user.is_empty() || !pass.is_empty() {
            Some(BASE64_STANDARD.encode(format!("{user}:{pass}")))
        } else {
            None
        };
        Self {
            config,
            auth_base64,
            lower,
        }
    }

    async fn open_underlying_stream(
        &self,
        target: &TargetAddr,
        meta: &ConnectionMeta,
    ) -> Result<BoxStream> {
        match (&self.lower, &self.config.server) {
            (Some(lower), Some(server)) => lower.connect_stream(server, meta).await,
            (Some(lower), None) => lower.connect_stream(target, meta).await,
            (None, Some(server)) => {
                let tcp = TcpStream::connect((server.host.host_str().as_str(), server.port)).await?;
                let _ = tcp.set_nodelay(true);
                Ok(Box::new(tcp))
            }
            (None, None) => bail!("outbound has no lower layer"),
        }
    }

    /// Performs the HTTP `CONNECT` handshake over an already established transport stream.
    pub async fn handshake_on_stream(
        &self,
        mut stream: BoxStream,
        target: &TargetAddr,
    ) -> Result<BoxStream> {
        let req_bytes = build_connect_request(
            target,
            self.auth_base64.as_deref(),
            &self.config.headers,
        )?;

        let timeout_dur = self.config.handshake_timeout.unwrap_or(HANDSHAKE_TIMEOUT);
        tokio::time::timeout(timeout_dur, async {
            stream.write_all(&req_bytes).await?;
            stream.flush().await?;

            let mut buf = BytesMut::with_capacity(1024);
            let header_end = loop {
                if let Some(end) = find_header_end(&buf) {
                    break end;
                }
                if buf.len() >= MAX_HTTP_RESPONSE_HEADER_BYTES {
                    bail!("http connect response header too long");
                }
                let read = stream.read_buf(&mut buf).await?;
                if read == 0 {
                    bail!("http connect unexpected eof before response header end");
                }
            };

            let header_bytes = &buf[..header_end];
            let first_line_end = header_bytes
                .windows(2)
                .position(|w| w == b"\r\n")
                .unwrap_or(header_bytes.len());
            let (status, reason) = parse_http_status_line(&header_bytes[..first_line_end])?;
            if !(200..300).contains(&status) {
                bail!("http connect failed with status {status} {reason}");
            }

            let _ = buf.split_to(header_end);
            if buf.is_empty() {
                Ok(stream)
            } else {
                Ok(Box::new(HttpPrefixedStream::new(buf.freeze(), stream)) as BoxStream)
            }
        })
        .await
        .map_err(|_| anyhow!("http connect handshake timed out"))?
    }
}

impl OutboundConnector for HttpConnectOutbound {
    fn protocol_name(&self) -> &'static str {
        "http"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            validate_http_target(target)?;
            let stream = self.open_underlying_stream(target, meta).await?;
            self.handshake_on_stream(stream, target).await
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async { bail!("out type http does not support udp") })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn test_domain_validation_and_status_line_parser() {
        assert!(validate_http_target(&TargetAddr::new("example.com", 443)).is_ok());
        assert!(validate_http_target(&TargetAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80)).is_ok());
        assert!(
            validate_http_target(&TargetAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8443)).is_ok()
        );

        // Reject CRLF, space, empty, and non-ASCII injection attempts
        for bad in [
            "evil.com\r\nX-Inject: 1",
            "evil.com\nHost: internal",
            "bad host.com",
            "उदाहरण.com",
        ] {
            let t = TargetAddr {
                host: TargetHost::Domain(bad.to_string()),
                port: 443,
            };
            let err = validate_http_target(&t).unwrap_err();
            assert_eq!(err.to_string(), "invalid destination domain");
        }

        assert_eq!(
            parse_http_status_line(b"HTTP/1.1 200 Connection Established").unwrap(),
            (200, "Connection Established")
        );
        assert_eq!(parse_http_status_line(b"HTTP/1.0 200").unwrap(), (200, ""));
        assert!(parse_http_status_line(b"NOTHTTP 200 OK").is_err());
        assert!(parse_http_status_line(b"HTTP/1.1 20X OK").is_err());
        // Multi-byte UTF-8 characters straddling byte index 3 must return Err without panicking!
        assert!(parse_http_status_line("HTTP/1.1 2€".as_bytes()).is_err());
        assert!(parse_http_status_line("HTTP/1.1 €€".as_bytes()).is_err());
        assert!(parse_http_status_line("HTTP/1.1 20€".as_bytes()).is_err());
        assert!(parse_http_status_line("HTTP/1.1 200€".as_bytes()).is_err());
    }

    #[tokio::test]
    async fn test_http_connect_multibyte_utf8_status_line_never_panics() {
        let outbound = HttpConnectOutbound::new(HttpConnectConfig::default());
        let target = TargetAddr::new("app.example.com", 443);

        for malicious_resp in [
            "HTTP/1.1 2€\r\n\r\n",
            "HTTP/1.1 €€\r\n\r\n",
            "HTTP/1.1 20€\r\n\r\n",
        ] {
            let (c_raw, mut s_raw) = tokio::io::duplex(4096);
            let resp_bytes = malicious_resp.as_bytes().to_vec();
            let srv = tokio::spawn(async move {
                let mut req_buf = [0u8; 256];
                let _ = s_raw.read(&mut req_buf).await.unwrap();
                s_raw.write_all(&resp_bytes).await.unwrap();
            });

            let res = outbound.handshake_on_stream(Box::new(c_raw), &target).await;
            assert!(
                res.is_err(),
                "expected Err for malicious status line {malicious_resp:?}"
            );
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_http_connect_outbound_auth_and_prefixed_payload_preservation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = vec![0u8; 1024];
            let n = sock.read(&mut req_buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            assert!(req_text.starts_with("CONNECT app.example.com:8443 HTTP/1.1\r\n"));
            assert!(req_text.contains("Host: app.example.com:8443\r\n"));
            let expected_auth = BASE64_STANDARD.encode("alice:s3cr3t");
            assert!(
                req_text.contains(&format!("Proxy-Authorization: Basic {expected_auth}\r\n"))
            );

            // Coalesce 200 response header AND immediate downstream banner bytes in one write!
            sock.write_all(
                b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: soga-test\r\n\r\nHELLO_TUNNEL",
            )
            .await
            .unwrap();

            let mut ping = [0u8; 4];
            sock.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"PING");
            sock.write_all(b"PONG").await.unwrap();
        });

        let outbound = HttpConnectOutbound::new(HttpConnectConfig {
            server: Some(TargetAddr::from(proxy_addr)),
            username: Some("alice".to_string()),
            password: Some("s3cr3t".to_string()),
            headers: vec![],
            handshake_timeout: Some(Duration::from_secs(5)),
        });

        let meta = ConnectionMeta::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000),
            "tcp",
        );

        // UDP must fail with exact error message
        let udp_err = match outbound.connect_datagram(&meta).await {
            Ok(_) => panic!("expected http connect_datagram to fail"),
            Err(e) => e,
        };
        assert_eq!(udp_err.to_string(), "out type http does not support udp");

        let target = TargetAddr::new("app.example.com", 8443);
        let mut tunnel = outbound.connect_stream(&target, &meta).await.unwrap();

        let mut banner = [0u8; 12];
        tunnel.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"HELLO_TUNNEL");

        tunnel.write_all(b"PING").await.unwrap();
        tunnel.flush().await.unwrap();

        let mut pong = [0u8; 4];
        tunnel.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"PONG");

        server_task.await.unwrap();
    }
}
