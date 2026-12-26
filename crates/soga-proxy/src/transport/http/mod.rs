pub mod inbound;
pub mod outbound;

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};

pub use inbound::{HttpInbound, HttpInboundConfig};
pub use outbound::{HttpOutbound, HttpOutboundConfig};

pub const MAX_HTTP_HEADER_BYTES: usize = 8192;

pub const INITIAL_HTTP_HEADER_BUF: usize = 1024;

/// Finds `\r\n\r\n` header terminator and returns the byte index right after it.
#[inline]
pub(crate) fn find_http_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

/// Reads an HTTP header block up to `\r\n\r\n` matching /:
/// - Starts with a 1024-byte `Vec<u8>` buffer.
/// - Returns `UnexpectedEof` on clean EOF before the terminator.
/// - Splits off leftover bytes after `\r\n\r\n` into a separate `Vec<u8>`.
/// - Errors with `InvalidData"http header too large"` once `buf.len() > 0x1FFF` (8192 bytes).
/// - Validates header bytes (excluding `\r\n\r\n`) as UTF-8, returning `InvalidData`
///   `"http header is not utf-8"` on invalid UTF-8.
pub async fn read_http_header<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
) -> io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(INITIAL_HTTP_HEADER_BUF);
    loop {
        let n = reader.read_buf(&mut buf).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let leftover = buf.split_off(pos + 4);
            buf.truncate(pos);
            let header = String::from_utf8(buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "http header is not utf-8"))?;
            return Ok((header, leftover));
        }
        if buf.len() > 0x1FFF {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "http header too large",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_read_http_header_limits_and_errors() {
        // Happy path splits header (without CRLFCRLF) and leftover bytes.
        let raw = b"GET /ws HTTP/1.1\r\nHost: a\r\n\r\nhello";
        let (hdr, leftover) = read_http_header(&mut &raw[..]).await.unwrap();
        assert_eq!(hdr, "GET /ws HTTP/1.1\r\nHost: a");
        assert_eq!(leftover, b"hello");

        // > 0x1FFF bytes without terminator -> exact `"http header too large"`.
        let oversized = vec![b'A'; MAX_HTTP_HEADER_BYTES];
        let err = read_http_header(&mut &oversized[..]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "http header too large");

        // Invalid UTF-8 header -> exact `"http header is not utf-8"`.
        let bad_utf8 = b"GET /\xff HTTP/1.1\r\n\r\n";
        let err = read_http_header(&mut &bad_utf8[..]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "http header is not utf-8");

        // EOF before terminator -> UnexpectedEof.
        let trunc = b"GET / HTTP/1.1\r\n";
        let err = read_http_header(&mut &trunc[..]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
