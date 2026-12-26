pub mod inbound;
pub mod outbound;
pub mod stream;

use std::net::IpAddr;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use sha1::{Digest, Sha1};

pub use inbound::{WsInbound, WsInboundConfig};
pub use outbound::{WsOutbound, WsOutboundConfig};
pub use stream::WsStream;

/// RFC 6455 §4.2.2 WebSocket handshake magic GUID.
pub const WS_ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Computes `Sec-WebSocket-Accept = Base64(SHA-1(Sec-WebSocket-Key || WS_ACCEPT_GUID))`.
pub fn compute_ws_accept_key(sec_websocket_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(sec_websocket_key.trim().as_bytes());
    hasher.update(WS_ACCEPT_GUID.as_bytes());
    STANDARD.encode(hasher.finalize())
}

/// Decodes Base64URL (padded or unpadded) or standard Base64 WebSocket 0-RTT Early-Data
/// carried inside `Sec-WebSocket-Protocol`.
pub fn decode_ws_early_data(encoded: &str) -> Option<Vec<u8>> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Some(Vec::new());
    }
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .ok()
}

/// Encodes 0-RTT Early-Data using unpadded Base64URL for `Sec-WebSocket-Protocol`.
#[inline]
pub fn encode_ws_early_data(raw: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(raw)
}

/// Extracts real client IP from `X-Forwarded-For` (first entry) or `X-Real-IP` reverse-proxy headers.
pub fn extract_forwarded_ip<'a, I>(headers: I) -> Option<IpAddr>
where
    I: IntoIterator<Item = (&'a str, &'a [u8])>,
{
    let mut x_real_ip: Option<IpAddr> = None;

    for (name, val_bytes) in headers {
        if name.eq_ignore_ascii_case("x-forwarded-for")
            && let Ok(s) = std::str::from_utf8(val_bytes)
        {
            let first = s.split(',').next().unwrap_or("").trim();
            let cleaned = first.trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = IpAddr::from_str(cleaned) {
                return Some(crate::canonical_ip(ip));
            }
        } else if name.eq_ignore_ascii_case("x-real-ip")
            && x_real_ip.is_none()
            && let Ok(s) = std::str::from_utf8(val_bytes)
        {
            let cleaned = s.trim().trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = IpAddr::from_str(cleaned) {
                x_real_ip = Some(crate::canonical_ip(ip));
            }
        }
    }

    x_real_ip
}
