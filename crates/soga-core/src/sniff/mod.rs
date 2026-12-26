pub mod datagram;
pub mod quic;

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use soga_config::AuditSniffConf;
use soga_proxy::BoxStream;
use soga_proxy::prefixed::PrefixedStream;
use tokio::io::AsyncReadExt;

pub use datagram::{
    DatagramSniffResult, UdpSessionSniffer, is_udp_bittorrent_packet, sniff_datagram,
};
pub use quic::{
    QUIC_VERSION_1, QUIC_VERSION_2, QUIC_VERSION_DRAFT_29, QuicCryptoAssembler,
    derive_quic_client_initial_keys, extract_host_authority_domain, parse_http_host,
    parse_tls_handshake_message_sni, parse_tls_records_sni, sanitize_sniffed_domain,
    sniff_quic_datagram_into, sniff_quic_initial_sni,
};

/// Maximum pre-read window (`4,096 B` = `4 KiB`) used during first-packet TCP sniffing.
pub const MAX_STREAM_SNIFF_BYTES: usize = 4096;

/// Default TCP stream sniff timeout (`500 ms`).
pub const DEFAULT_SNIFF_TIMEOUT_MS: u64 = 500;

/// Classic 20-byte BitTorrent TCP peer handshake magic (`\x13BitTorrent protocol`).
pub const BT_TCP_HANDSHAKE_MAGIC: &[u8; 20] = b"\x13BitTorrent protocol";

/// Parsed `domain_sniff` protocol enable flags (`.. `).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SniffConfig {
    pub tls: bool,
    pub http: bool,
    pub quic: bool,
    pub bt: bool,
    pub sniff_redirect: bool,
    pub timeout: Option<Duration>,
}

impl Default for SniffConfig {
    fn default() -> Self {
        Self {
            tls: true,
            http: true,
            quic: true,
            bt: false,
            sniff_redirect: false,
            timeout: Some(Duration::from_millis(DEFAULT_SNIFF_TIMEOUT_MS)),
        }
    }
}

impl SniffConfig {
    pub fn from_audit_conf(conf: &AuditSniffConf, node_forbidden_bt: bool) -> Self {
        let mut tls = false;
        let mut http = false;
        let mut quic = false;
        let mut bt = conf.forbidden_bit_torrent || node_forbidden_bt;

        for token in &conf.domain_sniff {
            for sub in token.split(',') {
                match sub.trim().to_ascii_lowercase().as_str() {
                    "tls" | "ssl" => tls = true,
                    "http" => http = true,
                    "quic" => quic = true,
                    "bt" | "bittorrent" => bt = true,
                    "all" | "true" => {
                        tls = true;
                        http = true;
                        quic = true;
                        bt = true;
                    }
                    "none" | "false" => {}
                    _ => {}
                }
            }
        }

        //  (`236127..236149`): `sniff_timeout > 0` -> `Some(Duration::from_millis(...))`;
        // `sniff_timeout <= 0` -> `None` (no pre-read timeout in).
        let timeout = (conf.sniff_timeout > 0)
            .then(|| Duration::from_millis(conf.sniff_timeout as u64));

        Self {
            tls,
            http,
            quic,
            bt,
            sniff_redirect: conf.sniff_redirect,
            timeout,
        }
    }

    #[inline]
    pub const fn any_tcp_enabled(&self) -> bool {
        self.tls || self.http || self.bt
    }

    #[inline]
    pub const fn any_udp_enabled(&self) -> bool {
        self.quic || self.bt
    }
}

/// Result of non-destructive TCP stream pre-read sniffing.
#[derive(Clone, Debug, Default)]
pub struct StreamSniffResult {
    pub domain: Option<String>,
    pub protocol: Option<&'static str>,
    pub is_bittorrent: bool,
    /// Raw pre-read bytes (retained for optional `detect_packet` DPI and replayed via `PrefixedStream`).
    pub preread: Bytes,
}

/// Detects TCP BitTorrent peer wire handshakes (`\x13BitTorrent protocol`) and HTTP tracker
/// `/announce?info_hash=` or `/scrape?info_hash=` requests.
pub fn is_tcp_bittorrent_payload(buf: &[u8]) -> bool {
    if buf.len() >= BT_TCP_HANDSHAKE_MAGIC.len() && &buf[..20] == BT_TCP_HANDSHAKE_MAGIC {
        return true;
    }
    if buf.len() >= 24 && (buf[..4].eq_ignore_ascii_case(b"GET ") || buf[..5].eq_ignore_ascii_case(b"HEAD ")) {
        let first_line_end = buf.iter().position(|&b| b == b'\n').unwrap_or(buf.len());
        if let Ok(line) = std::str::from_utf8(&buf[..first_line_end]) {
            let lower = line.to_ascii_lowercase();
            if (lower.contains("/announce?") || lower.contains("/scrape?"))
                && lower.contains("info_hash=")
            {
                return true;
            }
        }
    }
    false
}

/// Pure buffer-level TCP protocol & domain sniffer.
pub fn sniff_tcp_bytes(buf: &[u8], cfg: &SniffConfig) -> (Option<String>, Option<&'static str>, bool) {
    if buf.is_empty() {
        return (None, None, false);
    }
    if cfg.bt && is_tcp_bittorrent_payload(buf) {
        let host = if cfg.http { parse_http_host(buf) } else { None };
        return (host, Some("bt"), true);
    }
    if cfg.tls && buf[0] == 0x16 {
        if let Some(sni) = parse_tls_records_sni(buf) {
            return (Some(sni), Some("tls"), false);
        }
    }
    if cfg.http
        && let Some(host) = parse_http_host(buf)
    {
        return (Some(host), Some("http"), false);
    }
    (None, None, false)
}

/// Non-destructively pre-reads up to `4,096 B` from `stream` under `cfg.timeout` (`None` = no timeout when `sniff_timeout = 0`),
/// aggregating fragmented TLS `ClientHello` records (`5 + rec_len <= 4096`) and wrapping **100%**
/// of pre-read bytes into [`PrefixedStream`] so zero bytes are ever lost.
pub async fn sniff_stream(mut stream: BoxStream, cfg: &SniffConfig) -> (StreamSniffResult, BoxStream) {
    if !cfg.any_tcp_enabled() {
        return (StreamSniffResult::default(), stream);
    }

    let mut buf = BytesMut::with_capacity(MAX_STREAM_SNIFF_BYTES);

    let read_window = async {
        let mut tmp = [0u8; 2048];
        loop {
            let max_rem = MAX_STREAM_SNIFF_BYTES.saturating_sub(buf.len());
            if max_rem == 0 {
                break;
            }
            let read_cap = tmp.len().min(max_rem);
            let Ok(n) = stream.read(&mut tmp[..read_cap]).await else {
                break;
            };
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);

            // Check if we have a fragmented TLS Handshake record still in flight:
            if cfg.tls && buf.len() >= 5 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04 {
                let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                let needed = (5 + rec_len).min(MAX_STREAM_SNIFF_BYTES);
                if buf.len() < needed {
                    // Try parsing immediately in case SNI already arrived in the first segment;
                    // otherwise keep reading up to `needed` within the remaining timeout!
                    if parse_tls_records_sni(&buf).is_some() {
                        break;
                    }
                    continue;
                }
                break;
            }

            // If HTTP headers might still be incomplete and we haven't seen `\r\n\r\n` yet:
            if cfg.http
                && looks_like_http_prefix(&buf)
                && !buf.windows(4).any(|w| w == b"\r\n\r\n")
                && parse_http_host(&buf).is_none()
            {
                continue;
            }

            break;
        }
    };

    if let Some(dur) = cfg.timeout {
        let _ = tokio::time::timeout(dur, read_window).await;
    } else {
        read_window.await;
    }

    let frozen = buf.freeze();
    let (domain, protocol, is_bittorrent) = sniff_tcp_bytes(&frozen, cfg);
    let restored = PrefixedStream::boxed(frozen.clone(), stream);

    (
        StreamSniffResult {
            domain,
            protocol,
            is_bittorrent,
            preread: frozen,
        },
        restored,
    )
}

fn looks_like_http_prefix(buf: &[u8]) -> bool {
    const PREFIXES: [&[u8]; 8] = [
        b"GET", b"POS", b"HEA", b"PUT", b"DEL", b"OPT", b"PAT", b"CON",
    ];
    buf.len() >= 3 && PREFIXES.iter().any(|p| buf[..3].eq_ignore_ascii_case(p))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::quic::tests::build_test_client_hello_hs;
    use super::*;

    #[tokio::test]
    async fn test_sniff_stream_reassembles_fragmented_tls_client_hello_with_zero_byte_loss() {
        let hs = build_test_client_hello_hs("Fragmented-PQ.OpenAI.com", 700);
        let mut tls_record = Vec::with_capacity(5 + hs.len() + 12);
        tls_record.extend_from_slice(&[0x16, 0x03, 0x01]);
        tls_record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        tls_record.extend_from_slice(&hs);
        tls_record.extend_from_slice(b"trailing-app");

        let expected_wire = tls_record.clone();
        let (mut client, server) = tokio::io::duplex(8192);

        let writer = tokio::spawn(async move {
            // Fragment the ClientHello into 3 tiny TCP segments so SNI is in the 3rd segment!
            client.write_all(&tls_record[..200]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            client.write_all(&tls_record[200..550]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            client.write_all(&tls_record[550..]).await.unwrap();
            client.shutdown().await.unwrap();
        });

        let cfg = SniffConfig::default();
        let (res, mut replay_stream) = sniff_stream(Box::new(server), &cfg).await;
        assert_eq!(res.domain.as_deref(), Some("fragmented-pq.openai.com"));
        assert_eq!(res.protocol, Some("tls"));
        assert!(!res.is_bittorrent);

        // Read entire stream back -> 100% bit-for-bit identical to `expected_wire`!
        let mut drained = Vec::new();
        replay_stream.read_to_end(&mut drained).await.unwrap();
        assert_eq!(drained, expected_wire);

        writer.await.unwrap();
    }

    #[tokio::test]
    async fn test_sniff_timeout_zero_disables_deadline() {
        let mut audit_conf = AuditSniffConf::default();
        audit_conf.domain_sniff = vec!["http".to_string()];
        audit_conf.sniff_timeout = 0;

        let cfg = SniffConfig::from_audit_conf(&audit_conf, false);
        assert_eq!(cfg.timeout, None);

        let (mut client, server) = tokio::io::duplex(1024);
        let writer = tokio::spawn(async move {
            // Delay longer than the 500ms default to prove `sniff_timeout = 0` does not time out!
            tokio::time::sleep(Duration::from_millis(550)).await;
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: delayed.example.org\r\n\r\n")
                .await
                .unwrap();
            client.shutdown().await.unwrap();
        });

        let (res, mut replay_stream) = sniff_stream(Box::new(server), &cfg).await;
        assert_eq!(res.domain.as_deref(), Some("delayed.example.org"));
        assert_eq!(res.protocol, Some("http"));

        let mut drained = Vec::new();
        replay_stream.read_to_end(&mut drained).await.unwrap();
        assert_eq!(
            drained,
            b"GET / HTTP/1.1\r\nHost: delayed.example.org\r\n\r\n"
        );
        writer.await.unwrap();
    }
}
