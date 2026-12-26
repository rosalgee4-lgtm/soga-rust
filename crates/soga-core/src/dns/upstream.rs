use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bytes::{BufMut, BytesMut};
use futures_util::future::select_ok;
use http::header;
use rand::Rng;
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use soga_common::http::default_client;
use soga_config::DnsStrategy;
use soga_proxy::canonical_ip;
use soga_proxy::transport::tls::{ensure_rustls_crypto_provider, ring_crypto_provider};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tracing::warn;
use url::Url;

use super::family::FamilyCircuitBreaker;
use super::system::{SystemResolver, apply_ip_strategy, dedup_ips_preserve_order, normalize_query_host};

pub const DNS_QTYPE_A: u16 = 1;
pub const DNS_QTYPE_AAAA: u16 = 28;
pub const DNS_QCLASS_IN: u16 = 1;
pub const DNS_RR_OPT: u16 = 41;
pub const EDNS_OPT_CLIENT_SUBNET: u16 = 8;

/// Hard upper bound on DNS compression pointer (`0xC0`) jumps to prevent malicious cyclic-pointer infinite loops.
pub const MAX_DNS_POINTER_JUMPS: usize = 32;

/// Per-query network timeout (`5s`) across UDP, TCP, DoT, and DoH DNS upstreams.
pub const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Parsed DNS wire response containing extracted IP records and minimum TTL in seconds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsWireAnswer {
    pub ips: Vec<IpAddr>,
    pub min_ttl_secs: Option<u32>,
    pub truncated: bool,
    pub rcode: u8,
}

/// Encodes an RFC 1035 binary DNS query packet for `domain` (`qtype` = `A (1)` or `AAAA (28)`),
/// optionally attaching an RFC 7871 EDNS0 Client Subnet (`OPT` RR 41, option 8) record.
pub fn encode_dns_query(
    domain: &str,
    qtype: u16,
    tx_id: u16,
    ecs_client_ip: Option<IpAddr>,
) -> Result<Vec<u8>> {
    let normalized = normalize_query_host(domain);
    if normalized.is_empty() {
        bail!("cannot encode DNS query for empty domain");
    }

    let ascii_domain = if normalized.is_ascii() {
        normalized
    } else {
        idna::domain_to_ascii(&normalized)
            .map_err(|_| anyhow!("IDNA punycode encoding failed for '{normalized}'"))?
    };

    let ecs_opt = ecs_client_ip.and_then(encode_edns_client_subnet_rdata);
    let arcount: u16 = u16::from(ecs_opt.is_some());

    let mut out = BytesMut::with_capacity(96);
    // 12-byte RFC 1035 Header
    out.put_u16(tx_id);
    out.put_u16(0x0100); // Flags: QR=0, OPCODE=0, RD=1 (Recursion Desired)
    out.put_u16(1); // QDCOUNT = 1
    out.put_u16(0); // ANCOUNT = 0
    out.put_u16(0); // NSCOUNT = 0
    out.put_u16(arcount); // ARCOUNT = 0 or 1 (EDNS0 OPT)

    // QNAME labels
    let mut total_name_len = 0usize;
    for label in ascii_domain.split('.') {
        if label.is_empty() {
            bail!("empty DNS label in '{ascii_domain}'");
        }
        let lb = label.as_bytes();
        if lb.len() > 63 {
            bail!("DNS label exceeds 63 octets in '{ascii_domain}'");
        }
        total_name_len += lb.len() + 1;
        if total_name_len > 255 {
            bail!("DNS name exceeds 255 octets: '{ascii_domain}'");
        }
        out.put_u8(lb.len() as u8);
        out.put_slice(lb);
    }
    out.put_u8(0x00); // Root label terminator

    out.put_u16(qtype);
    out.put_u16(DNS_QCLASS_IN);

    // Optional EDNS0 OPT pseudo-RR (RFC 6891 + RFC 7871)
    if let Some(opt_rdata) = ecs_opt {
        out.put_u8(0x00); // Root domain `.`
        out.put_u16(DNS_RR_OPT); // TYPE = OPT (41)
        out.put_u16(1232); // UDP payload size = 1232 (DNS Flag Day 2020 safe MTU)
        out.put_u32(0); // Extended RCODE & Version = 0, DO = 0
        out.put_u16(opt_rdata.len() as u16);
        out.put_slice(&opt_rdata);
    }

    Ok(out.to_vec())
}

fn is_global_unicast_for_ecs(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(o[0] == 0
                || o[0] == 10
                || o[0] == 127
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 172 && (o[1] & 0xF0) == 16)
                || (o[0] == 192 && o[1] == 168)
                || o[0] >= 224)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !(v6.is_unspecified()
                || v6.is_loopback()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xff00) == 0xff00)
        }
    }
}

fn encode_edns_client_subnet_rdata(ip: IpAddr) -> Option<Vec<u8>> {
    let ip = canonical_ip(ip);
    if !is_global_unicast_for_ecs(ip) {
        return None;
    }
    let mut rdata = BytesMut::with_capacity(16);
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // Option-Code = 8, Option-Length = 4 + 3 = 7 (24 privacy-preserving prefix)
            rdata.put_u16(EDNS_OPT_CLIENT_SUBNET);
            rdata.put_u16(7);
            rdata.put_u16(1); // FAMILY = IPv4 (1)
            rdata.put_u8(24); // SOURCE PREFIX-LENGTH = 24
            rdata.put_u8(0); // SCOPE PREFIX-LENGTH = 0
            rdata.put_slice(&o[..3]);
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            // Option-Code = 8, Option-Length = 4 + 7 = 11 (56 privacy-preserving prefix)
            rdata.put_u16(EDNS_OPT_CLIENT_SUBNET);
            rdata.put_u16(11);
            rdata.put_u16(2); // FAMILY = IPv6 (2)
            rdata.put_u8(56); // SOURCE PREFIX-LENGTH = 56
            rdata.put_u8(0); // SCOPE PREFIX-LENGTH = 0
            rdata.put_slice(&o[..7]);
        }
    }
    Some(rdata.to_vec())
}

/// Skips a DNS compressed domain name starting at `start_offset`, returning the byte offset
/// immediately following the wire name representation while enforcing [`MAX_DNS_POINTER_JUMPS`].
pub fn skip_dns_name(packet: &[u8], start_offset: usize) -> Result<usize> {
    let mut pos = start_offset;
    let mut end_after_first_jump: Option<usize> = None;
    let mut jumps = 0usize;

    loop {
        if pos >= packet.len() {
            bail!("truncated DNS name at offset {pos}");
        }
        let len_byte = packet[pos];
        if len_byte == 0 {
            return Ok(end_after_first_jump.unwrap_or(pos + 1));
        }

        match len_byte & 0xC0 {
            0xC0 => {
                if pos + 1 >= packet.len() {
                    bail!("truncated DNS compression pointer at offset {pos}");
                }
                jumps += 1;
                if jumps > MAX_DNS_POINTER_JUMPS {
                    bail!("DNS compression pointer loop detected (>{MAX_DNS_POINTER_JUMPS} jumps)");
                }
                let ptr_target =
                    (((len_byte & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
                if ptr_target >= packet.len() || ptr_target == pos {
                    bail!("invalid DNS compression pointer target {ptr_target}");
                }
                if end_after_first_jump.is_none() {
                    end_after_first_jump = Some(pos + 2);
                }
                pos = ptr_target;
            }
            0x00 => {
                let label_len = (len_byte & 0x3F) as usize;
                pos = pos
                    .checked_add(1 + label_len)
                    .ok_or_else(|| anyhow!("DNS label offset overflow"))?;
                if pos > packet.len() {
                    bail!("truncated DNS label content");
                }
            }
            other => bail!("invalid DNS label prefix bits 0x{other:02x}"),
        }
    }
}

/// Decodes an RFC 1035 binary DNS response packet, validating `QR == 1`, optional `expected_tx_id`,
/// `RCODE`, and compression pointers while extracting `A` (`1`) or `AAAA` (`28`) answer records and TTLs.
pub fn decode_dns_response(
    packet: &[u8],
    expected_tx_id: Option<u16>,
    expected_qtype: u16,
) -> Result<DnsWireAnswer> {
    if packet.len() < 12 {
        bail!("DNS response too short: {} bytes", packet.len());
    }

    let rx_id = u16::from_be_bytes([packet[0], packet[1]]);
    if let Some(exp_id) = expected_tx_id
        && rx_id != exp_id
    {
        bail!("DNS transaction ID mismatch: expected 0x{exp_id:04x}, got 0x{rx_id:04x}");
    }

    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 {
        bail!("invalid DNS response: QR bit is 0 (query packet)");
    }
    let truncated = (flags & 0x0200) != 0;
    let rcode = (flags & 0x000F) as u8;

    //  (`221323..221365`): any non-zero RCODE (including RCODE 3 = NXDOMAIN) returns `Err`,
    // so `select_ok` across multiple DNS servers does not let a fast `NXDOMAIN` from one
    // server abort valid answers from secondary servers.
    if rcode != 0 {
        match rcode {
            1 => bail!("FORMERR"),
            2 => bail!("SERVFAIL"),
            3 => bail!("NXDOMAIN"),
            4 => bail!("NOTIMP"),
            5 => bail!("REFUSED"),
            _ => bail!("DNS server returned RCODE {rcode}"),
        }
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(packet, offset)?;
        if offset + 4 > packet.len() {
            bail!("truncated DNS question section");
        }
        offset += 4; // QTYPE (2B) + QCLASS (2B)
    }

    let mut ips = Vec::new();
    let mut min_ttl: Option<u32> = None;

    for _ in 0..ancount {
        if truncated && offset >= packet.len() {
            break;
        }
        offset = skip_dns_name(packet, offset)?;
        if offset + 10 > packet.len() {
            if truncated {
                break;
            }
            bail!("truncated DNS answer RR header");
        }

        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let ttl = u32::from_be_bytes([
            packet[offset + 4],
            packet[offset + 5],
            packet[offset + 6],
            packet[offset + 7],
        ]);
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;

        if offset + rdlength > packet.len() {
            if truncated {
                break;
            }
            bail!("truncated DNS answer RDATA");
        }

        let rdata = &packet[offset..offset + rdlength];
        offset += rdlength;

        if rclass != DNS_QCLASS_IN {
            continue;
        }

        if rtype == expected_qtype {
            match (rtype, rdlength) {
                (DNS_QTYPE_A, 4) => {
                    let v4 = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
                    ips.push(IpAddr::V4(v4));
                    min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
                }
                (DNS_QTYPE_AAAA, 16) => {
                    let octets: [u8; 16] = rdata.try_into().unwrap();
                    ips.push(canonical_ip(IpAddr::V6(Ipv6Addr::from(octets))));
                    min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
                }
                _ => {}
            }
        } else if rtype == 5 {
            // CNAME record on path to A/AAAA: incorporate CNAME TTL ceiling
            min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
        }
    }

    Ok(DnsWireAnswer {
        ips: dedup_ips_preserve_order(ips),
        min_ttl_secs: min_ttl,
        truncated,
        rcode,
    })
}

static DOT_TLS_CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();

fn shared_dot_connector() -> &'static TlsConnector {
    DOT_TLS_CONNECTOR.get_or_init(|| {
        ensure_rustls_crypto_provider();
        let mut roots = RootCertStore::empty();
        for path in [
            "/etc/ssl/cert.pem",
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
        ] {
            if let Ok(bytes) = std::fs::read(path) {
                use rustls::pki_types::pem::PemObject;
                for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&bytes).flatten() {
                    let _ = roots.add(cert);
                }
                if !roots.is_empty() {
                    break;
                }
            }
        }

        let cfg = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("valid TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        TlsConnector::from(Arc::new(cfg))
    })
}

/// Supported upstream DNS transport protocols.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsUpstream {
    /// `local`: OS / `/etc/hosts` / `/etc/resolv.conf` resolver.
    Local,
    /// `udp://host:port` (or bare `host` / `host:port`, default port `53`).
    Udp { host: String, port: u16 },
    /// `tcp://host:port` (2-byte big-endian length prefix, default port `53`).
    Tcp { host: String, port: u16 },
    /// `tls://host:port` or `tcp-tls://host:port` (DoT, default port `853`).
    Tls {
        host: String,
        port: u16,
        sni: String,
    },
    /// `https://host/dns-query` (RFC 8484 DoH `application/dns-message`).
    Https { url: String },
}

impl DnsUpstream {
    /// Parses a single upstream DNS server specification (`..`).
    ///
    /// Supported schemes: `local`, `udp://`, `tcp://`,
    /// `tcp-tls://`, `tls://` ( @ -> same DoT branch as `tcp-tls://`),
    /// `https://`, and bare `host[:port]` (default UDP `:53`).
    /// Unknown schemes log the exact `soga v3.1.0` diagnostic warning and degrade to UDP `:53`.
    pub fn parse(raw_spec: &str) -> Option<Self> {
        let trimmed = raw_spec.trim();
        if trimmed.is_empty() {
            return None;
        }
        // Only "local" (5 bytes @, xref); "system" is not accepted.
        if trimmed == "local" {
            return Some(Self::Local);
        }

        if let Some((scheme_raw, rest)) = trimmed.split_once("://") {
            match scheme_raw.trim() {
                "udp" => {
                    let (host, port) = split_host_port_default(rest, 53)?;
                    return Some(Self::Udp { host, port });
                }
                "tcp" => {
                    let (host, port) = split_host_port_default(rest, 53)?;
                    return Some(Self::Tcp { host, port });
                }
                // Both "tcp-tls" () and "tls" () jump to loc_AA6619 (port 853).
                "tls" | "tcp-tls" => {
                    let (host, port) = split_host_port_default(rest, 853)?;
                    return Some(Self::Tls {
                        sni: host.clone(),
                        host,
                        port,
                    });
                }
                "https" => {
                    if let Ok(mut parsed) = Url::parse(trimmed) {
                        if parsed.path().is_empty() || parsed.path() == "/" {
                            parsed.set_path("/dns-query");
                        }
                        return Some(Self::Https {
                            url: parsed.to_string(),
                        });
                    }
                }
                _ => {
                    // template at (xref)
                    warn!(
                        "dns server <{}> 协议不支持，仅支持 udp:// tcp:// tcp-tls:// https://，已按 udp 处理",
                        trimmed
                    );
                    let (host, port) = split_host_port_default(rest, 53)?;
                    return Some(Self::Udp { host, port });
                }
            }
        }

        let (host, port) = split_host_port_default(trimmed, 53)?;
        Some(Self::Udp { host, port })
    }

    async fn resolve_endpoint_addr(host: &str, port: u16) -> Result<SocketAddr> {
        if let Ok(ip) = IpAddr::from_str(host) {
            return Ok(SocketAddr::new(ip, port));
        }
        tokio::net::lookup_host((host, port))
            .await
            .with_context(|| format!("failed to resolve DNS upstream host '{host}:{port}'"))?
            .next()
            .ok_or_else(|| anyhow!("DNS upstream host '{host}:{port}' resolved to 0 addresses"))
    }

    /// Executes a single `A` or `AAAA` wire query against this upstream.
    pub async fn query_wire_record(
        &self,
        domain: &str,
        qtype: u16,
        ecs_client_ip: Option<IpAddr>,
        system: &SystemResolver,
    ) -> Result<DnsWireAnswer> {
        match self {
            Self::Local => {
                let strat = if qtype == DNS_QTYPE_AAAA {
                    DnsStrategy::Ipv6Only
                } else {
                    DnsStrategy::Ipv4Only
                };
                let ips = system.resolve(domain, strat).await?;
                Ok(DnsWireAnswer {
                    ips,
                    min_ttl_secs: None,
                    truncated: false,
                    rcode: 0,
                })
            }
            Self::Udp { host, port } => {
                let target_sa = Self::resolve_endpoint_addr(host, *port).await?;
                let tx_id: u16 = rand::thread_rng().r#gen();
                let query = encode_dns_query(domain, qtype, tx_id, ecs_client_ip)?;

                let ans = tokio::time::timeout(DNS_QUERY_TIMEOUT, async {
                    let bind_addr = if target_sa.is_ipv6() {
                        "[::]:0"
                    } else {
                        "0.0.0.0:0"
                    };
                    let sock = UdpSocket::bind(bind_addr).await?;
                    sock.connect(target_sa).await?;
                    sock.send(&query).await?;

                    let mut rbuf = [0u8; 2048];
                    let n = sock.recv(&mut rbuf).await?;
                    decode_dns_response(&rbuf[..n], Some(tx_id), qtype)
                })
                .await
                .map_err(|_| anyhow!("UDP DNS query to {target_sa} timed out"))??;

                // RFC 1035 §4.2.1: Automatically upgrade truncated (`TC=1`) UDP responses to TCP!
                if ans.truncated {
                    return Self::query_tcp_socket(target_sa, domain, qtype, ecs_client_ip).await;
                }
                Ok(ans)
            }
            Self::Tcp { host, port } => {
                let target_sa = Self::resolve_endpoint_addr(host, *port).await?;
                Self::query_tcp_socket(target_sa, domain, qtype, ecs_client_ip).await
            }
            Self::Tls { host, port, sni } => {
                let target_sa = Self::resolve_endpoint_addr(host, *port).await?;
                let tx_id: u16 = rand::thread_rng().r#gen();
                let query = encode_dns_query(domain, qtype, tx_id, ecs_client_ip)?;
                let server_name = ServerName::try_from(sni.clone())
                    .map_err(|_| anyhow!("invalid DoT SNI '{sni}'"))?;

                tokio::time::timeout(DNS_QUERY_TIMEOUT, async move {
                    let tcp = TcpStream::connect(target_sa).await?;
                    let _ = tcp.set_nodelay(true);
                    let mut tls = shared_dot_connector().connect(server_name, tcp).await?;

                    write_tcp_dns_frame(&mut tls, &query).await?;
                    let resp = read_tcp_dns_frame(&mut tls).await?;
                    decode_dns_response(&resp, Some(tx_id), qtype)
                })
                .await
                .map_err(|_| anyhow!("DoT DNS query to {target_sa} timed out"))?
            }
            Self::Https { url } => {
                // RFC 8484 §4.1 recommends DNS ID = 0 for HTTP cache friendliness.
                let query = encode_dns_query(domain, qtype, 0, ecs_client_ip)?;
                let client = default_client();

                tokio::time::timeout(DNS_QUERY_TIMEOUT, async move {
                    let resp = client
                        .post(url)
                        .header(header::CONTENT_TYPE, "application/dns-message")
                        .header(header::ACCEPT, "application/dns-message")
                        .body(query)
                        .send()
                        .await?;
                    let status = resp.status();
                    if !status.is_success() {
                        bail!("DoH upstream {} returned HTTP {}", url, status);
                    }
                    let body = resp.bytes().await?;
                    decode_dns_response(&body, None, qtype)
                })
                .await
                .map_err(|_| anyhow!("DoH DNS query to {url} timed out"))?
            }
        }
    }

    async fn query_tcp_socket(
        target_sa: SocketAddr,
        domain: &str,
        qtype: u16,
        ecs_client_ip: Option<IpAddr>,
    ) -> Result<DnsWireAnswer> {
        let tx_id: u16 = rand::thread_rng().r#gen();
        let query = encode_dns_query(domain, qtype, tx_id, ecs_client_ip)?;

        tokio::time::timeout(DNS_QUERY_TIMEOUT, async move {
            let mut tcp = TcpStream::connect(target_sa).await?;
            let _ = tcp.set_nodelay(true);
            write_tcp_dns_frame(&mut tcp, &query).await?;
            let resp = read_tcp_dns_frame(&mut tcp).await?;
            decode_dns_response(&resp, Some(tx_id), qtype)
        })
        .await
        .map_err(|_| anyhow!("TCP DNS query to {target_sa} timed out"))?
    }
}

async fn write_tcp_dns_frame<W: AsyncWriteExt + Unpin>(writer: &mut W, msg: &[u8]) -> Result<()> {
    let len = u16::try_from(msg.len()).context("DNS message exceeds 65535 bytes")?;
    let mut framed = Vec::with_capacity(2 + msg.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(msg);
    writer.write_all(&framed).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_tcp_dns_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let len = reader.read_u16().await? as usize;
    if len < 12 {
        bail!("TCP DNS response frame too short: {len} bytes");
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

fn split_host_port_default(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let clean = raw.trim().trim_end_matches('/');
    if clean.is_empty() {
        return None;
    }
    if let Ok(sa) = SocketAddr::from_str(clean) {
        return Some((sa.ip().to_string(), sa.port()));
    }
    if let Some(bracket_rest) = clean.strip_prefix('[') {
        let (inside, tail) = bracket_rest.split_once(']')?;
        if let Some(port_s) = tail.strip_prefix(':') {
            let p: u16 = port_s.parse().ok()?;
            return Some((inside.to_string(), p));
        }
        return Some((inside.to_string(), default_port));
    }
    // Check unbracketed IPv6 literal (multiple colons)
    if clean.bytes().filter(|&b| b == b':').count() > 1 {
        return Some((clean.to_string(), default_port));
    }
    if let Some((h, p_str)) = clean.rsplit_once(':')
        && let Ok(port) = p_str.parse::<u16>()
        && !h.is_empty()
    {
        return Some((h.trim().to_string(), port));
    }
    Some((clean.to_string(), default_port))
}

/// Group of one or more comma-separated [`DnsUpstream`] servers raced concurrently via `select_ok`.
#[derive(Clone, Debug)]
pub struct DnsUpstreamGroup {
    servers: Vec<DnsUpstream>,
}

impl DnsUpstreamGroup {
    pub fn new(servers: Vec<DnsUpstream>) -> Self {
        let servers = if servers.is_empty() {
            vec![DnsUpstream::Local]
        } else {
            servers
        };
        Self { servers }
    }

    pub fn parse_comma_list(spec: &str) -> Self {
        let servers: Vec<DnsUpstream> = spec
            .split(',')
            .filter_map(DnsUpstream::parse)
            .collect();
        Self::new(servers)
    }

    #[inline]
    pub fn servers(&self) -> &[DnsUpstream] {
        &self.servers
    }

    #[inline]
    pub fn has_non_local(&self) -> bool {
        self.servers.iter().any(|s| !matches!(s, DnsUpstream::Local))
    }

    /// Races all servers in this group for a single `qtype`, returning the first clean wire response
    /// (including `NODATA` / `NXDOMAIN` where `ans.ips.is_empty()`) without waiting 5s for unreachable peers.
    async fn race_qtype(
        &self,
        domain: &str,
        qtype: u16,
        ecs_client_ip: Option<IpAddr>,
        system: &SystemResolver,
    ) -> Result<(Vec<IpAddr>, Option<u32>)> {
        if self.servers.len() == 1 {
            let ans = self.servers[0]
                .query_wire_record(domain, qtype, ecs_client_ip, system)
                .await?;
            return Ok((ans.ips, ans.min_ttl_secs));
        }

        let futs: Vec<_> = self
            .servers
            .iter()
            .map(|srv| {
                Box::pin(async move {
                    let ans = srv
                        .query_wire_record(domain, qtype, ecs_client_ip, system)
                        .await?;
                    Ok::<(Vec<IpAddr>, Option<u32>), anyhow::Error>((ans.ips, ans.min_ttl_secs))
                })
            })
            .collect();

        let (winner, _remaining) = select_ok(futs).await?;
        Ok(winner)
    }

    /// Resolves `domain` across this upstream group honoring `strategy` and updating `family_cb`.
    pub async fn resolve(
        &self,
        domain: &str,
        strategy: DnsStrategy,
        ecs_client_ip: Option<IpAddr>,
        system: &SystemResolver,
        family_cb: &FamilyCircuitBreaker,
    ) -> Result<(Vec<IpAddr>, Option<u32>)> {
        // Fast path when single `Local` upstream is configured: one single dual-stack OS lookup!
        if self.servers.len() == 1 && matches!(self.servers[0], DnsUpstream::Local) {
            let eff = family_cb.effective_strategy(strategy);
            let ips = system.resolve(domain, eff).await?;
            return Ok((ips, None));
        }

        let effective = family_cb.effective_strategy(strategy);
        match effective {
            DnsStrategy::Ipv4Only => {
                match self
                    .race_qtype(domain, DNS_QTYPE_A, ecs_client_ip, system)
                    .await
                {
                    Ok((ips, ttl)) => {
                        if ips.is_empty() {
                            return Err(anyhow!("no DNS records found for '{domain}'"));
                        }
                        family_cb.record_v4_success();
                        Ok((ips, ttl))
                    }
                    Err(err) => {
                        if is_dns_transport_failure(&err) {
                            family_cb.record_v4_failure();
                        }
                        Err(err)
                    }
                }
            }
            DnsStrategy::Ipv6Only => {
                match self
                    .race_qtype(domain, DNS_QTYPE_AAAA, ecs_client_ip, system)
                    .await
                {
                    Ok((ips, ttl)) => {
                        if ips.is_empty() {
                            return Err(anyhow!("no DNS records found for '{domain}'"));
                        }
                        family_cb.record_v6_success();
                        Ok((ips, ttl))
                    }
                    Err(err) => {
                        if is_dns_transport_failure(&err) {
                            family_cb.record_v6_failure();
                        }
                        Err(err)
                    }
                }
            }
            DnsStrategy::Ipv4First | DnsStrategy::Ipv6First => {
                let (r4, r6) = tokio::join!(
                    self.race_qtype(domain, DNS_QTYPE_A, ecs_client_ip, system),
                    self.race_qtype(domain, DNS_QTYPE_AAAA, ecs_client_ip, system),
                );

                let mut combined = Vec::new();
                let mut min_ttl: Option<u32> = None;

                if let Ok((ips4, ttl4)) = &r4 {
                    if !ips4.is_empty() {
                        family_cb.record_v4_success();
                        if let Some(t) = *ttl4 {
                            min_ttl = Some(min_ttl.map_or(t, |m| m.min(t)));
                        }
                        if effective == DnsStrategy::Ipv4First {
                            combined.extend_from_slice(ips4);
                        }
                    }
                } else if let Err(e) = &r4
                    && is_dns_transport_failure(e)
                {
                    family_cb.record_v4_failure();
                }

                if let Ok((ips6, ttl6)) = &r6 {
                    if !ips6.is_empty() {
                        family_cb.record_v6_success();
                        if let Some(t) = *ttl6 {
                            min_ttl = Some(min_ttl.map_or(t, |m| m.min(t)));
                        }
                        combined.extend_from_slice(ips6);
                    }
                } else if let Err(e) = &r6
                    && is_dns_transport_failure(e)
                {
                    family_cb.record_v6_failure();
                }

                if effective == DnsStrategy::Ipv6First
                    && let Ok((ips4, _)) = r4
                    && !ips4.is_empty()
                {
                    combined.extend(ips4);
                }

                let ordered = apply_ip_strategy(combined, effective);
                if ordered.is_empty() {
                    return Err(anyhow!("no DNS records found for '{domain}'"));
                }
                Ok((ordered, min_ttl))
            }
        }
    }
}

fn is_dns_transport_failure(err: &anyhow::Error) -> bool {
    let msg = err.to_string();
    if msg.starts_with("system DNS lookup failed") || msg.starts_with("no IP addresses resolved") {
        return false;
    }
    if msg.contains("timed out") || msg.contains("os error") {
        return true;
    }
    err.chain()
        .any(|c| c.is::<std::io::Error>() || c.is::<reqwest::Error>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// Crafts a valid RFC 1035 DNS response packet echoing the Question section and returning an `A` record with compression pointer `0xC00C`.
    fn build_mock_dns_a_response(query: &[u8], ip: Ipv4Addr, ttl: u32, truncated: bool) -> Vec<u8> {
        let tx_id = u16::from_be_bytes([query[0], query[1]]);
        let q_end = skip_dns_name(query, 12).unwrap() + 4;
        let question = &query[12..q_end];

        let mut out = BytesMut::with_capacity(64);
        out.put_u16(tx_id);
        let flags: u16 = if truncated { 0x8380 } else { 0x8180 }; // QR=1, RD=1, RA=1, optional TC=1
        out.put_u16(flags);
        out.put_u16(1); // QDCOUNT
        out.put_u16(1); // ANCOUNT
        out.put_u16(0);
        out.put_u16(0);
        out.put_slice(question);

        // Answer RR using RFC 1035 name compression pointer 0xC00C -> offset 12!
        out.put_u16(0xC00C);
        out.put_u16(DNS_QTYPE_A);
        out.put_u16(DNS_QCLASS_IN);
        out.put_u32(ttl);
        out.put_u16(4);
        out.put_slice(&ip.octets());
        out.to_vec()
    }

    #[tokio::test]
    async fn test_rfc1035_wire_udp_and_tcp_fallback_and_pointer_loop_guard() {
        // 1. Test cyclic compression pointer loop protection!
        let mut malicious = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        // Self-pointing compression pointer at offset 12 (`0xC00C` -> offset 12)
        malicious.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        assert!(decode_dns_response(&malicious, Some(0x1234), DNS_QTYPE_A).is_err());

        // Two-hop cycle: offset 12 -> 14, offset 14 -> 12
        let mut cycle2 = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        cycle2.extend_from_slice(&[0xC0, 0x0E, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        assert!(decode_dns_response(&cycle2, Some(0x1234), DNS_QTYPE_A).is_err());

        // 2. Spin up local UDP + TCP mock DNS servers on the same port to verify UDP wire roundtrip AND TC=1 -> TCP fallback!
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = udp_srv.local_addr().unwrap().port();
        let tcp_srv = TcpListener::bind(("127.0.0.1", port)).await.unwrap();

        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            // Request 1: normal UDP A response
            let (n1, peer1) = udp_srv.recv_from(&mut buf).await.unwrap();
            let resp1 = build_mock_dns_a_response(
                &buf[..n1],
                Ipv4Addr::new(93, 184, 216, 34),
                180,
                false,
            );
            udp_srv.send_to(&resp1, peer1).await.unwrap();

            // Request 2: truncated TC=1 response triggering automatic TCP upgrade!
            let (n2, peer2) = udp_srv.recv_from(&mut buf).await.unwrap();
            let resp2 = build_mock_dns_a_response(
                &buf[..n2],
                Ipv4Addr::new(1, 2, 3, 4),
                60,
                true,
            );
            udp_srv.send_to(&resp2, peer2).await.unwrap();
        });

        let tcp_task = tokio::spawn(async move {
            let (mut sock, _) = tcp_srv.accept().await.unwrap();
            let q = read_tcp_dns_frame(&mut sock).await.unwrap();
            let resp = build_mock_dns_a_response(&q, Ipv4Addr::new(203, 0, 113, 88), 300, false);
            write_tcp_dns_frame(&mut sock, &resp).await.unwrap();
        });

        let sys = SystemResolver::from_custom_files("", "");
        let upstream = DnsUpstream::parse(&format!("udp://127.0.0.1:{port}")).unwrap();

        // Normal UDP roundtrip (with ECS client IP attached!)
        let ans1 = upstream
            .query_wire_record(
                "www.example.com",
                DNS_QTYPE_A,
                Some("8.8.4.4".parse().unwrap()),
                &sys,
            )
            .await
            .unwrap();
        assert_eq!(ans1.ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
        assert_eq!(ans1.min_ttl_secs, Some(180));

        // Truncated UDP -> automatic 2-byte BE length-prefixed TCP fallback!
        let ans2 = upstream
            .query_wire_record("large.example.com", DNS_QTYPE_A, None, &sys)
            .await
            .unwrap();
        assert_eq!(ans2.ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))]);
        assert_eq!(ans2.min_ttl_secs, Some(300));

        udp_task.await.unwrap();
        tcp_task.await.unwrap();
    }

    #[test]
    fn test_upstream_scheme_parsing() {
        assert_eq!(DnsUpstream::parse("local"), Some(DnsUpstream::Local));
        // "system" is not recognized; only "local" is accepted.
        assert_ne!(DnsUpstream::parse("system"), Some(DnsUpstream::Local));
        assert!(matches!(
            DnsUpstream::parse("udp://8.8.8.8:53"),
            Some(DnsUpstream::Udp { .. })
        ));
        assert!(matches!(
            DnsUpstream::parse("tcp://8.8.8.8:53"),
            Some(DnsUpstream::Tcp { .. })
        ));
        // Both "tcp-tls" and "tls" () jump to port 853 DoT
        assert!(matches!(
            DnsUpstream::parse("tcp-tls://1.1.1.1:853"),
            Some(DnsUpstream::Tls { port: 853, .. })
        ));
        assert!(matches!(
            DnsUpstream::parse("tls://1.1.1.1"),
            Some(DnsUpstream::Tls { port: 853, .. })
        ));
        assert!(matches!(
            DnsUpstream::parse("https://8.8.8.8/dns-query"),
            Some(DnsUpstream::Https { .. })
        ));
        // Unsupported scheme degrades to UDP:53
        assert!(matches!(
            DnsUpstream::parse("quic://1.1.1.1:853"),
            Some(DnsUpstream::Udp { port: 853, .. })
        ));
    }

    #[tokio::test]
    async fn test_nodata_finishes_immediately_without_5s_stall_or_false_family_breaker_trip() {
        // Healthy UDP DNS server: answers A with 93.184.216.34, answers AAAA (or `empty.test` A) with NODATA (RCODE=0, ANCOUNT=0)
        let healthy_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let healthy_port = healthy_sock.local_addr().unwrap().port();
        // Blackholed UDP socket: bound so packets don't immediately ICMP-reject, never reads or replies (5s timeout if waited on!)
        let blackhole_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blackhole_port = blackhole_sock.local_addr().unwrap().port();

        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = healthy_sock.recv_from(&mut buf).await {
                let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
                let name_end = skip_dns_name(&buf[..n], 12).unwrap();
                let qtype = u16::from_be_bytes([buf[name_end], buf[name_end + 1]]);
                let q_end = name_end + 4;
                let q_str = String::from_utf8_lossy(&buf[12..name_end]).to_ascii_lowercase();

                if qtype == DNS_QTYPE_A && !q_str.contains("nodata") {
                    let resp = build_mock_dns_a_response(
                        &buf[..n],
                        Ipv4Addr::new(93, 184, 216, 34),
                        120,
                        false,
                    );
                    let _ = healthy_sock.send_to(&resp, peer).await;
                } else {
                    // Clean NODATA (NOERROR, ANCOUNT = 0)
                    let mut out = BytesMut::with_capacity(64);
                    out.put_u16(tx_id);
                    out.put_u16(0x8180);
                    out.put_u16(1);
                    out.put_u16(0);
                    out.put_u16(0);
                    out.put_u16(0);
                    out.put_slice(&buf[12..q_end]);
                    let _ = healthy_sock.send_to(&out, peer).await;
                }
            }
        });

        let group = DnsUpstreamGroup::parse_comma_list(&format!(
            "udp://127.0.0.1:{healthy_port}, udp://127.0.0.1:{blackhole_port}"
        ));
        let sys = SystemResolver::from_custom_files("", "");
        let cb = FamilyCircuitBreaker::new();

        // 1. Run 4 consecutive `Ipv4First` lookups where AAAA is NODATA and secondary server is blackholed:
        //    must finish way below 5s (< 1s total for all 4!) AND must NEVER trip IPv6 FamilyCircuitBreaker!
        let start = tokio::time::Instant::now();
        for _ in 0..4 {
            let (ips, ttl) = group
                .resolve("v4only.example.com", DnsStrategy::Ipv4First, None, &sys, &cb)
                .await
                .unwrap();
            assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
            assert_eq!(ttl, Some(120));
        }
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "NODATA lookup stalled waiting for blackholed secondary upstream: {:?}",
            start.elapsed()
        );
        assert!(cb.is_v6_available(), "AAAA NODATA must not trip IPv6 circuit breaker");

        // 2. Single-family `Ipv4Only` & `Ipv6Only` NODATA must return clean Err without recording breaker failures!
        for _ in 0..4 {
            let err4 = group
                .resolve("nodata.example.com", DnsStrategy::Ipv4Only, None, &sys, &cb)
                .await
                .unwrap_err();
            assert_eq!(
                err4.to_string(),
                "no DNS records found for 'nodata.example.com'"
            );

            let err6 = group
                .resolve("v4only.example.com", DnsStrategy::Ipv6Only, None, &sys, &cb)
                .await
                .unwrap_err();
            assert_eq!(
                err6.to_string(),
                "no DNS records found for 'v4only.example.com'"
            );
        }
        assert!(cb.is_v4_available());
        assert!(cb.is_v6_available());

        drop(blackhole_sock);
        srv_task.abort();
    }

    #[tokio::test]
    async fn test_fast_nxdomain_does_not_abort_secondary_upstream_in_select_ok() {
        // Primary server immediately replies `NXDOMAIN` (`RCODE = 3`);
        // Secondary server replies `203.0.113.55` after 25ms ( +).
        let nx_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let nx_port = nx_sock.local_addr().unwrap().port();
        let ok_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ok_port = ok_sock.local_addr().unwrap().port();

        let nx_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = nx_sock.recv_from(&mut buf).await {
                let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
                let q_end = skip_dns_name(&buf[..n], 12).unwrap() + 4;
                let mut out = BytesMut::with_capacity(64);
                out.put_u16(tx_id);
                out.put_u16(0x8183); // QR=1, RCODE=3 (NXDOMAIN)
                out.put_u16(1);
                out.put_u16(0);
                out.put_u16(0);
                out.put_u16(0);
                out.put_slice(&buf[12..q_end]);
                let _ = nx_sock.send_to(&out, peer).await;
            }
        });

        let ok_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = ok_sock.recv_from(&mut buf).await {
                tokio::time::sleep(Duration::from_millis(25)).await;
                let resp = build_mock_dns_a_response(
                    &buf[..n],
                    Ipv4Addr::new(203, 0, 113, 55),
                    90,
                    false,
                );
                let _ = ok_sock.send_to(&resp, peer).await;
            }
        });

        let group = DnsUpstreamGroup::parse_comma_list(&format!(
            "udp://127.0.0.1:{nx_port}, udp://127.0.0.1:{ok_port}"
        ));
        let sys = SystemResolver::from_custom_files("", "");
        let cb = FamilyCircuitBreaker::new();

        let (ips, ttl) = group
            .resolve("split-horizon.internal", DnsStrategy::Ipv4Only, None, &sys, &cb)
            .await
            .unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))]);
        assert_eq!(ttl, Some(90));
        assert!(cb.is_v4_available());

        nx_task.abort();
        ok_task.abort();
    }
}
