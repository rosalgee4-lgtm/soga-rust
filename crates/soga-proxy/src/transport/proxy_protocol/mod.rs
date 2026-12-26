pub mod inbound;
pub mod outbound;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Result, bail};
use bytes::{BufMut, BytesMut};

pub use inbound::ProxyProtocolInbound;
pub use outbound::ProxyProtocolOutbound;

/// HAProxy Proxy Protocol v2 12-byte binary signature (`\r\n\r\n\x00\r\nQUIT\n`).
pub const PP_V2_MAGIC: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// HAProxy Proxy Protocol v1 6-byte ASCII prefix (`"PROXY "`).
pub const PP_V1_PREFIX: &[u8; 6] = b"PROXY ";

/// Maximum legal Proxy Protocol v1 line length including `\r\n` (RFC / HAProxy spec: 107 bytes).
pub const MAX_PP_V1_LEN: usize = 108;

/// Maximum accepted Proxy Protocol v2 total header length (prevents memory exhaustion).
pub const MAX_PP_V2_LEN: usize = 4096;

/// Proxy Protocol wire version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProxyProtocolVersion {
    V1 = 1,
    V2 = 2,
}

impl ProxyProtocolVersion {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            other => bail!("unsupported proxy protocol version: {other}"),
        }
    }
}

/// Optional TLV (`Type-Length-Value`) extension attached to a Proxy Protocol v2 header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyTlv {
    pub kind: u8,
    pub value: Vec<u8>,
}

/// Parsed Proxy Protocol v1 or v2 header information.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedProxyHeader {
    pub version: ProxyProtocolVersion,
    pub is_udp: bool,
    /// `None` for `PROXY UNKNOWN` (v1) or `LOCAL` / `AF_UNSPEC` health-check commands (v2).
    pub source: Option<SocketAddr>,
    pub destination: Option<SocketAddr>,
    pub tlvs: Vec<ProxyTlv>,
}

/// Parse status when inspecting an incremental byte buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseStatus {
    NeedMore(usize),
    NotProxyProtocol,
    Complete {
        header: ParsedProxyHeader,
        consumed: usize,
    },
}

/// Incremental parser supporting both HAProxy Proxy Protocol v1 (text) and v2 (binary + TCP/UDP + TLVs).
pub fn try_parse_proxy_header(buf: &[u8]) -> Result<ParseStatus> {
    if buf.is_empty() {
        return Ok(ParseStatus::NeedMore(6));
    }

    // Check possible v2 binary signature prefix
    let v2_cmp_len = buf.len().min(PP_V2_MAGIC.len());
    if buf[..v2_cmp_len] == PP_V2_MAGIC[..v2_cmp_len] {
        if buf.len() < 16 {
            return Ok(ParseStatus::NeedMore(16 - buf.len()));
        }
        let ver_cmd = buf[12];
        if (ver_cmd >> 4) != 0x02 {
            bail!("invalid proxy protocol v2 version nibble: 0x{ver_cmd:02x}");
        }
        let cmd = ver_cmd & 0x0F;
        let fam_proto = buf[13];
        let addr_plus_tlv_len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
        let total_len = 16 + addr_plus_tlv_len;
        if total_len > MAX_PP_V2_LEN {
            bail!("proxy protocol header too long");
        }
        if buf.len() < total_len {
            return Ok(ParseStatus::NeedMore(total_len - buf.len()));
        }

        let payload = &buf[16..total_len];
        match cmd {
            // LOCAL command (0x00): keep socket addresses, parse optional TLVs if AF_UNSPEC
            0x00 => {
                return Ok(ParseStatus::Complete {
                    header: ParsedProxyHeader {
                        version: ProxyProtocolVersion::V2,
                        is_udp: (fam_proto & 0x0F) == 0x02,
                        source: None,
                        destination: None,
                        tlvs: Vec::new(),
                    },
                    consumed: total_len,
                });
            }
            // PROXY command (0x01)
            0x01 => {}
            other => bail!("unsupported proxy protocol v2 command: 0x{other:02x}"),
        }

        let family = fam_proto >> 4;
        let transport = fam_proto & 0x0F;
        let is_udp = transport == 0x02;

        let (source, destination, tlv_offset) = match family {
            // AF_UNSPEC (0x0)
            0x0 => (None, None, payload.len()),
            // AF_INET (0x1): 4B src + 4B dst + 2B sport + 2B dport = 12B
            0x1 => {
                if payload.len() < 12 {
                    bail!("truncated proxy protocol v2 IPv4 addresses");
                }
                let src_ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
                let dst_ip = Ipv4Addr::new(payload[4], payload[5], payload[6], payload[7]);
                let src_port = u16::from_be_bytes([payload[8], payload[9]]);
                let dst_port = u16::from_be_bytes([payload[10], payload[11]]);
                (
                    Some(SocketAddr::new(IpAddr::V4(src_ip), src_port)),
                    Some(SocketAddr::new(IpAddr::V4(dst_ip), dst_port)),
                    12,
                )
            }
            // AF_INET6 (0x2): 16B src + 16B dst + 2B sport + 2B dport = 36B
            0x2 => {
                if payload.len() < 36 {
                    bail!("truncated proxy protocol v2 IPv6 addresses");
                }
                let src_octets: [u8; 16] = payload[0..16].try_into().unwrap();
                let dst_octets: [u8; 16] = payload[16..32].try_into().unwrap();
                let src_port = u16::from_be_bytes([payload[32], payload[33]]);
                let dst_port = u16::from_be_bytes([payload[34], payload[35]]);
                let src_ip = crate::canonical_ip(IpAddr::V6(Ipv6Addr::from(src_octets)));
                let dst_ip = crate::canonical_ip(IpAddr::V6(Ipv6Addr::from(dst_octets)));
                (
                    Some(SocketAddr::new(src_ip, src_port)),
                    Some(SocketAddr::new(dst_ip, dst_port)),
                    36,
                )
            }
            // AF_UNIX (0x3): 108B src + 108B dst = 216B (ignore IP override, parse trailing TLVs)
            0x3 => {
                if payload.len() < 216 {
                    bail!("truncated proxy protocol v2 UNIX addresses");
                }
                (None, None, 216)
            }
            other => bail!("unsupported proxy protocol v2 address family: 0x{other:x}"),
        };

        let tlvs = parse_v2_tlvs(&payload[tlv_offset..])?;

        return Ok(ParseStatus::Complete {
            header: ParsedProxyHeader {
                version: ProxyProtocolVersion::V2,
                is_udp,
                source,
                destination,
                tlvs,
            },
            consumed: total_len,
        });
    }

    // Check possible v1 ASCII `"PROXY "` prefix
    let v1_cmp_len = buf.len().min(PP_V1_PREFIX.len());
    if buf[..v1_cmp_len] == PP_V1_PREFIX[..v1_cmp_len] {
        if buf.len() < PP_V1_PREFIX.len() {
            return Ok(ParseStatus::NeedMore(PP_V1_PREFIX.len() - buf.len()));
        }
        let search_limit = buf.len().min(MAX_PP_V1_LEN);
        if let Some(lf_pos) = memchr::memchr(b'\n', &buf[..search_limit]) {
            if lf_pos == 0 || buf[lf_pos - 1] != b'\r' {
                bail!("malformed proxy protocol v1 line ending (missing CR before LF)");
            }
            let line = std::str::from_utf8(&buf[..lf_pos - 1])
                .map_err(|_| anyhow::anyhow!("invalid UTF-8 in proxy protocol v1 header"))?;
            let header = parse_v1_line(line)?;
            return Ok(ParseStatus::Complete {
                header,
                consumed: lf_pos + 1,
            });
        }
        if buf.len() >= MAX_PP_V1_LEN {
            bail!("proxy protocol header too long");
        }
        return Ok(ParseStatus::NeedMore(1));
    }

    Ok(ParseStatus::NotProxyProtocol)
}

fn parse_v1_line(line: &str) -> Result<ParsedProxyHeader> {
    let rest = line
        .strip_prefix("PROXY ")
        .ok_or_else(|| anyhow::anyhow!("invalid proxy protocol v1 prefix"))?;

    if rest == "UNKNOWN" || rest.starts_with("UNKNOWN ") {
        return Ok(ParsedProxyHeader {
            version: ProxyProtocolVersion::V1,
            is_udp: false,
            source: None,
            destination: None,
            tlvs: Vec::new(),
        });
    }

    let parts: Vec<&str> = rest.split(' ').collect();
    if parts.len() != 5 {
        bail!("invalid proxy protocol v1 field count: {}", parts.len());
    }

    let expect_v6 = match parts[0] {
        "TCP4" => false,
        "TCP6" => true,
        other => bail!("unsupported proxy protocol v1 protocol '{other}'"),
    };

    let src_ip: IpAddr = parts[1]
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid proxy protocol v1 source IP '{}'", parts[1]))?;
    let dst_ip: IpAddr = parts[2]
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid proxy protocol v1 dest IP '{}'", parts[2]))?;

    if src_ip.is_ipv6() != expect_v6 || dst_ip.is_ipv6() != expect_v6 {
        bail!("proxy protocol v1 IP family mismatch for {}", parts[0]);
    }

    let src_port: u16 = parts[3]
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid proxy protocol v1 source port"))?;
    let dst_port: u16 = parts[4]
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid proxy protocol v1 dest port"))?;

    Ok(ParsedProxyHeader {
        version: ProxyProtocolVersion::V1,
        is_udp: false,
        source: Some(SocketAddr::new(crate::canonical_ip(src_ip), src_port)),
        destination: Some(SocketAddr::new(crate::canonical_ip(dst_ip), dst_port)),
        tlvs: Vec::new(),
    })
}

fn parse_v2_tlvs(mut data: &[u8]) -> Result<Vec<ProxyTlv>> {
    let mut tlvs = Vec::new();
    while !data.is_empty() {
        if data.len() < 3 {
            bail!("truncated proxy protocol v2 TLV header");
        }
        let kind = data[0];
        let len = u16::from_be_bytes([data[1], data[2]]) as usize;
        if data.len() < 3 + len {
            bail!("truncated proxy protocol v2 TLV value");
        }
        tlvs.push(ProxyTlv {
            kind,
            value: data[3..3 + len].to_vec(),
        });
        data = &data[3 + len..];
    }
    Ok(tlvs)
}

/// Encodes a HAProxy Proxy Protocol v1 ASCII header (`PROXY TCP4/TCP6... \r\n`).
pub fn encode_proxy_protocol_v1(
    source: SocketAddr,
    destination: SocketAddr,
    out: &mut BytesMut,
) {
    let src_ip = crate::canonical_ip(source.ip());
    let dst_ip = crate::canonical_ip(destination.ip());
    match (src_ip, dst_ip) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let line = format!(
                "PROXY TCP4 {s4} {d4} {} {}\r\n",
                source.port(),
                destination.port()
            );
            out.extend_from_slice(line.as_bytes());
        }
        (s, d) => {
            let s6 = match s {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            };
            let d6 = match d {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            };
            let line = format!(
                "PROXY TCP6 {s6} {d6} {} {}\r\n",
                source.port(),
                destination.port()
            );
            out.extend_from_slice(line.as_bytes());
        }
    }
}

/// Encodes a HAProxy Proxy Protocol v2 binary header supporting TCP, UDP, and optional TLVs.
pub fn encode_proxy_protocol_v2(
    source: SocketAddr,
    destination: SocketAddr,
    is_udp: bool,
    tlvs: &[ProxyTlv],
    out: &mut BytesMut,
) -> Result<()> {
    let tlv_total_len: usize = tlvs.iter().map(|t| 3 + t.value.len()).sum();
    let src_ip = crate::canonical_ip(source.ip());
    let dst_ip = crate::canonical_ip(destination.ip());
    let transport_nibble = if is_udp { 0x02 } else { 0x01 };

    out.put_slice(&PP_V2_MAGIC);
    out.put_u8(0x21); // Version 2 | Command PROXY (0x1)

    match (src_ip, dst_ip) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let body_len = 12 + tlv_total_len;
            if body_len > u16::MAX as usize {
                bail!("proxy protocol v2 header body exceeds 65535 bytes");
            }
            out.put_u8(0x10 | transport_nibble);
            out.put_u16(body_len as u16);
            out.put_slice(&s4.octets());
            out.put_slice(&d4.octets());
            out.put_u16(source.port());
            out.put_u16(destination.port());
        }
        (s, d) => {
            let s6 = match s {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            };
            let d6 = match d {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            };
            let body_len = 36 + tlv_total_len;
            if body_len > u16::MAX as usize {
                bail!("proxy protocol v2 header body exceeds 65535 bytes");
            }
            out.put_u8(0x20 | transport_nibble);
            out.put_u16(body_len as u16);
            out.put_slice(&s6.octets());
            out.put_slice(&d6.octets());
            out.put_u16(source.port());
            out.put_u16(destination.port());
        }
    }

    for tlv in tlvs {
        if tlv.value.len() > u16::MAX as usize {
            bail!("proxy protocol v2 TLV value too long: {}", tlv.value.len());
        }
        out.put_u8(tlv.kind);
        out.put_u16(tlv.value.len() as u16);
        out.put_slice(&tlv.value);
    }

    Ok(())
}

/// Parses a UDP datagram prefixed with a Proxy Protocol v2 header (`udp_proxy_protocol`).
pub fn unwrap_udp_proxy_protocol<'a>(
    datagram: &'a [u8],
    force: bool,
) -> Result<(Option<ParsedProxyHeader>, &'a [u8])> {
    match try_parse_proxy_header(datagram)? {
        ParseStatus::Complete { header, consumed } => Ok((Some(header), &datagram[consumed..])),
        ParseStatus::NotProxyProtocol if !force => Ok((None, datagram)),
        ParseStatus::NotProxyProtocol => bail!("missing required UDP proxy protocol header"),
        ParseStatus::NeedMore(_) => bail!("truncated UDP proxy protocol header"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proxy_protocol_v1_and_v2_tlv_codec() {
        let src: SocketAddr = "198.51.100.25:54321".parse().unwrap();
        let dst: SocketAddr = "203.0.113.10:443".parse().unwrap();

        // v1 roundtrip
        let mut buf_v1 = BytesMut::new();
        encode_proxy_protocol_v1(src, dst, &mut buf_v1);
        buf_v1.extend_from_slice(b"trailing-tls-hello");

        let ParseStatus::Complete { header, consumed } = try_parse_proxy_header(&buf_v1).unwrap()
        else {
            panic!("expected complete v1 header");
        };
        assert_eq!(header.version, ProxyProtocolVersion::V1);
        assert_eq!(header.source, Some(src));
        assert_eq!(header.destination, Some(dst));
        assert_eq!(&buf_v1[consumed..], b"trailing-tls-hello");

        // v2 UDP + TLV roundtrip
        let tlvs = vec![ProxyTlv {
            kind: 0x01, // PP2_TYPE_ALPN
            value: b"h2".to_vec(),
        }];
        let mut buf_v2 = BytesMut::new();
        encode_proxy_protocol_v2(src, dst, true, &tlvs, &mut buf_v2).unwrap();
        buf_v2.extend_from_slice(b"quic-datagram");

        let (parsed, payload) = unwrap_udp_proxy_protocol(&buf_v2, true).unwrap();
        let hdr = parsed.unwrap();
        assert_eq!(hdr.version, ProxyProtocolVersion::V2);
        assert!(hdr.is_udp);
        assert_eq!(hdr.source, Some(src));
        assert_eq!(hdr.destination, Some(dst));
        assert_eq!(hdr.tlvs, tlvs);
        assert_eq!(payload, b"quic-datagram");
    }
}
