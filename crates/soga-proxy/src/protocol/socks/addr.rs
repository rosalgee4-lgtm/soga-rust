use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use anyhow::{Result, anyhow, bail};
use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{TargetAddr, TargetHost, canonical_ip};

pub const SOCKS5_VERSION: u8 = 0x05;
pub const USERPASS_VERSION: u8 = 0x01;

pub const AUTH_NONE: u8 = 0x00;
pub const AUTH_USER_PASS: u8 = 0x02;
pub const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_BIND: u8 = 0x02;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

pub const REP_SUCCEEDED: u8 = 0x00;
pub const REP_GENERAL_FAILURE: u8 = 0x01;
pub const REP_CONNECTION_NOT_ALLOWED: u8 = 0x02;
pub const REP_NETWORK_UNREACHABLE: u8 = 0x03;
pub const REP_HOST_UNREACHABLE: u8 = 0x04;
pub const REP_CONNECTION_REFUSED: u8 = 0x05;
pub const REP_TTL_EXPIRED: u8 = 0x06;
pub const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub const REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

/// Computes the exact wire byte length of an encoded SOCKS5 address (`ATYP || ADDR || PORT_BE`).
pub fn encoded_addr_len(addr: &TargetAddr) -> Result<usize> {
    match &addr.host {
        TargetHost::Ip(IpAddr::V4(_)) => Ok(1 + 4 + 2),
        TargetHost::Ip(IpAddr::V6(_)) => Ok(1 + 16 + 2),
        TargetHost::Domain(d) => {
            let len = d.len();
            if len == 0 || len > 255 {
                bail!("invalid socks5 domain");
            }
            Ok(1 + 1 + len + 2)
        }
    }
}

/// Encodes a [`TargetAddr`] in RFC 1928 wire format (`ATYP || ADDR || PORT_BE`).
pub fn encode_addr(addr: &TargetAddr, out: &mut BytesMut) -> Result<()> {
    match &addr.host {
        TargetHost::Ip(IpAddr::V4(v4)) => {
            out.put_u8(ATYP_IPV4);
            out.put_slice(&v4.octets());
        }
        TargetHost::Domain(domain) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                bail!("invalid socks5 domain");
            }
            out.put_u8(ATYP_DOMAIN);
            out.put_u8(bytes.len() as u8);
            out.put_slice(bytes);
        }
        TargetHost::Ip(IpAddr::V6(v6)) => {
            out.put_u8(ATYP_IPV6);
            out.put_slice(&v6.octets());
        }
    }
    out.put_u16(addr.port);
    Ok(())
}

/// Decodes a [`TargetAddr`] from a byte slice, returning `(TargetAddr, consumed_len)`.
pub fn decode_addr_slice(buf: &[u8]) -> Result<(TargetAddr, usize)> {
    if buf.is_empty() {
        bail!("empty socks5 address");
    }
    match buf[0] {
        ATYP_IPV4 => {
            if buf.len() < 7 {
                bail!("truncated socks5 address");
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((TargetAddr::new(IpAddr::V4(ip), port), 7))
        }
        ATYP_DOMAIN => {
            if buf.len() < 2 {
                bail!("truncated socks5 domain length");
            }
            let dlen = buf[1] as usize;
            if dlen == 0 {
                bail!("invalid socks5 domain");
            }
            if buf.len() < 2 + dlen + 2 {
                bail!("truncated socks5 address");
            }
            let domain_str = std::str::from_utf8(&buf[2..2 + dlen])
                .map_err(|_| anyhow!("invalid socks5 domain"))?;
            let port = u16::from_be_bytes([buf[2 + dlen], buf[2 + dlen + 1]]);
            let host = if let Ok(ip) = IpAddr::from_str(domain_str) {
                TargetHost::Ip(canonical_ip(ip))
            } else {
                TargetHost::Domain(domain_str.to_ascii_lowercase())
            };
            Ok((TargetAddr { host, port }, 4 + dlen))
        }
        ATYP_IPV6 => {
            if buf.len() < 19 {
                bail!("truncated socks5 address");
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = canonical_ip(IpAddr::V6(Ipv6Addr::from(octets)));
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((TargetAddr::new(ip, port), 19))
        }
        other => bail!("unknown socks5 address type {other}"),
    }
}

/// Asynchronously reads an RFC 1928 SOCKS5 address.
pub async fn read_addr<R: AsyncRead + Unpin + ?Sized>(reader: &mut R) -> Result<TargetAddr> {
    let atyp = reader.read_u8().await?;
    let host = match atyp {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            TargetHost::Ip(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        ATYP_DOMAIN => {
            let dlen = reader.read_u8().await? as usize;
            if dlen == 0 {
                bail!("invalid socks5 domain");
            }
            let mut raw = vec![0u8; dlen];
            reader.read_exact(&mut raw).await?;
            let s = String::from_utf8(raw).map_err(|_| anyhow!("invalid socks5 domain"))?;
            if let Ok(ip) = IpAddr::from_str(&s) {
                TargetHost::Ip(canonical_ip(ip))
            } else {
                TargetHost::Domain(s.to_ascii_lowercase())
            }
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            TargetHost::Ip(canonical_ip(IpAddr::V6(Ipv6Addr::from(octets))))
        }
        other => bail!("unknown socks5 address type {other}"),
    };
    let port = reader.read_u16().await?;
    Ok(TargetAddr { host, port })
}

/// Asynchronously writes an RFC 1928 SOCKS5 address.
pub async fn write_addr<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    addr: &TargetAddr,
) -> Result<()> {
    let mut buf = BytesMut::with_capacity(encoded_addr_len(addr)?);
    encode_addr(addr, &mut buf)?;
    writer.write_all(&buf).await?;
    Ok(())
}

/// Writes an RFC 1928 SOCKS5 reply packet (`[0x05, rep, 0x00, BND.ADDR, BND.PORT]`).
pub async fn write_reply<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    rep: u8,
    bind_addr: Option<&TargetAddr>,
) -> io::Result<()> {
    let mut buf = BytesMut::with_capacity(32);
    buf.put_u8(SOCKS5_VERSION);
    buf.put_u8(rep);
    buf.put_u8(0x00);
    if let Some(bnd) = bind_addr {
        if encode_addr(bnd, &mut buf).is_err() {
            buf.truncate(3);
            buf.put_slice(&[ATYP_IPV4, 0, 0, 0, 0, 0, 0]);
        }
    } else {
        buf.put_slice(&[ATYP_IPV4, 0, 0, 0, 0, 0, 0]);
    }
    writer.write_all(&buf).await?;
    writer.flush().await
}
