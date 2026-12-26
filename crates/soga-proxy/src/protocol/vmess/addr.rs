use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::Result;
use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::{TargetAddr, TargetHost, canonical_ip};

/// Encodes a VMess / VLESS address (`PORT_BE (2B) || ATYP [1=IPv4, 2=Domain, 3=IPv6] || ADDR`).
#[inline]
pub fn encode_vmess_addr(addr: &TargetAddr, out: &mut BytesMut) -> Result<()> {
    addr.encode_v2ray(out)
}

/// Decodes a VMess / VLESS address from `buf`, returning `(TargetAddr, consumed_len)`.
#[inline]
pub fn decode_vmess_addr_slice(buf: &[u8]) -> Result<(TargetAddr, usize)> {
    TargetAddr::decode_v2ray_slice(buf)
}

/// Reads a VMess / VLESS address directly from an async reader.
pub async fn read_vmess_addr<R: AsyncRead + Unpin + ?Sized>(reader: &mut R) -> io::Result<TargetAddr> {
    let port = reader.read_u16().await?;
    let atyp = reader.read_u8().await?;
    let host = match atyp {
        0x01 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            TargetHost::Ip(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        0x02 => {
            let len = reader.read_u8().await? as usize;
            let mut domain_bytes = vec![0u8; len];
            reader.read_exact(&mut domain_bytes).await?;
            let domain = std::str::from_utf8(&domain_bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            TargetHost::from(domain)
        }
        0x03 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            TargetHost::Ip(canonical_ip(IpAddr::V6(Ipv6Addr::from(octets))))
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported VMess/VLESS ATYP 0x{other:02x}"),
            ));
        }
    };
    Ok(TargetAddr { host, port })
}
