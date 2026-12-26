use anyhow::{Result, bail};
use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::TargetAddr;

pub const VLESS_VERSION: u8 = 0x00;
pub const VLESS_FLOW_VISION: &str = "xtls-rprx-vision";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum VlessCommand {
    Tcp = 1,
    Udp = 2,
    Mux = 3,
}

impl VlessCommand {
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            1 => Ok(Self::Tcp),
            2 => Ok(Self::Udp),
            3 => Ok(Self::Mux),
            other => bail!("unknown vless command {other}"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VlessAddons {
    pub flow: String,
    pub seed: Vec<u8>,
}

impl VlessAddons {
    /// Encodes `Addons` protobuf (`field 1: string Flow`, `field 2: bytes Seed`).
    pub fn encode_protobuf(&self) -> Result<Vec<u8>> {
        if self.flow.is_empty() && self.seed.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(2 + self.flow.len() + self.seed.len());
        if !self.flow.is_empty() {
            let fb = self.flow.as_bytes();
            out.push(0x0A); // (1 << 3) | 2
            encode_varint(fb.len(), &mut out);
            out.extend_from_slice(fb);
        }
        if !self.seed.is_empty() {
            out.push(0x12); // (2 << 3) | 2
            encode_varint(self.seed.len(), &mut out);
            out.extend_from_slice(&self.seed);
        }
        if out.len() > 255 {
            bail!("vless addons protobuf exceeds 255-byte u8 header limit");
        }
        Ok(out)
    }

    /// Decodes `Addons` protobuf bytes.
    pub fn decode_protobuf(mut buf: &[u8]) -> Result<Self> {
        let mut addons = Self::default();
        while !buf.is_empty() {
            let (tag, n_tag) = decode_varint(buf)?;
            buf = &buf[n_tag..];
            let field_num = tag >> 3;
            let wire_type = tag & 0x07;
            match wire_type {
                2 => {
                    let (len, n_len) = decode_varint(buf)?;
                    buf = &buf[n_len..];
                    let len = len as usize;
                    if buf.len() < len {
                        bail!("truncated vless addons");
                    }
                    let val = &buf[..len];
                    buf = &buf[len..];
                    match field_num {
                        1 => {
                            addons.flow = std::str::from_utf8(val)
                                .map_err(|_| anyhow::anyhow!("invalid UTF-8 in vless flow addon"))?
                                .to_string();
                        }
                        2 => {
                            addons.seed = val.to_vec();
                        }
                        _ => {}
                    }
                }
                0 => {
                    let (_, n_v) = decode_varint(buf)?;
                    buf = &buf[n_v..];
                }
                other => bail!("unsupported protobuf wire type in vless addons: {other}"),
            }
        }
        Ok(addons)
    }
}

fn encode_varint(mut v: usize, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn decode_varint(buf: &[u8]) -> Result<(u64, usize)> {
    let mut acc = 0u64;
    let mut shift = 0u32;
    for (idx, &b) in buf.iter().enumerate() {
        acc |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Ok((acc, idx + 1));
        }
        shift += 7;
        if shift >= 64 {
            bail!("varint overflow in vless addons");
        }
    }
    bail!("truncated varint in vless addons")
}

#[derive(Clone, Debug)]
pub struct VlessRequestHeader {
    pub version: u8,
    pub uuid: [u8; 16],
    pub addons: VlessAddons,
    pub command: VlessCommand,
    pub target: Option<TargetAddr>,
}

/// Encodes a VLESS v0 client request header (`[0x00, 16B UUID, addons_len, addons, cmd, TargetAddr?]`).
pub fn encode_vless_request_header(req: &VlessRequestHeader) -> Result<BytesMut> {
    let addons_bytes = req.addons.encode_protobuf()?;
    let mut out = BytesMut::with_capacity(24 + addons_bytes.len() + 32);
    out.put_u8(req.version);
    out.put_slice(&req.uuid);
    out.put_u8(addons_bytes.len() as u8);
    out.put_slice(&addons_bytes);
    out.put_u8(req.command as u8);

    match req.command {
        VlessCommand::Tcp | VlessCommand::Udp => {
            let target = req
                .target
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("missing destination"))?;
            target.encode_v2ray(&mut out)?;
        }
        VlessCommand::Mux => {
            // VLESS v0 Mux omits trailing destination address!
        }
    }
    Ok(out)
}

/// Encodes the 2-byte VLESS v0 server response header (`[0x00, 0x00]`).
#[inline]
pub const fn encode_vless_response_header() -> [u8; 2] {
    [VLESS_VERSION, 0x00]
}

/// Reads the remainder of a VLESS v0 request header after `[version(0x00), uuid(16B)]` have been verified.
pub async fn read_vless_request_after_uuid<R: AsyncRead + Unpin + ?Sized>(
    uuid: [u8; 16],
    reader: &mut R,
) -> Result<VlessRequestHeader> {
    let addons_len = reader.read_u8().await? as usize;
    let addons = if addons_len > 0 {
        let mut addon_buf = vec![0u8; addons_len];
        reader.read_exact(&mut addon_buf).await?;
        VlessAddons::decode_protobuf(&addon_buf)?
    } else {
        VlessAddons::default()
    };

    let cmd_byte = reader.read_u8().await?;
    let command = VlessCommand::from_byte(cmd_byte)?;

    let target = match command {
        VlessCommand::Tcp | VlessCommand::Udp => {
            let addr = crate::protocol::vmess::addr::read_vmess_addr(reader).await?;
            Some(addr)
        }
        VlessCommand::Mux => None,
    };

    Ok(VlessRequestHeader {
        version: VLESS_VERSION,
        uuid,
        addons,
        command,
        target,
    })
}
