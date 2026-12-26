use anyhow::{Result, bail};
use bytes::{BufMut, BytesMut};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::TargetAddr;

/// Maximum 62-bit RFC 9000 §16 QUIC variable-length integer (`2^62 - 1`).
pub const MAX_VARINT: u64 = (1u64 << 62) - 1;

/// Hysteria2 bidirectional QUIC stream TCP proxy frame type (`0x401`).
pub const TCP_REQUEST_ID: u64 = 0x401;

/// Maximum target address string length allowed in Hysteria2 requests.
pub const MAX_ADDR_LEN: usize = 2048;

/// Maximum padding byte length allowed in Hysteria2 TCP headers.
pub const MAX_PADDING_LEN: usize = 4096;

const PADDING_ALPHABET: &[u8; 62] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// Generates a random alphanumeric Hysteria2 padding string of length in `[min_len, max_len)`.
pub fn random_ascii_padding(min_len: usize, max_len: usize) -> String {
    let mut rng = rand::thread_rng();
    let len = if min_len >= max_len {
        min_len
    } else {
        rng.gen_range(min_len..max_len)
    };
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        out.push(PADDING_ALPHABET[rng.gen_range(0..PADDING_ALPHABET.len())]);
    }
    // SAFETY: PADDING_ALPHABET contains only ASCII bytes.
    String::from_utf8(out).expect("ASCII padding")
}

/// Returns the encoded byte width (1, 2, 4, or 8) of an RFC 9000 QUIC varint.
#[inline]
pub fn varint_len(v: u64) -> Result<usize> {
    if v <= 63 {
        Ok(1)
    } else if v <= 16_383 {
        Ok(2)
    } else if v <= 1_073_741_823 {
        Ok(4)
    } else if v <= MAX_VARINT {
        Ok(8)
    } else {
        bail!("varint exceeds 62-bit maximum")
    }
}

/// Encodes `v` as an RFC 9000 1/2/4/8-byte prefix varint into `out`.
pub fn encode_varint(v: u64, out: &mut BytesMut) -> Result<usize> {
    if v <= 63 {
        out.put_u8(v as u8);
        Ok(1)
    } else if v <= 16_383 {
        out.put_u16((v as u16) | 0x4000);
        Ok(2)
    } else if v <= 1_073_741_823 {
        out.put_u32((v as u32) | 0x8000_0000);
        Ok(4)
    } else if v <= MAX_VARINT {
        out.put_u64(v | 0xC000_0000_0000_0000);
        Ok(8)
    } else {
        bail!("{v:#x} doesn't fit into 62 bits")
    }
}

/// Decodes an RFC 9000 QUIC varint from a byte slice, returning `(value, consumed_bytes)`.
pub fn decode_varint_slice(buf: &[u8]) -> Result<(u64, usize)> {
    if buf.is_empty() {
        bail!("empty buffer decoding quic varint");
    }
    let first = buf[0];
    let tag = first >> 6;
    let width = 1usize << tag;
    if buf.len() < width {
        bail!(
            "truncated quic varint: need {width} bytes, got {}",
            buf.len()
        );
    }
    let val = match width {
        1 => u64::from(first & 0x3F),
        2 => u64::from(u16::from_be_bytes([first & 0x3F, buf[1]])),
        4 => u64::from(u32::from_be_bytes([first & 0x3F, buf[1], buf[2], buf[3]])),
        8 => u64::from_be_bytes([
            first & 0x3F,
            buf[1],
            buf[2],
            buf[3],
            buf[4],
            buf[5],
            buf[6],
            buf[7],
        ]),
        _ => unreachable!(),
    };
    Ok((val, width))
}

/// Asynchronously reads an RFC 9000 QUIC varint from `reader`.
pub async fn read_varint<R: AsyncRead + Unpin + ?Sized>(reader: &mut R) -> Result<u64> {
    let first = reader.read_u8().await?;
    let width = 1usize << (first >> 6);
    match width {
        1 => Ok(u64::from(first & 0x3F)),
        2 => {
            let b1 = reader.read_u8().await?;
            Ok(u64::from(u16::from_be_bytes([first & 0x3F, b1])))
        }
        4 => {
            let mut rest = [0u8; 3];
            reader.read_exact(&mut rest).await?;
            Ok(u64::from(u32::from_be_bytes([
                first & 0x3F,
                rest[0],
                rest[1],
                rest[2],
            ])))
        }
        8 => {
            let mut rest = [0u8; 7];
            reader.read_exact(&mut rest).await?;
            Ok(u64::from_be_bytes([
                first & 0x3F,
                rest[0],
                rest[1],
                rest[2],
                rest[3],
                rest[4],
                rest[5],
                rest[6],
            ]))
        }
        _ => unreachable!(),
    }
}

/// Asynchronously writes an RFC 9000 QUIC varint to `writer`.
pub async fn write_varint<W: AsyncWrite + Unpin + ?Sized>(writer: &mut W, v: u64) -> Result<()> {
    let mut buf = BytesMut::with_capacity(8);
    encode_varint(v, &mut buf)?;
    writer.write_all(&buf).await?;
    Ok(())
}

/// Writes a Hysteria2 TCP stream request frame:
/// `[varint(0x401), varint(addr_len), addr_bytes, varint(pad_len), padding]`.
pub async fn write_tcp_request<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    target: &TargetAddr,
    padding: &[u8],
) -> Result<()> {
    let addr_str = target.to_string();
    let addr_bytes = addr_str.as_bytes();
    if addr_bytes.is_empty() || addr_bytes.len() > MAX_ADDR_LEN {
        bail!("invalid address length");
    }
    if padding.len() > MAX_PADDING_LEN {
        bail!("invalid padding length");
    }

    let mut frame = BytesMut::with_capacity(16 + addr_bytes.len() + padding.len());
    encode_varint(TCP_REQUEST_ID, &mut frame)?;
    encode_varint(addr_bytes.len() as u64, &mut frame)?;
    frame.put_slice(addr_bytes);
    encode_varint(padding.len() as u64, &mut frame)?;
    frame.put_slice(padding);

    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads the remainder of a Hysteria2 TCP request after the leading `0x401` varint has already been consumed.
pub async fn read_tcp_request_body<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
) -> Result<TargetAddr> {
    let addr_len = read_varint(reader).await? as usize;
    if addr_len == 0 || addr_len > MAX_ADDR_LEN {
        bail!("invalid address length");
    }
    let mut addr_buf = vec![0u8; addr_len];
    reader.read_exact(&mut addr_buf).await?;

    let pad_len = read_varint(reader).await? as usize;
    if pad_len > MAX_PADDING_LEN {
        bail!("invalid padding length");
    }
    if pad_len > 0 {
        let mut discard = vec![0u8; pad_len];
        reader.read_exact(&mut discard).await?;
    }

    let addr_str = std::str::from_utf8(&addr_buf)?;
    TargetAddr::from_host_port_str(addr_str)
}

/// Reads a complete Hysteria2 TCP request (`0x401` + address + padding).
pub async fn read_tcp_request<R: AsyncRead + Unpin + ?Sized>(reader: &mut R) -> Result<TargetAddr> {
    let req_id = read_varint(reader).await?;
    if req_id != TCP_REQUEST_ID {
        bail!("unexpected hysteria2 tcp request id: {req_id:#x}");
    }
    read_tcp_request_body(reader).await
}

/// Writes a Hysteria2 TCP stream response frame:
/// `[status: u8 (0x00=OK, 0x01=Err), varint(msg_len), msg, varint(pad_len), padding]`.
pub async fn write_tcp_response<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    ok: bool,
    msg: &str,
    padding: &[u8],
) -> Result<()> {
    let msg_bytes = msg.as_bytes();
    let mut frame = BytesMut::with_capacity(16 + msg_bytes.len() + padding.len());
    frame.put_u8(if ok { 0x00 } else { 0x01 });
    encode_varint(msg_bytes.len() as u64, &mut frame)?;
    frame.put_slice(msg_bytes);
    encode_varint(padding.len() as u64, &mut frame)?;
    frame.put_slice(padding);

    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a Hysteria2 TCP stream response frame, returning `(is_ok, message)`.
pub async fn read_tcp_response<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
) -> Result<(bool, String)> {
    let status = reader.read_u8().await?;
    let msg_len = read_varint(reader).await? as usize;
    if msg_len > MAX_PADDING_LEN {
        bail!("hysteria2 tcp response message too long: {msg_len}");
    }
    let mut msg_buf = vec![0u8; msg_len];
    if msg_len > 0 {
        reader.read_exact(&mut msg_buf).await?;
    }
    let pad_len = read_varint(reader).await? as usize;
    if pad_len > MAX_PADDING_LEN {
        bail!("invalid padding length");
    }
    if pad_len > 0 {
        let mut discard = vec![0u8; pad_len];
        reader.read_exact(&mut discard).await?;
    }
    let msg = String::from_utf8_lossy(&msg_buf).into_owned();
    Ok((status == 0x00, msg))
}
