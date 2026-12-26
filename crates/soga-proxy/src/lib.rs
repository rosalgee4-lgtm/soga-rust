pub mod buffer;
pub mod candidates;
pub mod chain;
pub mod deferred;
pub mod drain;
pub mod ip_cache;
pub mod mux;
pub mod outbound;
pub mod prefixed;
pub mod protocol;
pub mod transport;
pub mod user;

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;

use anyhow::{Result, anyhow, bail};
use bytes::{BufMut, Bytes, BytesMut};
use rand::Rng;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

pub use crate::user::{PanelCredential, ProxyUser, UserManager, UserSnapshot};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync + ?Sized> AsyncStream for T {}

pub type BoxStream = Box<dyn AsyncStream>;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TargetHost {
    Ip(IpAddr),
    Domain(String),
}

impl TargetHost {
    pub fn as_domain(&self) -> Option<&str> {
        match self {
            Self::Domain(d) => Some(d.as_str()),
            Self::Ip(_) => None,
        }
    }

    pub fn as_ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(ip) => Some(*ip),
            Self::Domain(_) => None,
        }
    }

    pub fn host_str(&self) -> String {
        match self {
            Self::Ip(ip) => ip.to_string(),
            Self::Domain(d) => d.clone(),
        }
    }
}

impl fmt::Display for TargetHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Domain(d) => write!(f, "{d}"),
        }
    }
}

impl From<IpAddr> for TargetHost {
    fn from(ip: IpAddr) -> Self {
        Self::Ip(canonical_ip(ip))
    }
}

impl From<&str> for TargetHost {
    fn from(s: &str) -> Self {
        let trimmed = s.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = IpAddr::from_str(trimmed) {
            Self::Ip(canonical_ip(ip))
        } else {
            Self::Domain(trimmed.to_ascii_lowercase())
        }
    }
}

pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TargetAddr {
    pub host: TargetHost,
    pub port: u16,
}

impl TargetAddr {
    pub fn new(host: impl Into<TargetHost>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    pub fn from_host_port_str(s: &str) -> Result<Self> {
        if let Ok(sa) = SocketAddr::from_str(s) {
            return Ok(Self::from(sa));
        }
        let (h, p_str) = s
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("invalid host:port '{s}'"))?;
        let port: u16 = p_str
            .parse()
            .map_err(|_| anyhow!("invalid port in '{s}'"))?;
        if h.is_empty() {
            bail!("empty host in '{s}'");
        }
        Ok(Self::new(h, port))
    }

    /// Encode SOCKS5 / Trojan / Shadowsocks address (`ATYP [1=IPv4, 3=Domain, 4=IPv6] || ADDR || PORT_BE`).
    pub fn encode_socks5(&self, out: &mut BytesMut) -> Result<()> {
        match &self.host {
            TargetHost::Ip(IpAddr::V4(v4)) => {
                out.put_u8(0x01);
                out.put_slice(&v4.octets());
            }
            TargetHost::Domain(domain) => {
                let bytes = domain.as_bytes();
                if bytes.len() > 255 {
                    bail!("SOCKS5 domain too long: {}", bytes.len());
                }
                out.put_u8(0x03);
                out.put_u8(bytes.len() as u8);
                out.put_slice(bytes);
            }
            TargetHost::Ip(IpAddr::V6(v6)) => {
                out.put_u8(0x04);
                out.put_slice(&v6.octets());
            }
        }
        out.put_u16(self.port);
        Ok(())
    }

    /// Decode SOCKS5 / Trojan / Shadowsocks address from a byte slice; returns `(TargetAddr, consumed_len)`.
    pub fn decode_socks5_slice(buf: &[u8]) -> Result<(Self, usize)> {
        if buf.is_empty() {
            bail!("empty SOCKS5 address buffer");
        }
        let atyp = buf[0];
        match atyp {
            0x01 => {
                if buf.len() < 7 {
                    bail!("truncated socks5 address");
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((Self::new(IpAddr::V4(ip), port), 7))
            }
            0x03 => {
                if buf.len() < 2 {
                    bail!("truncated SOCKS5 domain length");
                }
                let dlen = buf[1] as usize;
                if buf.len() < 2 + dlen + 2 {
                    bail!("truncated socks5 address");
                }
                let domain = std::str::from_utf8(&buf[2..2 + dlen])
                    .map_err(|_| anyhow!("invalid UTF-8 in SOCKS5 domain"))?;
                let port = u16::from_be_bytes([buf[2 + dlen], buf[2 + dlen + 1]]);
                Ok((Self::new(domain, port), 4 + dlen))
            }
            0x04 => {
                if buf.len() < 19 {
                    bail!("truncated socks5 address");
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[1..17]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((Self::new(IpAddr::V6(ip), port), 19))
            }
            other => bail!("unknown socks5 address type {other}"),
        }
    }

    pub async fn read_socks5<R: AsyncRead + Unpin + ?Sized>(reader: &mut R) -> io::Result<Self> {
        let atyp = reader.read_u8().await?;
        let host = match atyp {
            0x01 => {
                let mut b = [0u8; 4];
                reader.read_exact(&mut b).await?;
                TargetHost::Ip(IpAddr::V4(Ipv4Addr::from(b)))
            }
            0x03 => {
                let len = reader.read_u8().await? as usize;
                let mut b = vec![0u8; len];
                reader.read_exact(&mut b).await?;
                let s = String::from_utf8(b)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                TargetHost::from(s.as_str())
            }
            0x04 => {
                let mut b = [0u8; 16];
                reader.read_exact(&mut b).await?;
                TargetHost::Ip(canonical_ip(IpAddr::V6(Ipv6Addr::from(b))))
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown socks5 address type {other}"),
                ));
            }
        };
        let port = reader.read_u16().await?;
        Ok(Self { host, port })
    }

    /// Encode VMess / VLESS address (`PORT_BE || ATYP [1=IPv4, 2=Domain, 3=IPv6] || ADDR`).
    pub fn encode_v2ray(&self, out: &mut BytesMut) -> Result<()> {
        out.put_u16(self.port);
        match &self.host {
            TargetHost::Ip(IpAddr::V4(v4)) => {
                out.put_u8(0x01);
                out.put_slice(&v4.octets());
            }
            TargetHost::Domain(domain) => {
                let bytes = domain.as_bytes();
                if bytes.len() > 255 {
                    bail!("V2Ray domain too long: {}", bytes.len());
                }
                out.put_u8(0x02);
                out.put_u8(bytes.len() as u8);
                out.put_slice(bytes);
            }
            TargetHost::Ip(IpAddr::V6(v6)) => {
                out.put_u8(0x03);
                out.put_slice(&v6.octets());
            }
        }
        Ok(())
    }

    pub fn decode_v2ray_slice(buf: &[u8]) -> Result<(Self, usize)> {
        if buf.len() < 3 {
            bail!("truncated V2Ray address header");
        }
        let port = u16::from_be_bytes([buf[0], buf[1]]);
        let atyp = buf[2];
        match atyp {
            0x01 => {
                if buf.len() < 7 {
                    bail!("truncated V2Ray IPv4 address");
                }
                let ip = Ipv4Addr::new(buf[3], buf[4], buf[5], buf[6]);
                Ok((Self::new(IpAddr::V4(ip), port), 7))
            }
            0x02 => {
                if buf.len() < 4 {
                    bail!("truncated V2Ray domain length");
                }
                let dlen = buf[3] as usize;
                if buf.len() < 4 + dlen {
                    bail!("truncated V2Ray domain");
                }
                let domain = std::str::from_utf8(&buf[4..4 + dlen])
                    .map_err(|_| anyhow!("invalid UTF-8 in V2Ray domain"))?;
                Ok((Self::new(domain, port), 4 + dlen))
            }
            0x03 => {
                if buf.len() < 19 {
                    bail!("truncated V2Ray IPv6 address");
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[3..19]);
                Ok((Self::new(IpAddr::V6(Ipv6Addr::from(octets)), port), 19))
            }
            other => bail!("unsupported V2Ray ATYP 0x{other:02x}"),
        }
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            TargetHost::Ip(IpAddr::V6(v6)) => write!(f, "[{v6}]:{}", self.port),
            other => write!(f, "{other}:{}", self.port),
        }
    }
}

impl From<SocketAddr> for TargetAddr {
    fn from(sa: SocketAddr) -> Self {
        Self {
            host: TargetHost::Ip(canonical_ip(sa.ip())),
            port: sa.port(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    #[default]
    Tcp,
    Udp,
    Ws,
    H2,
    Http,
    Grpc,
    Xhttp,
    Quic,
}

impl TransportKind {
    pub fn from_name(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "tcp" | "raw" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "ws" | "websocket" => Ok(Self::Ws),
            "h2" | "http2" => Ok(Self::H2),
            "http" | "httpupgrade" => Ok(Self::Http),
            "grpc" | "gun" => Ok(Self::Grpc),
            "xhttp" | "splithttp" => Ok(Self::Xhttp),
            "quic" => Ok(Self::Quic),
            other => bail!("unknown stream type: <{other}>"),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Ws => "ws",
            Self::H2 => "h2",
            Self::Http => "http",
            Self::Grpc => "grpc",
            Self::Xhttp => "xhttp",
            Self::Quic => "quic",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsMode {
    #[default]
    None,
    Tls,
    Reality,
}

impl TlsMode {
    pub fn from_name(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "tls" | "ssl" | "xtls" | "1" | "true" => Self::Tls,
            "reality" | "2" => Self::Reality,
            _ => Self::None,
        }
    }
}

/// XHTTP / XMUX flexible integer-or-range parameter (e.g. `100` or `"100-1000"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeParam {
    pub min: u64,
    pub max: u64,
}

impl RangeParam {
    pub const fn fixed(v: u64) -> Self {
        Self { min: v, max: v }
    }

    pub const fn range(min: u64, max: u64) -> Self {
        if min <= max {
            Self { min, max }
        } else {
            Self { min: max, max: min }
        }
    }

    pub fn sample(&self) -> u64 {
        if self.min >= self.max {
            self.min
        } else {
            rand::thread_rng().gen_range(self.min..=self.max)
        }
    }

    pub fn parse_str(s: &str) -> Result<Self> {
        let s = s.trim();
        if s.is_empty() {
            return Ok(Self::fixed(0));
        }
        if let Some((a, b)) = s.split_once('-') {
            let min: u64 = a.trim().parse()?;
            let max: u64 = b.trim().parse()?;
            Ok(Self::range(min, max))
        } else {
            let v: u64 = s.parse()?;
            Ok(Self::fixed(v))
        }
    }
}

impl Serialize for RangeParam {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        if self.min == self.max {
            serializer.serialize_u64(self.min)
        } else {
            serializer.serialize_str(&format!("{}-{}", self.min, self.max))
        }
    }
}

impl<'de> Deserialize<'de> for RangeParam {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Int(u64),
            Str(String),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Int(v) => Ok(Self::fixed(v)),
            Repr::Str(s) => Self::parse_str(&s).map_err(serde::de::Error::custom),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XhttpExtra {
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub x_padding_bytes: Option<RangeParam>,
    #[serde(default, alias = "noSSEHeader")]
    pub no_sse_header: bool,
    #[serde(default)]
    pub sc_max_each_post_bytes: Option<RangeParam>,
    #[serde(default)]
    pub sc_max_buffered_posts: Option<i64>,
    #[serde(default)]
    pub sc_stream_up_server_secs: Option<RangeParam>,
    #[serde(default)]
    pub x_padding_obfs_mode: bool,
    #[serde(default)]
    pub x_padding_key: String,
    #[serde(default)]
    pub x_padding_header: String,
    #[serde(default)]
    pub x_padding_placement: String,
    #[serde(default)]
    pub x_padding_method: String,
    #[serde(default, alias = "uplinkHTTPMethod")]
    pub uplink_http_method: String,
    #[serde(default, alias = "sessionIDPlacement", alias = "sessionIdPlacement")]
    pub session_placement: String,
    #[serde(default, alias = "sessionIDKey", alias = "sessionIdKey")]
    pub session_key: String,
    #[serde(default)]
    pub seq_placement: String,
    #[serde(default)]
    pub seq_key: String,
    #[serde(default)]
    pub uplink_data_placement: String,
    #[serde(default)]
    pub uplink_data_key: String,
    #[serde(default)]
    pub uplink_chunk_size: Option<RangeParam>,
    #[serde(default)]
    pub server_max_header_bytes: Option<i32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct XhttpConfig {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub extra: XhttpExtra,
    #[serde(default)]
    pub accept_proxy_headers: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealityConfig {
    pub dest: String,
    pub server_names: Vec<String>,
    pub private_key: String,
    pub public_key: String,
    pub short_ids: Vec<String>,
    pub spider_x: String,
    pub fingerprint: String,
}

#[derive(Clone, Debug)]
pub struct ConnectionMeta {
    pub peer_addr: SocketAddr,
    pub real_peer_addr: SocketAddr,
    pub local_addr: Option<SocketAddr>,
    pub sni: Option<String>,
    pub alpn: Option<String>,
    /// Obfuscation Host/SNI extracted by `simple-obfs` / `ssr_obfs` for single-port multi-user identification.
    pub obfs_host: Option<String>,
    /// 32-bit SSR `client_id` extracted by `auth_aes128_*` / `auth_chain_*` when `ssr_cid_limit = true`.
    pub ssr_client_id: Option<u32>,
    pub user_id: Option<u32>,
    pub target: Option<TargetAddr>,
    pub sniffed_host: Option<String>,
    pub network: &'static str,
    pub is_fallback: bool,
    /// When `true`, `soga-core` skips panel user traffic accounting for this connection/datagram (`*(meta + 168) = 1`).
    pub skip_traffic_accounting: bool,
    /// True if underlying TLS stream supports raw TCP Vision splice (`DirectTlsStream` / `RealityStream`).
    pub supports_vision_direct: bool,
    /// Direct raw-TCP splice controller handle populated by outer `TlsInbound` / `RealityInbound`
    /// and cleared by intermediate framing layers (`WS`, `H2`, `gRPC`, `HTTP`, `XHTTP`, `Tunnel`).
    pub vision_direct_control: Option<std::sync::Arc<crate::transport::tls::VisionDirectControl>>,
}

impl ConnectionMeta {
    pub fn new(peer_addr: SocketAddr, network: &'static str) -> Self {
        Self {
            peer_addr,
            real_peer_addr: peer_addr,
            local_addr: None,
            sni: None,
            alpn: None,
            obfs_host: None,
            ssr_client_id: None,
            user_id: None,
            target: None,
            sniffed_host: None,
            network,
            is_fallback: false,
            skip_traffic_accounting: false,
            supports_vision_direct: false,
            vision_direct_control: None,
        }
    }

    #[inline]
    pub fn set_vision_direct(
        &mut self,
        ctrl: std::sync::Arc<crate::transport::tls::VisionDirectControl>,
    ) {
        self.supports_vision_direct = true;
        self.vision_direct_control = Some(ctrl);
    }

    #[inline]
    pub fn clear_vision_direct(&mut self) {
        self.supports_vision_direct = false;
        self.vision_direct_control = None;
    }

    pub fn effective_client_ip(&self) -> IpAddr {
        canonical_ip(self.real_peer_addr.ip())
    }
}

pub trait AsyncDatagram: Send + Sync {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a TargetAddr) -> BoxFuture<'a, io::Result<usize>>;
    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>>;
}

pub type BoxDatagram = Box<dyn AsyncDatagram>;

pub enum InboundOutcome {
    Stream {
        stream: BoxStream,
        meta: ConnectionMeta,
    },
    Datagram {
        datagram: BoxDatagram,
        meta: ConnectionMeta,
    },
    MultiplexedSessions {
        sessions: tokio::sync::mpsc::Receiver<InboundOutcome>,
    },
    Fallback {
        stream: BoxStream,
        meta: ConnectionMeta,
        fallback_target: TargetAddr,
    },
    Drained,
}

pub enum InboundUpgrade {
    Single(BoxStream, ConnectionMeta),
    Multiplexed(tokio::sync::mpsc::Receiver<(BoxStream, ConnectionMeta)>),
}

pub trait InboundTransportLayer: Send + Sync {
    fn name(&self) -> &'static str;
    fn upgrade<'a>(
        &'a self,
        stream: BoxStream,
        meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<(BoxStream, ConnectionMeta)>>;
    fn upgrade_outcome<'a>(
        &'a self,
        stream: BoxStream,
        meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundUpgrade>> {
        Box::pin(async move {
            let (s, m) = self.upgrade(stream, meta).await?;
            Ok(InboundUpgrade::Single(s, m))
        })
    }
}

pub trait InboundProtocolHandler: Send + Sync {
    fn protocol_name(&self) -> &'static str;
    fn handle_stream<'a>(
        &'a self,
        stream: BoxStream,
        meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundOutcome>>;
    fn accept_tunnel_datagram<'a>(
        &'a self,
        _datagram: BoxDatagram,
        _meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundOutcome>> {
        Box::pin(async { bail!("tunnel udp is not supported by this protocol") })
    }
    fn update_users(&self, users: &[ProxyUser]);
}

pub trait OutboundConnector: Send + Sync {
    fn protocol_name(&self) -> &'static str;
    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>>;
    fn connect_stream_with_vision<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<
        'a,
        Result<(
            BoxStream,
            Option<std::sync::Arc<crate::transport::tls::VisionDirectControl>>,
        )>,
    > {
        Box::pin(async move {
            let s = self.connect_stream(target, meta).await?;
            Ok((s, None))
        })
    }
    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xhttp_extra_session_id_and_acronym_aliases() {
        let parsed: XhttpExtra = serde_json::from_str(
            r#"{
                "noSSEHeader": true,
                "uplinkHTTPMethod": "PUT",
                "sessionIDPlacement": "header",
                "sessionIDKey": "X-Session-ID",
                "xPaddingBytes": "100-500"
            }"#,
        )
        .expect("deserialize uppercase ID aliases");
        assert!(parsed.no_sse_header);
        assert_eq!(parsed.uplink_http_method, "PUT");
        assert_eq!(parsed.session_placement, "header");
        assert_eq!(parsed.session_key, "X-Session-ID");
        assert_eq!(parsed.x_padding_bytes, Some(RangeParam::range(100, 500)));

        let parsed_camel: XhttpExtra = serde_json::from_str(
            r#"{
                "sessionIdPlacement": "cookie",
                "sessionIdKey": "sid"
            }"#,
        )
        .expect("deserialize mixed-case Id aliases");
        assert_eq!(parsed_camel.session_placement, "cookie");
        assert_eq!(parsed_camel.session_key, "sid");
    }
}
