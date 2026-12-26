pub mod http;
pub mod inbound;
pub mod outbound;
pub mod tls;

use anyhow::{Result, bail};

pub use inbound::{SimpleObfsInbound, SimpleObfsInboundConfig};
pub use outbound::{SimpleObfsOutbound, SimpleObfsOutboundConfig};

/// SIP003 `simple-obfs` obfuscation mode (`obfs=http` or `obfs=tls`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SimpleObfsMode {
    Http,
    Tls,
}

impl SimpleObfsMode {
    pub fn from_name(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "http" | "simple_obfs_http" | "obfs_http" => Ok(Self::Http),
            "tls" | "simple_obfs_tls" | "obfs_tls" => Ok(Self::Tls),
            other => bail!("unsupported simple-obfs mode '{other}'"),
        }
    }
}
