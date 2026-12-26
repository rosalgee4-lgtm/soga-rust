pub mod http;
pub mod inbound;
pub mod outbound;
pub mod ticket;

use anyhow::{Result, bail};

pub use inbound::{SsrObfsInbound, SsrObfsInboundConfig};
pub use outbound::{SsrObfsOutbound, SsrObfsOutboundConfig};

/// ShadowsocksR transport obfuscation modes (`plain`, `http_simple`, `http_post`,
/// `tls1.2_ticket_auth` / `tls1.2_ticket_fastauth`, `simple_obfs_http`, `simple_obfs_tls`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SsrObfsKind {
    Plain,
    HttpSimple,
    HttpPost,
    Tls12TicketAuth,
    SimpleObfsHttp,
    SimpleObfsTls,
}

impl SsrObfsKind {
    /// Parses an SSR `obfs` identifier, returning `(SsrObfsKind, is_compatible_mode)`.
    pub fn parse_name(name: &str) -> Result<(Self, bool)> {
        let trimmed = name.trim().to_ascii_lowercase();
        let (base, compat) = match trimmed.strip_suffix("_compatible") {
            Some(b) => (b, true),
            None => (trimmed.as_str(), false),
        };

        let kind = match base {
            "" | "plain" | "none" => Self::Plain,
            "http_simple" => Self::HttpSimple,
            "http_post" => Self::HttpPost,
            "tls1.2_ticket_auth" | "tls1.2_ticket_fastauth" => Self::Tls12TicketAuth,
            "simple_obfs_http" => Self::SimpleObfsHttp,
            "simple_obfs_tls" => Self::SimpleObfsTls,
            other => bail!("unsupported SSR obfs '{other}'"),
        };
        Ok((kind, compat))
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::HttpSimple => "http_simple",
            Self::HttpPost => "http_post",
            Self::Tls12TicketAuth => "tls1.2_ticket_auth",
            Self::SimpleObfsHttp => "simple_obfs_http",
            Self::SimpleObfsTls => "simple_obfs_tls",
        }
    }
}
