pub mod inbound;
pub mod outbound;
pub mod range;

use anyhow::{Result, bail};

pub use inbound::upload::{PacketReorderQueue, XhttpUploadStream};
pub use inbound::{
    MAX_TOTAL_XHTTP_SESSIONS, XhttpInbound, XhttpSessionHub, accept_xhttp_multiplexed,
};
pub use outbound::{XhttpOutbound, XmuxPoolConfig};
pub use range::{
    MetadataPlacement, ParsedXhttpRequestMeta, UplinkDataPlacement, apply_xhttp_downlink_headers,
    apply_xhttp_request_meta, apply_xhttp_uplink_data_to_headers, extract_xhttp_request_meta,
    extract_xhttp_uplink_data, generate_x_padding,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum XhttpMode {
    #[default]
    Auto,
    /// Single full-duplex HTTP stream (`POST` / `PUT`) without `session_id`.
    StreamOne,
    /// Separate downlink `GET` + streaming uplink `POST` paired by `session_id`.
    StreamUp,
    /// Separate downlink `GET` + numbered (`seq = 0, 1, 2...`) short `POST` packets paired by `session_id`.
    PacketUp,
}

impl XhttpMode {
    pub fn from_name(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "stream-one" | "stream_one" => Ok(Self::StreamOne),
            "stream-up" | "stream_up" => Ok(Self::StreamUp),
            "packet-up" | "packet_up" => Ok(Self::PacketUp),
            other => bail!("unknown xhttp mode {other}"),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::StreamOne => "stream-one",
            Self::StreamUp => "stream-up",
            Self::PacketUp => "packet-up",
        }
    }
}
