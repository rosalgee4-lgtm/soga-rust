pub mod mux_cool;
pub mod uot;

pub use mux_cool::xudp::{XudpDatagram, XudpGlobalRegistry, compute_xudp_global_id};
pub use mux_cool::{
    MUX_OPTION_DATA, MUX_OPTION_ERROR, MUX_SUBSTREAM_WINDOW_BYTES, MuxCoolClient, MuxFrame,
    MuxNetwork, MuxStatus, MuxTcpSubStream, accept_mux_cool,
};
pub use uot::{
    UOT_V1_MAGIC_DOMAIN, UOT_V2_MAGIC_DOMAIN, UotDatagram, UotV2Request, UotVersion,
    accept_uot_stream, connect_uot_v1, connect_uot_v2, detect_uot_destination, serve_uot_stream,
};
