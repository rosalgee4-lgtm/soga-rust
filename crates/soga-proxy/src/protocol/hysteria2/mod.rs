pub mod brutal;
pub mod http3;
pub mod inbound;
pub mod outbound;
pub mod socket;
pub mod stream;
pub mod udp;
pub mod varint;

pub use brutal::{
    BrutalConfig, BrutalController, MAX_BRUTAL_WINDOW, negotiate_brutal_bps,
    negotiate_inbound_brutal_bps, negotiate_outbound_brutal_bps,
};
pub use http3::{HysteriaAuthResult, MasqueradeConfig};
pub use inbound::{Hysteria2Inbound, Hysteria2InboundConfig, Hysteria2ListenerGuard};
pub use outbound::{Hysteria2Outbound, Hysteria2OutboundConfig};
pub use socket::{
    SALAMANDER_MIN_PSK_LEN, SALAMANDER_SALT_LEN, SalamanderUdpSocket, salamander_deobfuscate,
    salamander_obfuscate,
};
pub use stream::Hysteria2Stream;
pub use udp::{Hysteria2UdpSession, HysteriaUdpPacket, UdpDefragmenter, fragment_udp_packet};
pub use varint::{
    MAX_VARINT, TCP_REQUEST_ID, decode_varint_slice, encode_varint, read_tcp_request,
    read_tcp_response, read_varint, varint_len, write_tcp_request, write_tcp_response,
    write_varint,
};
