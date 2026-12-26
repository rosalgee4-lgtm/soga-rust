pub mod inbound;
pub mod outbound;
pub mod stream;

pub use inbound::{H2Inbound, H2InboundConfig, accept_h2_multiplexed};
pub use outbound::{H2Outbound, H2OutboundConfig};
pub use stream::H2Stream;
