use anyhow::Result;
use soga_config::DnsStrategy;

use super::dialer::{Dialer, DialerConfig};
pub use crate::transport::udp::DirectUdpDatagram;
use crate::{BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, OutboundConnector, TargetAddr};

/// Direct internet outbound connector (, dispatch table).
///
/// Connects directly to the requested target address without any proxy encapsulation,
/// honoring `tfo`, `mptcp` (`IPPROTO_MPTCP = 262`), `DnsStrategy`, and `auto_out_ip`.
#[derive(Clone, Debug, Default)]
pub struct DirectOutbound {
    dialer: Dialer,
}

impl DirectOutbound {
    pub fn new(dialer: Dialer) -> Self {
        Self { dialer }
    }

    pub fn from_options(tfo: bool, mptcp: bool, auto_out_ip: bool, dns_strategy: DnsStrategy) -> Self {
        let mut cfg = DialerConfig {
            dns_strategy,
            auto_out_ip,
            ..DialerConfig::default()
        };
        cfg.tcp_opts.tfo = tfo;
        cfg.tcp_opts.mptcp = mptcp;
        Self {
            dialer: Dialer::new(cfg),
        }
    }

    #[inline]
    pub fn dialer(&self) -> &Dialer {
        &self.dialer
    }
}

impl OutboundConnector for DirectOutbound {
    fn protocol_name(&self) -> &'static str {
        "direct"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        self.dialer.connect_stream(target, meta)
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        self.dialer.connect_datagram(meta)
    }
}
