use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use soga_config::DnsStrategy;
use tokio::net::TcpStream;

use crate::transport::tcp::{TcpSocketOptions, outbound::connect_with_options};
use crate::transport::udp::{DirectUdpDatagram, UdpSocketOptions};
use crate::{
    BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, OutboundConnector, TargetAddr, TargetHost,
};

/// Default per-address TCP connect timeout (`10s`).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Happy-Eyeballs primary address family head-start delay (`250ms`, RFC 8305).
pub const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

/// Socket dialer configuration.
#[derive(Clone, Debug)]
pub struct DialerConfig {
    pub tcp_opts: TcpSocketOptions,
    pub udp_opts: UdpSocketOptions,
    pub dns_strategy: DnsStrategy,
    pub connect_timeout: Duration,
    /// When `true`, automatically binds the outbound socket source IP to the local destination IP
    /// on which the inbound client connection arrived (`auto_out_ip`).
    pub auto_out_ip: bool,
}

impl Default for DialerConfig {
    fn default() -> Self {
        Self {
            tcp_opts: TcpSocketOptions::client_default(),
            udp_opts: UdpSocketOptions::client_default(),
            dns_strategy: DnsStrategy::Ipv4First,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            auto_out_ip: false,
        }
    }
}

/// Low-level TCP/UDP socket dialer (, dispatch table) supporting
/// `tfo`, `mptcp` (`IPPROTO_MPTCP = 262`), `DnsStrategy` filtering/ordering, Happy-Eyeballs
/// dual-stack racing, and `auto_out_ip` / explicit source IP binding.
#[derive(Clone, Debug, Default)]
pub struct Dialer {
    config: DialerConfig,
}

impl Dialer {
    pub fn new(config: DialerConfig) -> Self {
        Self { config }
    }

    #[inline]
    pub fn config(&self) -> &DialerConfig {
        &self.config
    }

    /// Resolves `target` and orders/filters candidate `SocketAddr`s according to `DnsStrategy`.
    pub async fn resolve_target(&self, target: &TargetAddr) -> Result<Vec<SocketAddr>> {
        let raw_addrs: Vec<SocketAddr> = match &target.host {
            TargetHost::Ip(ip) => vec![SocketAddr::new(*ip, target.port)],
            TargetHost::Domain(domain) => tokio::net::lookup_host((domain.as_str(), target.port))
                .await
                .with_context(|| format!("DNS lookup failed for {domain}:{}", target.port))?
                .collect(),
        };

        let ordered = apply_dns_strategy(raw_addrs, self.config.dns_strategy);
        if ordered.is_empty() {
            bail!(
                "no usable IP addresses for {} under strategy {:?}",
                target,
                self.config.dns_strategy
            );
        }
        Ok(ordered)
    }

    /// Computes effective TCP options incorporating `auto_out_ip` from `meta.local_addr`.
    fn effective_tcp_opts(&self, meta: Option<&ConnectionMeta>) -> TcpSocketOptions {
        let mut opts = self.config.tcp_opts.clone();
        if opts.bind_ip.is_none()
            && self.config.auto_out_ip
            && let Some(m) = meta
            && let Some(local) = m.local_addr
        {
            let ip = crate::canonical_ip(local.ip());
            if !ip.is_unspecified() && !ip.is_loopback() {
                opts.bind_ip = Some(ip);
            }
        }
        opts
    }

    fn effective_udp_opts(&self, meta: Option<&ConnectionMeta>) -> UdpSocketOptions {
        let mut opts = self.config.udp_opts.clone();
        if opts.bind_ip.is_none()
            && self.config.auto_out_ip
            && let Some(m) = meta
            && let Some(local) = m.local_addr
        {
            let ip = crate::canonical_ip(local.ip());
            if !ip.is_unspecified() && !ip.is_loopback() {
                opts.bind_ip = Some(ip);
            }
        }
        opts
    }

    /// Dials a TCP connection to `target` with Happy-Eyeballs staggered fallback across candidate IPs.
    pub async fn dial_tcp(
        &self,
        target: &TargetAddr,
        meta: Option<&ConnectionMeta>,
    ) -> Result<TcpStream> {
        let candidates = self.resolve_target(target).await?;
        let opts = self.effective_tcp_opts(meta);

        // Fast path for single resolved address.
        if candidates.len() == 1 {
            return self.dial_single_addr(candidates[0], &opts).await;
        }

        // Partition into primary and secondary address families for Happy-Eyeballs staggered racing.
        let primary_is_v6 = candidates[0].is_ipv6();
        let (primary, secondary): (Vec<SocketAddr>, Vec<SocketAddr>) = candidates
            .into_iter()
            .partition(|sa| sa.is_ipv6() == primary_is_v6);

        if secondary.is_empty() {
            return self.dial_sequential(&primary, &opts).await;
        }

        let opts_primary = opts.clone();
        let opts_secondary = opts;

        tokio::pin! {
            let fut_primary = self.dial_sequential(&primary, &opts_primary);
            let fut_secondary = async {
                tokio::time::sleep(HAPPY_EYEBALLS_DELAY).await;
                self.dial_sequential(&secondary, &opts_secondary).await
            };
        }

        let mut primary_done = false;
        let mut secondary_done = false;
        let mut last_err: Option<anyhow::Error> = None;

        loop {
            tokio::select! {
                res = &mut fut_primary, if !primary_done => {
                    match res {
                        Ok(stream) => return Ok(stream),
                        Err(e) => {
                            primary_done = true;
                            last_err = Some(e);
                            if secondary_done {
                                break;
                            }
                        }
                    }
                }
                res = &mut fut_secondary, if !secondary_done => {
                    match res {
                        Ok(stream) => return Ok(stream),
                        Err(e) => {
                            secondary_done = true;
                            if last_err.is_none() {
                                last_err = Some(e);
                            }
                            if primary_done {
                                break;
                            }
                        }
                    }
                }
            }
        }

        Err(last_err.unwrap_or_else(|| anyhow!("all dial candidates failed for {target}")))
    }

    async fn dial_sequential(
        &self,
        addrs: &[SocketAddr],
        opts: &TcpSocketOptions,
    ) -> Result<TcpStream> {
        let mut last_err = None;
        for &addr in addrs {
            match self.dial_single_addr(addr, opts).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("empty address list")))
    }

    async fn dial_single_addr(
        &self,
        addr: SocketAddr,
        opts: &TcpSocketOptions,
    ) -> Result<TcpStream> {
        tokio::time::timeout(self.config.connect_timeout, connect_with_options(addr, opts))
            .await
            .map_err(|_| anyhow!("TCP connect to {addr} timed out after {:?}", self.config.connect_timeout))?
            .with_context(|| format!("TCP connect to {addr} failed"))
    }

    /// Binds a direct outbound UDP datagram socket honoring `auto_out_ip` and explicit `bind_ip`.
    pub fn dial_udp(&self, meta: Option<&ConnectionMeta>) -> Result<BoxDatagram> {
        let opts = self.effective_udp_opts(meta);
        let dgram = DirectUdpDatagram::bind(&opts)
            .context("failed to bind outbound UDP datagram socket")?;
        Ok(Box::new(dgram))
    }

    /// Convenience helper creating a `Dialer` bound to a specific outbound `source_ip`.
    pub fn with_bind_ip(mut self, source_ip: Option<IpAddr>) -> Self {
        self.config.tcp_opts.bind_ip = source_ip;
        self.config.udp_opts.bind_ip = source_ip;
        self
    }
}

/// Filters and orders resolved addresses according to [`DnsStrategy`].
pub fn apply_dns_strategy(addrs: Vec<SocketAddr>, strategy: DnsStrategy) -> Vec<SocketAddr> {
    match strategy {
        DnsStrategy::Ipv4Only => addrs.into_iter().filter(SocketAddr::is_ipv4).collect(),
        DnsStrategy::Ipv6Only => addrs.into_iter().filter(SocketAddr::is_ipv6).collect(),
        DnsStrategy::Ipv4First => {
            let (mut v4, v6): (Vec<_>, Vec<_>) = addrs.into_iter().partition(SocketAddr::is_ipv4);
            v4.extend(v6);
            v4
        }
        DnsStrategy::Ipv6First => {
            let (mut v6, v4): (Vec<_>, Vec<_>) = addrs.into_iter().partition(SocketAddr::is_ipv6);
            v6.extend(v4);
            v6
        }
    }
}

impl OutboundConnector for Dialer {
    fn protocol_name(&self) -> &'static str {
        "dialer"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let stream = self.dial_tcp(target, Some(meta)).await?;
            Ok(Box::new(stream) as BoxStream)
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move { self.dial_udp(Some(meta)) })
    }
}
