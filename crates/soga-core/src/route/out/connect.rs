use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bytes::{BufMut, Bytes, BytesMut};
use parking_lot::Mutex;
use rand::seq::SliceRandom;
use smallvec::SmallVec;
use soga_config::{Conf, DnsStrategy, mbps_to_bytes_per_sec};
use soga_crypto::aead::evp_bytes_to_key_md5;
use soga_proxy::chain::{OutboundChain, OutboundTransportLayer};
use soga_proxy::mux::{UOT_V2_MAGIC_DOMAIN, connect_uot_v2};
use soga_proxy::outbound::dialer::{HAPPY_EYEBALLS_DELAY, apply_dns_strategy};
use soga_proxy::outbound::{
    Dialer, DialerConfig, DirectOutbound, FixedOutbound, RedirectOutbound, RedirectRule,
};
use soga_proxy::protocol::anytls::{AnyTlsOutbound, AnyTlsOutboundConfig};
use soga_proxy::protocol::http::{HttpConnectConfig, HttpConnectOutbound};
use soga_proxy::protocol::hysteria2::{Hysteria2Outbound, Hysteria2OutboundConfig};
use soga_proxy::protocol::mieru::secret::round_two_minute_slot;
use soga_proxy::protocol::mieru::tunnel::{MieruPacketDatagram, client_handshake_mieru_session};
use soga_proxy::protocol::mieru::udp::MieruClientUdpUnderlay;
use soga_proxy::protocol::mieru::{
    MieruOutbound, MieruOutboundConfig, MieruTransport, derive_master_secret,
    derive_time_bucket_cipher, parse_port_ranges,
};
use soga_proxy::protocol::shadowsocks::{
    ShadowsocksMethod, ShadowsocksOutbound, ShadowsocksOutboundConfig,
};
use soga_proxy::protocol::socks::addr::{encode_addr, encoded_addr_len, read_addr};
use soga_proxy::protocol::socks::{
    AUTH_NONE, AUTH_USER_PASS, CMD_CONNECT, CMD_UDP_ASSOCIATE, REP_SUCCEEDED, SOCKS5_VERSION,
    Socks5Outbound, Socks5OutboundConfig, Socks5OutboundDatagram, USERPASS_VERSION,
};
use soga_proxy::protocol::ssr::{
    SsrCipher, SsrOutbound, SsrOutboundConfig, SsrProtocol, parse_ssr_protocol_param,
};
use soga_proxy::protocol::trojan::{TrojanOutbound, TrojanOutboundConfig};
use soga_proxy::protocol::vless::{
    VlessClientEncryptionConfig, VlessOutbound, VlessOutboundConfig,
};
use soga_proxy::protocol::vmess::{VmessOutbound, VmessOutboundConfig, VmessSecurity};
use soga_proxy::transport::grpc::{GrpcOutbound, GrpcOutboundConfig};
use soga_proxy::transport::h2::{H2Outbound, H2OutboundConfig};
use soga_proxy::transport::http::{HttpOutbound, HttpOutboundConfig};
use soga_proxy::transport::proxy_protocol::{
    ProxyProtocolVersion, encode_proxy_protocol_v1, encode_proxy_protocol_v2,
};
use soga_proxy::transport::reality::{RealityOutbound, RealityOutboundConfig};
use soga_proxy::transport::simple_obfs::{
    SimpleObfsMode, SimpleObfsOutbound, SimpleObfsOutboundConfig,
};
use soga_proxy::transport::ssr_obfs::{SsrObfsKind, SsrObfsOutbound, SsrObfsOutboundConfig};
use soga_proxy::transport::tls::{TlsOutbound, TlsOutboundConfig};
use soga_proxy::transport::ws::{WsOutbound, WsOutboundConfig};
use soga_proxy::transport::xhttp::{XhttpOutbound, XmuxPoolConfig};
use soga_proxy::{
    AsyncDatagram, BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, OutboundConnector,
    PanelCredential, RealityConfig, TargetAddr, TargetHost, TransportKind, XhttpConfig,
    canonical_ip,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tracing::warn;

use super::config::{OutboundKind, RawOut};
use crate::dns::DnsResolver;

async fn resolve_domain_socket_addrs(
    dns: Option<&DnsResolver>,
    domain: &str,
    port: u16,
    strategy: DnsStrategy,
    client_ip: Option<IpAddr>,
) -> io::Result<Vec<SocketAddr>> {
    let raw_addrs: Vec<SocketAddr> = if let Some(resolver) = dns {
        resolver
            .resolve_with_context(domain, Some(strategy), client_ip, None)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::AddrNotAvailable, e.to_string()))?
            .into_iter()
            .map(|ip| SocketAddr::new(canonical_ip(ip), port))
            .collect()
    } else {
        tokio::net::lookup_host((domain, port))
            .await?
            .map(|sa| SocketAddr::new(canonical_ip(sa.ip()), sa.port()))
            .collect()
    };

    let ordered = apply_dns_strategy(raw_addrs, strategy);
    if ordered.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no resolved address matching {strategy:?} for {domain}:{port}"),
        ));
    }
    Ok(ordered)
}

/// Single-family (`AF_INET` or `AF_INET6`) outbound UDP adapter resolving domain targets
/// through [`DnsResolver`] (`dns.yml`) before falling back to OS `lookup_host`.
struct SingleFamilyDnsDatagram {
    inner: BoxDatagram,
    dns_strategy: DnsStrategy,
    dns: Option<Arc<DnsResolver>>,
    client_ip: Option<IpAddr>,
}

impl AsyncDatagram for SingleFamilyDnsDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            match &target.host {
                TargetHost::Ip(ip) => {
                    let canon = TargetAddr::new(canonical_ip(*ip), target.port);
                    self.inner.send_to(payload, &canon).await
                }
                TargetHost::Domain(host) => {
                    let addrs = resolve_domain_socket_addrs(
                        self.dns.as_deref(),
                        host.as_str(),
                        target.port,
                        self.dns_strategy,
                        self.client_ip,
                    )
                    .await?;
                    let chosen = TargetAddr::from(addrs[0]);
                    self.inner.send_to(payload, &chosen).await
                }
            }
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        self.inner.recv_from()
    }
}

/// Dual-family (`AF_INET` + `AF_INET6`) outbound UDP adapter dispatching `send_to` by target
/// address family (resolving hostnames via [`DnsResolver`] per `dns_strategy`) and multiplexing
/// `recv_from` across both sockets so IPv4 and IPv6 UDP targets work concurrently inside a single
/// UDP association.
struct DualFamilyDatagram {
    v4: BoxDatagram,
    v6: BoxDatagram,
    dns_strategy: DnsStrategy,
    dns: Option<Arc<DnsResolver>>,
    client_ip: Option<IpAddr>,
}

impl DualFamilyDatagram {
    fn new(
        v4: BoxDatagram,
        v6: BoxDatagram,
        dns_strategy: DnsStrategy,
        dns: Option<Arc<DnsResolver>>,
        client_ip: Option<IpAddr>,
    ) -> Self {
        Self {
            v4,
            v6,
            dns_strategy,
            dns,
            client_ip,
        }
    }
}

impl AsyncDatagram for DualFamilyDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            match &target.host {
                TargetHost::Ip(ip) => match canonical_ip(*ip) {
                    IpAddr::V4(v4) => {
                        self.v4
                            .send_to(payload, &TargetAddr::new(IpAddr::V4(v4), target.port))
                            .await
                    }
                    IpAddr::V6(v6) => {
                        self.v6
                            .send_to(payload, &TargetAddr::new(IpAddr::V6(v6), target.port))
                            .await
                    }
                },
                TargetHost::Domain(host) => {
                    let addrs = resolve_domain_socket_addrs(
                        self.dns.as_deref(),
                        host.as_str(),
                        target.port,
                        self.dns_strategy,
                        self.client_ip,
                    )
                    .await?;
                    let chosen = addrs[0];
                    let resolved_target = TargetAddr::from(chosen);
                    match chosen {
                        SocketAddr::V4(_) => self.v4.send_to(payload, &resolved_target).await,
                        SocketAddr::V6(_) => self.v6.send_to(payload, &resolved_target).await,
                    }
                }
            }
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            tokio::select! {
                r4 = self.v4.recv_from() => r4,
                r6 = self.v6.recv_from() => r6,
            }
        })
    }
}

/// Source-IP binding & [`DnsResolver`]-backed dialer ( `..` + + + +).
#[derive(Clone, Debug)]
struct DualSourceDialer {
    configured_ips: Vec<IpAddr>,
    dns_strategy: DnsStrategy,
    auto_out_ip: bool,
    tfo: bool,
    mptcp: bool,
    dns: Option<Arc<DnsResolver>>,
}

impl DualSourceDialer {
    fn from_raw_and_conf(
        raw: &RawOut,
        conf: &Conf,
        dns: Option<Arc<DnsResolver>>,
    ) -> Result<Self> {
        let listen_cfg = raw.resolve_listen_config()?;
        Ok(Self {
            configured_ips: listen_cfg.configured_ips,
            dns_strategy: listen_cfg.dns_strategy,
            auto_out_ip: conf.listen.auto_out_ip,
            tfo: conf.listen.tfo,
            mptcp: conf.listen.mptcp,
            dns,
        })
    }

    fn from_global_conf(conf: &Conf, dns: Option<Arc<DnsResolver>>) -> Self {
        Self {
            configured_ips: Vec::new(),
            dns_strategy: conf.dns.dns_strategy,
            auto_out_ip: conf.listen.auto_out_ip,
            tfo: conf.listen.tfo,
            mptcp: conf.listen.mptcp,
            dns,
        }
    }

    #[inline]
    fn dns_strategy(&self) -> DnsStrategy {
        self.dns_strategy
    }

    /// Computes effective bindable source IPs for a connection ( lines 165526–165634):
    /// 1. Uses `configured_ips` if non-empty; else if `auto_out_ip` is enabled, uses canonicalized `meta.local_addr.ip()`.
    /// 2. Strips unspecified (`0.0.0.0`, `::`) and loopback (`127.0.0.0/8`, `::1`) addresses (`..`).
    fn effective_listen_ips(&self, meta: Option<&ConnectionMeta>) -> SmallVec<[IpAddr; 2]> {
        let mut out = SmallVec::new();
        if !self.configured_ips.is_empty() {
            for &ip in &self.configured_ips {
                let c = canonical_ip(ip);
                if !c.is_unspecified() && !c.is_loopback() {
                    out.push(c);
                }
            }
        } else if self.auto_out_ip
            && let Some(m) = meta
            && let Some(local) = m.local_addr
        {
            let c = canonical_ip(local.ip());
            if !c.is_unspecified() && !c.is_loopback() {
                out.push(c);
            }
        }
        out
    }

    fn effective_strategy_for_listen_ips(&self, listen_ips: &[IpAddr]) -> DnsStrategy {
        if !listen_ips.is_empty() {
            let has_v4 = listen_ips.iter().any(IpAddr::is_ipv4);
            let has_v6 = listen_ips.iter().any(IpAddr::is_ipv6);
            return match (has_v4, has_v6) {
                (true, false) => DnsStrategy::Ipv4Only,
                (false, true) => DnsStrategy::Ipv6Only,
                _ => {
                    if listen_ips[0].is_ipv6() {
                        DnsStrategy::Ipv6First
                    } else {
                        DnsStrategy::Ipv4First
                    }
                }
            };
        }
        self.dns_strategy
    }

    #[inline]
    fn pick_bind_ip_for_family(listen_ips: &[IpAddr], is_ipv6: bool) -> Option<IpAddr> {
        listen_ips.iter().copied().find(|ip| ip.is_ipv6() == is_ipv6)
    }

    fn make_single_dialer_with_tfo(
        &self,
        bind_ip: Option<IpAddr>,
        strategy: DnsStrategy,
        tfo: bool,
    ) -> Dialer {
        let mut cfg = DialerConfig {
            dns_strategy: strategy,
            auto_out_ip: false,
            ..DialerConfig::default()
        };
        cfg.tcp_opts.tfo = tfo;
        cfg.tcp_opts.mptcp = self.mptcp;
        cfg.tcp_opts.bind_ip = bind_ip;
        cfg.udp_opts.bind_ip = bind_ip;
        Dialer::new(cfg)
    }

    fn make_single_dialer(&self, bind_ip: Option<IpAddr>, strategy: DnsStrategy) -> Dialer {
        self.make_single_dialer_with_tfo(bind_ip, strategy, self.tfo)
    }

    async fn resolve_target_for_meta(
        &self,
        target: &TargetAddr,
        meta: Option<&ConnectionMeta>,
    ) -> Result<(Vec<SocketAddr>, SmallVec<[IpAddr; 2]>)> {
        let listen_ips = self.effective_listen_ips(meta);
        let strategy = self.effective_strategy_for_listen_ips(&listen_ips);
        let client_ip = meta.map(|m| canonical_ip(m.real_peer_addr.ip()));

        let candidates: Vec<SocketAddr> = match &target.host {
            TargetHost::Ip(ip) => {
                let canon = canonical_ip(*ip);
                apply_dns_strategy(vec![SocketAddr::new(canon, target.port)], strategy)
            }
            TargetHost::Domain(domain) => {
                resolve_domain_socket_addrs(
                    self.dns.as_deref(),
                    domain.as_str(),
                    target.port,
                    strategy,
                    client_ip,
                )
                .await
                .with_context(|| format!("DNS lookup failed for {domain}:{}", target.port))?
            }
        };

        if candidates.is_empty() {
            bail!(
                "no usable IP addresses for {} under strategy {:?}",
                target,
                strategy
            );
        }
        Ok((candidates, listen_ips))
    }

    async fn dial_single_candidate(
        &self,
        addr: SocketAddr,
        listen_ips: &[IpAddr],
    ) -> Result<TcpStream> {
        let bind_ip = Self::pick_bind_ip_for_family(listen_ips, addr.is_ipv6());
        let strategy = if addr.is_ipv6() {
            DnsStrategy::Ipv6Only
        } else {
            DnsStrategy::Ipv4Only
        };
        let dialer = self.make_single_dialer(bind_ip, strategy);
        dialer.dial_tcp(&TargetAddr::from(addr), None).await
    }

    async fn dial_probe_candidate_no_tfo(
        &self,
        addr: SocketAddr,
        listen_ips: &[IpAddr],
    ) -> Result<TcpStream> {
        let bind_ip = Self::pick_bind_ip_for_family(listen_ips, addr.is_ipv6());
        let strategy = if addr.is_ipv6() {
            DnsStrategy::Ipv6Only
        } else {
            DnsStrategy::Ipv4Only
        };
        let dialer = self.make_single_dialer_with_tfo(bind_ip, strategy, false);
        dialer.dial_tcp(&TargetAddr::from(addr), None).await
    }

    async fn dial_sequential(
        &self,
        addrs: &[SocketAddr],
        listen_ips: &[IpAddr],
    ) -> Result<TcpStream> {
        let mut last_err = None;
        for &addr in addrs {
            match self.dial_single_candidate(addr, listen_ips).await {
                Ok(s) => return Ok(s),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("empty dial address list")))
    }

    /// Binds a local `tokio::net::UdpSocket` matching `remote`'s IP family and configured `listen*` / `auto_out_ip`
    /// ( + /, used by Mieru UDP and SOCKS5 UDP ASSOCIATE).
    async fn bind_udp_socket_for_remote(
        &self,
        remote: SocketAddr,
        meta: Option<&ConnectionMeta>,
    ) -> Result<UdpSocket> {
        let listen_ips = self.effective_listen_ips(meta);
        let bind_ip = Self::pick_bind_ip_for_family(&listen_ips, remote.is_ipv6()).unwrap_or_else(
            || {
                if remote.is_ipv6() {
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                } else {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                }
            },
        );
        UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .await
            .with_context(|| format!("failed to bind outbound UDP socket on {bind_ip}"))
    }
}

impl OutboundConnector for DualSourceDialer {
    fn protocol_name(&self) -> &'static str {
        "dialer"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let (candidates, listen_ips) = self.resolve_target_for_meta(target, Some(meta)).await?;
            if candidates.len() == 1 {
                let s = self
                    .dial_single_candidate(candidates[0], &listen_ips)
                    .await?;
                return Ok(Box::new(s) as BoxStream);
            }

            let primary_is_v6 = candidates[0].is_ipv6();
            let (primary, secondary): (Vec<SocketAddr>, Vec<SocketAddr>) = candidates
                .into_iter()
                .partition(|sa| sa.is_ipv6() == primary_is_v6);

            if secondary.is_empty() {
                let s = self.dial_sequential(&primary, &listen_ips).await?;
                return Ok(Box::new(s) as BoxStream);
            }

            tokio::pin! {
                let fut_primary = self.dial_sequential(&primary, &listen_ips);
                let fut_secondary = async {
                    tokio::time::sleep(HAPPY_EYEBALLS_DELAY).await;
                    self.dial_sequential(&secondary, &listen_ips).await
                };
            }

            let mut primary_done = false;
            let mut secondary_done = false;
            let mut last_err: Option<anyhow::Error> = None;

            loop {
                tokio::select! {
                    res = &mut fut_primary, if !primary_done => {
                        match res {
                            Ok(stream) => return Ok(Box::new(stream) as BoxStream),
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
                            Ok(stream) => return Ok(Box::new(stream) as BoxStream),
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
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            let listen_ips = self.effective_listen_ips(Some(meta));
            let strategy = self.effective_strategy_for_listen_ips(&listen_ips);
            let client_ip = Some(canonical_ip(meta.real_peer_addr.ip()));

            let v4_bind = Self::pick_bind_ip_for_family(&listen_ips, false);
            let v6_bind = Self::pick_bind_ip_for_family(&listen_ips, true);

            match (v4_bind, v6_bind) {
                (Some(ip4), Some(ip6)) => {
                    let s4 = self.make_single_dialer(Some(ip4), strategy).dial_udp(None)?;
                    let s6 = self.make_single_dialer(Some(ip6), strategy).dial_udp(None)?;
                    Ok(Box::new(DualFamilyDatagram::new(
                        s4,
                        s6,
                        strategy,
                        self.dns.clone(),
                        client_ip,
                    )) as BoxDatagram)
                }
                (Some(ip4), None) => {
                    let s4 = self
                        .make_single_dialer(Some(ip4), DnsStrategy::Ipv4Only)
                        .dial_udp(None)?;
                    Ok(Box::new(SingleFamilyDnsDatagram {
                        inner: s4,
                        dns_strategy: DnsStrategy::Ipv4Only,
                        dns: self.dns.clone(),
                        client_ip,
                    }) as BoxDatagram)
                }
                (None, Some(ip6)) => {
                    let s6 = self
                        .make_single_dialer(Some(ip6), DnsStrategy::Ipv6Only)
                        .dial_udp(None)?;
                    Ok(Box::new(SingleFamilyDnsDatagram {
                        inner: s6,
                        dns_strategy: DnsStrategy::Ipv6Only,
                        dns: self.dns.clone(),
                        client_ip,
                    }) as BoxDatagram)
                }
                (None, None) => match strategy {
                    DnsStrategy::Ipv4Only => {
                        let s4 = self
                            .make_single_dialer(
                                Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                                DnsStrategy::Ipv4Only,
                            )
                            .dial_udp(None)?;
                        Ok(Box::new(SingleFamilyDnsDatagram {
                            inner: s4,
                            dns_strategy: DnsStrategy::Ipv4Only,
                            dns: self.dns.clone(),
                            client_ip,
                        }) as BoxDatagram)
                    }
                    DnsStrategy::Ipv6Only => {
                        let s6 = self
                            .make_single_dialer(
                                Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                                DnsStrategy::Ipv6Only,
                            )
                            .dial_udp(None)?;
                        Ok(Box::new(SingleFamilyDnsDatagram {
                            inner: s6,
                            dns_strategy: DnsStrategy::Ipv6Only,
                            dns: self.dns.clone(),
                            client_ip,
                        }) as BoxDatagram)
                    }
                    DnsStrategy::Ipv4First | DnsStrategy::Ipv6First => {
                        let d4 = self.make_single_dialer(
                            Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                            strategy,
                        );
                        let d6 = self.make_single_dialer(
                            Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                            strategy,
                        );
                        match (d4.dial_udp(None), d6.dial_udp(None)) {
                            (Ok(s4), Ok(s6)) => Ok(Box::new(DualFamilyDatagram::new(
                                s4,
                                s6,
                                strategy,
                                self.dns.clone(),
                                client_ip,
                            )) as BoxDatagram),
                            (Ok(s4), Err(_)) => Ok(Box::new(SingleFamilyDnsDatagram {
                                inner: s4,
                                dns_strategy: DnsStrategy::Ipv4Only,
                                dns: self.dns.clone(),
                                client_ip,
                            }) as BoxDatagram),
                            (Err(_), Ok(s6)) => Ok(Box::new(SingleFamilyDnsDatagram {
                                inner: s6,
                                dns_strategy: DnsStrategy::Ipv6Only,
                                dns: self.dns.clone(),
                                client_ip,
                            }) as BoxDatagram),
                            (Err(e4), Err(_)) => Err(e4),
                        }
                    }
                },
            }
        })
    }
}

/// Immediate reject connector for `type = "block"` outbounds.
#[derive(Clone, Debug)]
struct BlockOutbound {
    name: String,
}

impl OutboundConnector for BlockOutbound {
    fn protocol_name(&self) -> &'static str {
        "block"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            bail!(
                "connection to {} rejected by block outbound '{}'",
                target,
                self.name
            )
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            bail!(
                "UDP association rejected by block outbound '{}'",
                self.name
            )
        })
    }
}

///
/// Rewrites outbound TCP/UDP destination to `replace_host` + `replace_port.unwrap_or(orig_target.port)`,
/// and restores `orig_target` as the reply `TargetAddr` on UDP `recv_from` so inbound
/// SOCKS5 / Shadowsocks / VLESS clients validate the reply source address properly.
struct RouteRedirectOutbound {
    replace_host: TargetHost,
    replace_port: Option<u16>,
    dialer: Arc<DualSourceDialer>,
}

impl OutboundConnector for RouteRedirectOutbound {
    fn protocol_name(&self) -> &'static str {
        "redirect"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let rewritten = TargetAddr {
                host: self.replace_host.clone(),
                port: self.replace_port.unwrap_or(target.port),
            };
            self.dialer.connect_stream(&rewritten, meta).await
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            let inner = self.dialer.connect_datagram(meta).await?;
            Ok(Box::new(RouteRedirectDatagram {
                replace_host: self.replace_host.clone(),
                replace_port: self.replace_port,
                inner,
                last_orig_target: Mutex::new(None),
            }) as BoxDatagram)
        })
    }
}

struct RouteRedirectDatagram {
    replace_host: TargetHost,
    replace_port: Option<u16>,
    inner: BoxDatagram,
    last_orig_target: Mutex<Option<TargetAddr>>,
}

impl AsyncDatagram for RouteRedirectDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            *self.last_orig_target.lock() = Some(target.clone());
            let effective = TargetAddr {
                host: self.replace_host.clone(),
                port: self.replace_port.unwrap_or(target.port),
            };
            self.inner.send_to(payload, &effective).await
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let (bytes, recv_src) = self.inner.recv_from().await?;
            let restored = self.last_orig_target.lock().clone().unwrap_or(recv_src);
            Ok((bytes, restored))
        })
    }
}

/// Outbound UDP Proxy Protocol v2 wrapper ( -> / /, dispatch table).
///
/// Pre-encodes the PPv2 UDP header (`\r\n\r\n\0\r\nQUIT\n`, `0x21`, `0x12`/`0x22`) at `connect_datagram`
/// time, prepends it to the first outbound UDP datagram, and restores the header
/// if that initial `send_to` returns an error ( lines 174386–174400).
struct RouteUdpPpV2Datagram {
    inner: BoxDatagram,
    pending_header: Mutex<Option<Bytes>>,
}

impl RouteUdpPpV2Datagram {
    fn new(inner: BoxDatagram, header: Bytes) -> Self {
        Self {
            inner,
            pending_header: Mutex::new(Some(header)),
        }
    }
}

impl AsyncDatagram for RouteUdpPpV2Datagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let maybe_hdr = self.pending_header.lock().take();
            if let Some(hdr) = maybe_hdr {
                let mut framed = BytesMut::with_capacity(hdr.len() + payload.len());
                framed.extend_from_slice(&hdr);
                framed.extend_from_slice(payload);
                match self.inner.send_to(&framed, target).await {
                    Ok(_) => Ok(payload.len()),
                    Err(e) => {
                        let mut guard = self.pending_header.lock();
                        if guard.is_none() {
                            *guard = Some(hdr);
                        }
                        Err(e)
                    }
                }
            } else {
                self.inner.send_to(payload, target).await
            }
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        self.inner.recv_from()
    }
}

/// Wire-level Proxy Protocol wrapper placed on the underlying `base_dialer` for proxy outbounds
/// so `send_tcp_proxy_protocol` and `send_udp_proxy_protocol` emit Proxy Protocol headers on the
/// outer TCP connection / initial UDP datagram before TLS or proxy cipher framing.
struct ProxyProtocolBaseDialer {
    inner: Arc<dyn OutboundConnector>,
    send_tcp_pp: Option<ProxyProtocolVersion>,
    send_udp_ppv2: bool,
}

impl OutboundConnector for ProxyProtocolBaseDialer {
    fn protocol_name(&self) -> &'static str {
        self.inner.protocol_name()
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let mut stream = self.inner.connect_stream(target, meta).await?;
            if let Some(ver) = self.send_tcp_pp {
                let hdr = encode_outbound_pp_header(ver, false, Some(target), meta)?;
                stream.write_all(&hdr).await?;
            }
            Ok(stream)
        })
    }

    fn connect_stream_with_vision<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<
        'a,
        Result<(
            BoxStream,
            Option<Arc<soga_proxy::transport::tls::VisionDirectControl>>,
        )>,
    > {
        Box::pin(async move {
            let (mut stream, vision) = self.inner.connect_stream_with_vision(target, meta).await?;
            if let Some(ver) = self.send_tcp_pp {
                let hdr = encode_outbound_pp_header(ver, false, Some(target), meta)?;
                stream.write_all(&hdr).await?;
            }
            Ok((stream, vision))
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            let dgram = self.inner.connect_datagram(meta).await?;
            if !self.send_udp_ppv2 {
                return Ok(dgram);
            }
            let hdr = encode_outbound_pp_header(ProxyProtocolVersion::V2, true, None, meta)?;
            Ok(Box::new(RouteUdpPpV2Datagram::new(dgram, hdr)) as BoxDatagram)
        })
    }
}

/// DNS-aware Hysteria2 outbound wrapper ( +) honoring `DnsResolver` (`dns.yml`),
/// `skip_cert_verify`, and single-stack `listen*` family constraints while preserving per-IP QUIC session pooling.
struct RouteHysteria2Outbound {
    server_addr: TargetAddr,
    template_cfg: Hysteria2OutboundConfig,
    dialer: Arc<DualSourceDialer>,
    fixed_ip_instance: Option<Arc<Hysteria2Outbound>>,
    by_ip_pool: Mutex<HashMap<IpAddr, Arc<Hysteria2Outbound>>>,
}

impl RouteHysteria2Outbound {
    fn new(
        server_addr: TargetAddr,
        mut template_cfg: Hysteria2OutboundConfig,
        dialer: Arc<DualSourceDialer>,
    ) -> Result<Self> {
        if template_cfg.sni.as_deref().unwrap_or("").trim().is_empty() {
            template_cfg.sni = Some(server_addr.host.host_str());
        }
        let fixed_ip_instance = match &server_addr.host {
            TargetHost::Ip(_) => Some(Arc::new(Hysteria2Outbound::new(template_cfg.clone())?)),
            TargetHost::Domain(_) => None,
        };
        Ok(Self {
            server_addr,
            template_cfg,
            dialer,
            fixed_ip_instance,
            by_ip_pool: Mutex::new(HashMap::new()),
        })
    }

    async fn select_instance(&self, meta: &ConnectionMeta) -> Result<Arc<Hysteria2Outbound>> {
        if let Some(ref fixed) = self.fixed_ip_instance {
            return Ok(Arc::clone(fixed));
        }
        let (candidates, _) = self
            .dialer
            .resolve_target_for_meta(&self.server_addr, Some(meta))
            .await?;
        let chosen_sa = candidates[0];
        let ip = canonical_ip(chosen_sa.ip());
        if let Some(existing) = self.by_ip_pool.lock().get(&ip) {
            return Ok(Arc::clone(existing));
        }
        let mut cfg = self.template_cfg.clone();
        cfg.server = TargetAddr::new(ip, chosen_sa.port());
        let created = Arc::new(Hysteria2Outbound::new(cfg)?);
        let mut guard = self.by_ip_pool.lock();
        let entry = guard.entry(ip).or_insert_with(|| Arc::clone(&created));
        Ok(Arc::clone(entry))
    }

    async fn probe_auth_handshake(&self, meta: &ConnectionMeta) -> Result<()> {
        let inst = self.select_instance(meta).await?;
        inst.probe_auth_handshake(meta).await
    }
}

impl OutboundConnector for RouteHysteria2Outbound {
    fn protocol_name(&self) -> &'static str {
        "hysteria2"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let inst = self.select_instance(meta).await?;
            inst.connect_stream(target, meta).await
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            let inst = self.select_instance(meta).await?;
            inst.connect_datagram(meta).await
        })
    }
}

struct TimedRouteMieruUdpEntry {
    slot_secs: i64,
    bind_ip: Option<IpAddr>,
    remote_ip: IpAddr,
    underlay: Arc<MieruClientUdpUnderlay>,
}

struct RouteMieruUdpOutbound {
    server_host: TargetHost,
    ports: Vec<u16>,
    username: String,
    master_secret: [u8; 32],
    handshake_timeout: Duration,
    dialer: Arc<DualSourceDialer>,
    udp_pool: Mutex<Option<TimedRouteMieruUdpEntry>>,
    dial_lock: tokio::sync::Mutex<()>,
}

impl RouteMieruUdpOutbound {
    fn new(
        server_host: TargetHost,
        port_spec: &str,
        username: String,
        password: &str,
        dialer: Arc<DualSourceDialer>,
    ) -> Result<Self> {
        let ports = parse_port_ranges(port_spec)?;
        let master_secret = derive_master_secret(&username, password);
        Ok(Self {
            server_host,
            ports,
            username,
            master_secret,
            handshake_timeout: Duration::from_secs(5),
            dialer,
            udp_pool: Mutex::new(None),
            dial_lock: tokio::sync::Mutex::new(()),
        })
    }

    fn pick_port(&self) -> u16 {
        let mut rng = rand::thread_rng();
        *self.ports.choose(&mut rng).unwrap_or(&self.ports[0])
    }

    async fn get_or_connect_underlay(
        &self,
        meta: &ConnectionMeta,
    ) -> Result<Arc<MieruClientUdpUnderlay>> {
        let port = self.pick_port();
        let server_target = TargetAddr {
            host: self.server_host.clone(),
            port,
        };
        let (candidates, listen_ips) = self
            .dialer
            .resolve_target_for_meta(&server_target, Some(meta))
            .await?;
        let remote_sa = candidates[0];
        let desired_bind = DualSourceDialer::pick_bind_ip_for_family(&listen_ips, remote_sa.is_ipv6());

        let cur_slot = round_two_minute_slot(soga_common::ntp::now_secs() as i64);
        if let Some(ref entry) = *self.udp_pool.lock()
            && entry.slot_secs == cur_slot
            && entry.bind_ip == desired_bind
            && entry.remote_ip == remote_sa.ip()
            && entry.underlay.is_healthy()
        {
            return Ok(Arc::clone(&entry.underlay));
        }

        let _guard = self.dial_lock.lock().await;
        let cur_slot = round_two_minute_slot(soga_common::ntp::now_secs() as i64);
        if let Some(ref entry) = *self.udp_pool.lock()
            && entry.slot_secs == cur_slot
            && entry.bind_ip == desired_bind
            && entry.remote_ip == remote_sa.ip()
            && entry.underlay.is_healthy()
        {
            return Ok(Arc::clone(&entry.underlay));
        }

        let sock = Arc::new(
            self.dialer
                .bind_udp_socket_for_remote(remote_sa, Some(meta))
                .await?,
        );
        let cipher = Arc::new(derive_time_bucket_cipher(&self.master_secret, cur_slot)?);
        let underlay = MieruClientUdpUnderlay::connect(
            sock,
            remote_sa,
            self.username.clone(),
            cipher,
            None,
        );

        *self.udp_pool.lock() = Some(TimedRouteMieruUdpEntry {
            slot_secs: cur_slot,
            bind_ip: desired_bind,
            remote_ip: remote_sa.ip(),
            underlay: Arc::clone(&underlay),
        });
        Ok(underlay)
    }
}

impl OutboundConnector for RouteMieruUdpOutbound {
    fn protocol_name(&self) -> &'static str {
        "mieru"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            tokio::time::timeout(self.handshake_timeout, async {
                let u = self.get_or_connect_underlay(meta).await?;
                let logical = u.open_session().await?;
                let established =
                    client_handshake_mieru_session(logical, CMD_CONNECT, target).await?;
                Ok(Box::new(established) as BoxStream)
            })
            .await
            .map_err(|_| anyhow!("mieru connect_stream handshake timed out"))?
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            let unspec = TargetAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            tokio::time::timeout(self.handshake_timeout, async {
                let u = self.get_or_connect_underlay(meta).await?;
                let logical = u.open_session().await?;
                let established =
                    client_handshake_mieru_session(logical, CMD_UDP_ASSOCIATE, &unspec).await?;
                Ok(Box::new(MieruPacketDatagram::new(Box::new(established))) as BoxDatagram)
            })
            .await
            .map_err(|_| anyhow!("mieru connect_datagram handshake timed out"))?
        })
    }
}

/// DNS- and `listen*`-aware SOCKS5 outbound connector (` -> `),
/// binding the local `UDP ASSOCIATE` socket to the configured `listen` / `listen_ipv4` / `listen_ipv6` / `auto_out_ip`.
struct RouteSocks5Outbound {
    server: TargetAddr,
    username: Option<String>,
    password: Option<String>,
    send_udp_ppv2: bool,
    tcp_inner: Socks5Outbound,
    lower: Arc<dyn OutboundConnector>,
    dialer: Arc<DualSourceDialer>,
}

impl RouteSocks5Outbound {
    fn credentials(&self) -> Option<(&str, &str)> {
        let u = self.username.as_deref().unwrap_or("");
        let p = self.password.as_deref().unwrap_or("");
        (!u.is_empty() || !p.is_empty()).then_some((u, p))
    }

    async fn negotiate_udp_associate(&self, stream: &mut BoxStream) -> Result<TargetAddr> {
        if let Some((user, pass)) = self.credentials() {
            if user.len() > 255 || pass.len() > 255 {
                bail!("socks5 username or password too long");
            }
            stream
                .write_all(&[SOCKS5_VERSION, 0x02, AUTH_NONE, AUTH_USER_PASS])
                .await?;
        } else {
            stream.write_all(&[SOCKS5_VERSION, 0x01, AUTH_NONE]).await?;
        }
        stream.flush().await?;

        let mut method_resp = [0u8; 2];
        stream.read_exact(&mut method_resp).await?;
        if method_resp[0] != SOCKS5_VERSION {
            bail!("invalid socks5 server version: {}", method_resp[0]);
        }

        match method_resp[1] {
            AUTH_NONE => {}
            AUTH_USER_PASS => {
                let Some((user, pass)) = self.credentials() else {
                    bail!("socks5 server requires username/password authentication");
                };
                let mut auth_pkt = BytesMut::with_capacity(3 + user.len() + pass.len());
                auth_pkt.put_u8(USERPASS_VERSION);
                auth_pkt.put_u8(user.len() as u8);
                auth_pkt.put_slice(user.as_bytes());
                auth_pkt.put_u8(pass.len() as u8);
                auth_pkt.put_slice(pass.as_bytes());
                stream.write_all(&auth_pkt).await?;
                stream.flush().await?;

                let mut auth_resp = [0u8; 2];
                stream.read_exact(&mut auth_resp).await?;
                if auth_resp[1] != 0x00 {
                    bail!("socks5 auth failed");
                }
            }
            _ => bail!("socks5 auth rejected"),
        }

        let unspec = TargetAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let mut req = BytesMut::with_capacity(3 + encoded_addr_len(&unspec)?);
        req.put_u8(SOCKS5_VERSION);
        req.put_u8(CMD_UDP_ASSOCIATE);
        req.put_u8(0x00);
        encode_addr(&unspec, &mut req)?;
        stream.write_all(&req).await?;
        stream.flush().await?;

        let mut resp_head = [0u8; 3];
        stream.read_exact(&mut resp_head).await?;
        if resp_head[0] != SOCKS5_VERSION {
            bail!("invalid socks5 reply version: {}", resp_head[0]);
        }
        if resp_head[1] != REP_SUCCEEDED {
            bail!("socks5 UDP ASSOCIATE failed with rep=0x{:02x}", resp_head[1]);
        }
        read_addr(stream).await
    }

    async fn resolve_relay_addr(
        &self,
        bnd: TargetAddr,
        meta: &ConnectionMeta,
    ) -> Result<SocketAddr> {
        if bnd.port == 0 {
            bail!("socks5 server returned invalid UDP relay port 0");
        }
        match bnd.host {
            TargetHost::Ip(ip) if !ip.is_unspecified() => Ok(SocketAddr::new(canonical_ip(ip), bnd.port)),
            TargetHost::Ip(_) => {
                // RFC 1928: `0.0.0.0` / `::` BND.ADDR means send UDP packets to the SOCKS5 server's IP.
                let (server_addrs, _) = self
                    .dialer
                    .resolve_target_for_meta(&self.server, Some(meta))
                    .await?;
                Ok(SocketAddr::new(server_addrs[0].ip(), bnd.port))
            }
            TargetHost::Domain(domain) => {
                let bnd_target = TargetAddr::new(domain.as_str(), bnd.port);
                let (addrs, _) = self
                    .dialer
                    .resolve_target_for_meta(&bnd_target, Some(meta))
                    .await?;
                Ok(addrs[0])
            }
        }
    }
}

impl OutboundConnector for RouteSocks5Outbound {
    fn protocol_name(&self) -> &'static str {
        "socks"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        self.tcp_inner.connect_stream(target, meta)
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            tokio::time::timeout(Duration::from_secs(5), async {
                let mut control_stream = self.lower.connect_stream(&self.server, meta).await?;
                let bnd = self.negotiate_udp_associate(&mut control_stream).await?;
                let relay_addr = self.resolve_relay_addr(bnd, meta).await?;
                let udp = self
                    .dialer
                    .bind_udp_socket_for_remote(relay_addr, Some(meta))
                    .await?;
                let dgram = Socks5OutboundDatagram::new(
                    Arc::new(udp),
                    relay_addr,
                    control_stream,
                );
                let dgram = if self.send_udp_ppv2 {
                    let hdr = encode_outbound_pp_header(ProxyProtocolVersion::V2, true, None, meta)?;
                    dgram.with_initial_wire_prefix(hdr)
                } else {
                    dgram
                };
                Ok(Box::new(dgram) as BoxDatagram)
            })
            .await
            .map_err(|_| anyhow!("socks5 udp associate handshake timed out"))?
        })
    }
}

/// Shadowsocks `udp_over_tcp = true` adapter routing `connect_datagram` over Sing-box UoT v2 (`sp.v2.udp-over-tcp.arpa`).
struct SsUotOutboundAdapter {
    inner: Arc<ShadowsocksOutbound>,
}

impl OutboundConnector for SsUotOutboundAdapter {
    fn protocol_name(&self) -> &'static str {
        "ss"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        self.inner.connect_stream(target, meta)
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            let uot_magic = TargetAddr::new(UOT_V2_MAGIC_DOMAIN, 0);
            let stream = self.inner.connect_stream(&uot_magic, meta).await?;
            let dgram = connect_uot_v2(stream, None).await?;
            Ok(dgram)
        })
    }
}

fn encode_outbound_pp_header(
    version: ProxyProtocolVersion,
    is_udp: bool,
    target: Option<&TargetAddr>,
    meta: &ConnectionMeta,
) -> Result<Bytes> {
    let src = meta.real_peer_addr;
    let dst = meta.local_addr.unwrap_or_else(|| {
        let fallback_ip = match target.and_then(|t| t.host.as_ip()) {
            Some(ip) if !is_udp => ip,
            _ if src.is_ipv6() => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            _ => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        };
        let fallback_port = if is_udp {
            0
        } else {
            target.map_or(0, |t| t.port)
        };
        SocketAddr::new(fallback_ip, fallback_port)
    });

    let mut buf = BytesMut::with_capacity(64);
    match version {
        ProxyProtocolVersion::V1 => encode_proxy_protocol_v1(src, dst, &mut buf),
        ProxyProtocolVersion::V2 => encode_proxy_protocol_v2(src, dst, is_udp, &[], &mut buf)?,
    }
    Ok(buf.freeze())
}

const REMOTE_OUTBOUND_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Compiled, health-tracked outbound node ready for lock-free selection and dialing.
pub struct CompiledOutbound {
    name: String,
    kind: OutboundKind,
    dns_strategy: DnsStrategy,
    has_fixed_or_redirect_server: bool,
    use_tls: bool,
    skip_cert_verify: bool,
    sni: Option<String>,
    send_tcp_pp: Option<ProxyProtocolVersion>,
    send_udp_ppv2: bool,
    probe_target: Option<TargetAddr>,
    probe_is_udp_only: bool,
    healthy: AtomicBool,
    base_dialer: Option<Arc<DualSourceDialer>>,
    hy2_outbound: Option<Arc<RouteHysteria2Outbound>>,
    connector: Arc<dyn OutboundConnector>,
}

impl std::fmt::Debug for CompiledOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledOutbound")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("use_tls", &self.use_tls)
            .field("skip_cert_verify", &self.skip_cert_verify)
            .field("healthy", &self.is_healthy())
            .field("probe_target", &self.probe_target)
            .finish()
    }
}

impl CompiledOutbound {
    /// Compiles a [`RawOut`] definition into a production [`CompiledOutbound`] without an injected [`DnsResolver`].
    pub fn build(raw: &RawOut, auto_index: usize, conf: &Conf) -> Result<Arc<Self>> {
        Self::build_with_dns(raw, auto_index, conf, None)
    }

    /// Compiles a [`RawOut`] definition into a production [`CompiledOutbound`] with optional [`DnsResolver`].
    pub fn build_with_dns(
        raw: &RawOut,
        auto_index: usize,
        conf: &Conf,
        dns: Option<Arc<DnsResolver>>,
    ) -> Result<Arc<Self>> {
        let kind = OutboundKind::from_type_str(&raw.out_type)?;
        let name = if raw.name.trim().is_empty() {
            format!("{}_{auto_index}", kind.as_str())
        } else {
            raw.name.trim().to_string()
        };
        let send_tcp_pp = if raw.send_tcp_proxy_protocol != 0 {
            Some(ProxyProtocolVersion::from_u8(raw.send_tcp_proxy_protocol)?)
        } else {
            None
        };
        let base_dialer = Arc::new(DualSourceDialer::from_raw_and_conf(raw, conf, dns)?);
        let dns_strategy = base_dialer.dns_strategy();

        // 1. `block`, `direct`, and `redirect` non-proxy outbounds
        match kind {
            OutboundKind::Block => {
                return Ok(Arc::new(Self {
                    name: name.clone(),
                    kind,
                    dns_strategy,
                    has_fixed_or_redirect_server: false,
                    use_tls: false,
                    skip_cert_verify: false,
                    sni: None,
                    send_tcp_pp: None,
                    send_udp_ppv2: false,
                    probe_target: None,
                    probe_is_udp_only: false,
                    healthy: AtomicBool::new(true),
                    base_dialer: None,
                    hy2_outbound: None,
                    connector: Arc::new(BlockOutbound { name }),
                }));
            }
            OutboundKind::Direct => {
                let dialer_for_probe = Some(Arc::clone(&base_dialer));
                let mut conn: Arc<dyn OutboundConnector> = base_dialer;

                // `type = "direct"` with `server` configured acts as Fixed / Host-Redirect outbound!
                let server_trimmed = raw.server.trim();
                let has_fixed_or_redirect_server = !server_trimmed.is_empty();
                if has_fixed_or_redirect_server {
                    let port = raw.port.primary_port();
                    if port > 0 {
                        conn = Arc::new(FixedOutbound::new(
                            TargetAddr::new(server_trimmed, port),
                            conn,
                        ));
                    } else {
                        let rule = RedirectRule {
                            match_host_suffix: None,
                            match_port: None,
                            replace_host: Some(TargetHost::from(server_trimmed)),
                            replace_port: None,
                        };
                        conn = Arc::new(RedirectOutbound::new(false, vec![rule], conn));
                    }
                }

                return Ok(Arc::new(Self {
                    name,
                    kind,
                    dns_strategy,
                    has_fixed_or_redirect_server,
                    use_tls: false,
                    skip_cert_verify: false,
                    sni: None,
                    send_tcp_pp,
                    send_udp_ppv2: raw.send_udp_proxy_protocol,
                    probe_target: None,
                    probe_is_udp_only: false,
                    healthy: AtomicBool::new(true),
                    base_dialer: dialer_for_probe,
                    hy2_outbound: None,
                    connector: conn,
                }));
            }
            OutboundKind::Redirect => {
                let server_trimmed = raw.server.trim();
                if server_trimmed.is_empty() {
                    bail!("out '{name}' of type 'redirect' requires non-empty 'server'");
                }
                let dialer_for_probe = Some(Arc::clone(&base_dialer));
                let port = raw.port.primary_port();
                let conn: Arc<dyn OutboundConnector> = Arc::new(RouteRedirectOutbound {
                    replace_host: TargetHost::from(server_trimmed),
                    replace_port: (port > 0).then_some(port),
                    dialer: base_dialer,
                });

                return Ok(Arc::new(Self {
                    name,
                    kind,
                    dns_strategy,
                    has_fixed_or_redirect_server: false,
                    use_tls: false,
                    skip_cert_verify: false,
                    sni: None,
                    send_tcp_pp,
                    send_udp_ppv2: raw.send_udp_proxy_protocol,
                    probe_target: None,
                    probe_is_udp_only: false,
                    healthy: AtomicBool::new(true),
                    base_dialer: dialer_for_probe,
                    hy2_outbound: None,
                    connector: conn,
                }));
            }
            _ => {}
        }

        // 2. All remote proxy outbounds require `server` and `port > 0`
        let server_host = raw.server.trim();
        if server_host.is_empty() {
            bail!("out '{name}' ({}) missing required 'server'", kind.as_str());
        }
        let primary_port = raw.port.primary_port();
        if primary_port == 0 {
            bail!("out '{name}' ({}) missing valid 'port'", kind.as_str());
        }
        let server_addr = TargetAddr::new(server_host, primary_port);

        // 3. Hysteria2 QUIC-native outbound (: `allow_insecure = skip_cert_verify`)
        if kind == OutboundKind::Hysteria2 {
            if send_tcp_pp.is_some() {
                warn!(
                    "out '{name}' (hysteria2): send_tcp_proxy_protocol is not supported over encrypted QUIC tunnel; ignoring"
                );
            }
            if raw.send_udp_proxy_protocol {
                warn!(
                    "out '{name}' (hysteria2): send_udp_proxy_protocol is not supported over encrypted QUIC tunnel; ignoring"
                );
            }
            let sni_host = if !raw.sni.trim().is_empty() {
                raw.sni.trim().to_string()
            } else {
                server_host.to_string()
            };
            let mut hy_cfg = Hysteria2OutboundConfig::new(server_addr.clone(), raw.password.trim());
            hy_cfg.sni = Some(sni_host.clone());
            hy_cfg.allow_insecure = raw.skip_cert_verify;
            if raw.obfs.trim().eq_ignore_ascii_case("salamander") && !raw.obfs_param.trim().is_empty()
            {
                hy_cfg.obfs_password = Some(raw.obfs_param.trim().to_string());
            }
            if raw.up_mbps > 0 {
                hy_cfg = hy_cfg.with_client_tx_bps(mbps_to_bytes_per_sec(raw.up_mbps as f64));
            }
            if raw.down_mbps > 0 {
                hy_cfg.client_rx_bps = mbps_to_bytes_per_sec(raw.down_mbps as f64);
            }
            let dialer_for_probe = Some(Arc::clone(&base_dialer));
            let hy_out = Arc::new(RouteHysteria2Outbound::new(
                server_addr.clone(),
                hy_cfg,
                base_dialer,
            )?);
            let hy2_outbound = Some(Arc::clone(&hy_out));
            return Ok(Arc::new(Self {
                name,
                kind,
                dns_strategy,
                has_fixed_or_redirect_server: false,
                use_tls: true,
                skip_cert_verify: raw.skip_cert_verify,
                sni: Some(sni_host),
                send_tcp_pp: None,
                send_udp_ppv2: false,
                probe_target: Some(server_addr),
                probe_is_udp_only: true,
                healthy: AtomicBool::new(true),
                base_dialer: dialer_for_probe,
                hy2_outbound,
                connector: hy_out,
            }));
        }

        // 4. Mieru TCP / UDP outbound ( UDP bind + `DnsResolver`)
        if kind == OutboundKind::Mieru {
            if send_tcp_pp.is_some() {
                warn!(
                    "out '{name}' (mieru): send_tcp_proxy_protocol is not supported over encrypted Mieru tunnel; ignoring"
                );
            }
            if raw.send_udp_proxy_protocol {
                warn!(
                    "out '{name}' (mieru): send_udp_proxy_protocol is not supported over encrypted Mieru tunnel; ignoring"
                );
            }
            let dialer_for_probe = Some(Arc::clone(&base_dialer));
            let mieru_net = MieruTransport::from_name(&raw.network)?;
            let mieru_conn: Arc<dyn OutboundConnector> = if mieru_net == MieruTransport::Udp {
                Arc::new(RouteMieruUdpOutbound::new(
                    server_addr.host.clone(),
                    &raw.port.spec_string(),
                    raw.username.trim().to_string(),
                    raw.password.trim(),
                    base_dialer,
                )?)
            } else {
                let mut m_cfg = MieruOutboundConfig::new(
                    server_addr.clone(),
                    mieru_net,
                    raw.username.trim(),
                    raw.password.trim(),
                );
                m_cfg.port_spec = raw.port.spec_string();
                Arc::new(MieruOutbound::with_transport(m_cfg, base_dialer)?)
            };
            return Ok(Arc::new(Self {
                name,
                kind,
                dns_strategy,
                has_fixed_or_redirect_server: false,
                use_tls: false,
                skip_cert_verify: false,
                sni: None,
                send_tcp_pp: None,
                send_udp_ppv2: false,
                probe_target: Some(server_addr),
                probe_is_udp_only: mieru_net == MieruTransport::Udp,
                healthy: AtomicBool::new(true),
                base_dialer: dialer_for_probe,
                hy2_outbound: None,
                connector: mieru_conn,
            }));
        }

        // 5. Build lower stream transport pipeline (`TLS / REALITY -> WS / H2 / HTTP / gRPC / XHTTP / Obfs`)
        let dialer_for_probe = Some(Arc::clone(&base_dialer));
        let wire_udp_ppv2 = raw.send_udp_proxy_protocol && kind != OutboundKind::Socks5;
        let wire_base: Arc<dyn OutboundConnector> =
            if send_tcp_pp.is_some() || wire_udp_ppv2 {
                Arc::new(ProxyProtocolBaseDialer {
                    inner: Arc::clone(&base_dialer) as Arc<dyn OutboundConnector>,
                    send_tcp_pp,
                    send_udp_ppv2: wire_udp_ppv2,
                })
            } else {
                Arc::clone(&base_dialer) as Arc<dyn OutboundConnector>
            };
        let (lower, use_tls, effective_sni) = build_stream_transport_chain(
            raw,
            &name,
            kind,
            &server_addr,
            wire_base,
        )?;

        // 6. Attach upper proxy protocol connector
        let connector: Arc<dyn OutboundConnector> = match kind {
            OutboundKind::Vmess => {
                let uuid = PanelCredential::Uuid(raw.uuid.trim().to_string())
                    .parse_uuid_bytes()
                    .ok_or_else(|| anyhow!("invalid vmess uuid in out '{name}'"))?;
                let security = VmessSecurity::from_name(&raw.cipher)?;
                let cfg = VmessOutboundConfig {
                    server_addr: server_addr.clone(),
                    uuid,
                    security,
                    chunk_masking: true,
                    global_padding: true,
                    authenticated_length: raw.authenticated_length,
                };
                Arc::new(
                    VmessOutbound::with_lower(cfg, lower)
                        .with_alter_id(raw.alter_id)
                        .with_xudp(raw.xudp),
                )
            }
            OutboundKind::Vless => {
                let uuid = PanelCredential::Uuid(raw.uuid.trim().to_string())
                    .parse_uuid_bytes()
                    .ok_or_else(|| anyhow!("invalid vless uuid in out '{name}'"))?;
                let encryption = VlessClientEncryptionConfig::parse(&raw.encryption)
                    .with_context(|| format!("invalid vless encryption in out '{name}'"))?;
                let flow = (!raw.flow.trim().is_empty()).then(|| raw.flow.trim().to_string());
                let cfg = VlessOutboundConfig {
                    server_addr: server_addr.clone(),
                    uuid,
                    flow,
                    encryption,
                };
                Arc::new(VlessOutbound::with_lower(cfg, lower)?.with_xudp(raw.xudp))
            }
            OutboundKind::Trojan => {
                let cfg = TrojanOutboundConfig {
                    server_addr: server_addr.clone(),
                    password: raw.password.clone(),
                };
                Arc::new(TrojanOutbound::with_lower(cfg, lower))
            }
            OutboundKind::AnyTls => {
                let cfg = AnyTlsOutboundConfig {
                    server: Some(server_addr.clone()),
                    password: raw.password.clone(),
                    ..AnyTlsOutboundConfig::default()
                };
                Arc::new(AnyTlsOutbound::with_transport(cfg, lower))
            }
            OutboundKind::Shadowsocks => {
                let cipher_name = if raw.cipher.trim().is_empty() {
                    "aes-256-gcm"
                } else {
                    raw.cipher.trim()
                };
                let method = ShadowsocksMethod::from_name(cipher_name)?;
                let cfg = ShadowsocksOutboundConfig {
                    server_addr: server_addr.clone(),
                    method,
                    password: raw.password.clone(),
                };
                let ss_out = Arc::new(ShadowsocksOutbound::with_lower(cfg, lower)?);
                if raw.udp_over_tcp {
                    Arc::new(SsUotOutboundAdapter { inner: ss_out })
                } else {
                    ss_out
                }
            }
            OutboundKind::Ssr => {
                let cipher_name = if raw.cipher.trim().is_empty() {
                    "aes-256-cfb"
                } else {
                    raw.cipher.trim()
                };
                let cipher = SsrCipher::from_name(cipher_name)?;
                let protocol = SsrProtocol::from_name(&raw.protocol)?;
                let ssr_overhead = if !raw.obfs.trim().is_empty()
                    && matches!(
                        SsrObfsKind::parse_name(&raw.obfs),
                        Ok((SsrObfsKind::Tls12TicketAuth, _))
                    )
                {
                    9
                } else {
                    4
                };
                let cfg = if raw.protocol_param.trim().is_empty() {
                    SsrOutboundConfig::new_without_protocol_param(
                        server_addr.clone(),
                        cipher,
                        raw.password.clone(),
                        protocol,
                    )
                    .with_client_overhead(ssr_overhead)
                } else if let Some((uid, user_pw)) = parse_ssr_protocol_param(&raw.protocol_param) {
                    SsrOutboundConfig::new(
                        server_addr.clone(),
                        cipher,
                        raw.password.clone(),
                        protocol,
                        uid,
                        user_pw.to_string(),
                    )
                    .with_client_overhead(ssr_overhead)
                } else {
                    warn!(
                        "out '{name}': ssr protocol_param '{}' is not id:password, falling back to node password",
                        raw.protocol_param.trim()
                    );
                    SsrOutboundConfig::new_without_protocol_param(
                        server_addr.clone(),
                        cipher,
                        raw.password.clone(),
                        protocol,
                    )
                    .with_client_overhead(ssr_overhead)
                };
                Arc::new(SsrOutbound::with_lower(cfg, lower))
            }
            OutboundKind::Socks5 => {
                let username = (!raw.username.is_empty()).then(|| raw.username.clone());
                let password = (!raw.password.is_empty()).then(|| raw.password.clone());
                let cfg = Socks5OutboundConfig {
                    server: Some(server_addr.clone()),
                    username: username.clone(),
                    password: password.clone(),
                    handshake_timeout: None,
                };
                let tcp_inner = Socks5Outbound::with_transport(cfg, Arc::clone(&lower));
                Arc::new(RouteSocks5Outbound {
                    server: server_addr.clone(),
                    username,
                    password,
                    send_udp_ppv2: raw.send_udp_proxy_protocol,
                    tcp_inner,
                    lower,
                    dialer: base_dialer,
                })
            }
            OutboundKind::Http => {
                let cfg = HttpConnectConfig {
                    server: Some(server_addr.clone()),
                    username: (!raw.username.is_empty()).then(|| raw.username.clone()),
                    password: (!raw.password.is_empty()).then(|| raw.password.clone()),
                    headers: Vec::new(),
                    handshake_timeout: None,
                };
                Arc::new(HttpConnectOutbound::with_transport(cfg, lower))
            }
            OutboundKind::Direct
            | OutboundKind::Block
            | OutboundKind::Redirect
            | OutboundKind::Hysteria2
            | OutboundKind::Mieru => unreachable!(),
        };

        Ok(Arc::new(Self {
            name,
            kind,
            dns_strategy,
            has_fixed_or_redirect_server: false,
            use_tls,
            skip_cert_verify: use_tls && raw.skip_cert_verify,
            sni: use_tls.then_some(effective_sni),
            send_tcp_pp: None,
            send_udp_ppv2: false,
            probe_target: Some(server_addr),
            probe_is_udp_only: false,
            healthy: AtomicBool::new(true),
            base_dialer: dialer_for_probe,
            hy2_outbound: None,
            connector,
        }))
    }

    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[inline]
    pub fn kind(&self) -> OutboundKind {
        self.kind
    }

    #[inline]
    pub fn dns_strategy(&self) -> DnsStrategy {
        self.dns_strategy
    }

    #[inline]
    pub fn uses_tls(&self) -> bool {
        self.use_tls
    }

    #[inline]
    pub fn skip_cert_verify(&self) -> bool {
        self.skip_cert_verify
    }

    #[inline]
    pub fn sni(&self) -> Option<&str> {
        self.sni.as_deref()
    }

    #[inline]
    pub fn is_direct(&self) -> bool {
        self.kind == OutboundKind::Direct
    }

    #[inline]
    pub fn has_fixed_or_redirect_server(&self) -> bool {
        self.has_fixed_or_redirect_server
    }

    #[inline]
    pub fn is_block(&self) -> bool {
        self.kind == OutboundKind::Block
    }

    #[inline]
    pub fn probe_target(&self) -> Option<&TargetAddr> {
        self.probe_target.as_ref()
    }

    #[inline]
    pub fn probe_is_udp_only(&self) -> bool {
        self.probe_is_udp_only
    }

    #[inline]
    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }

    /// Updates active health state, returning `Some(new_state)` ONLY when the boolean transitioned.
    pub fn set_healthy(&self, next: bool) -> Option<bool> {
        let prev = self.healthy.swap(next, Ordering::AcqRel);
        (prev != next).then_some(next)
    }

    /// Constructs a built-in `"direct"` [`CompiledOutbound`] inheriting global `soga.conf` socket and DNS settings.
    pub fn builtin_direct(conf: &Conf, dns: Option<Arc<DnsResolver>>) -> Arc<Self> {
        let dialer = Arc::new(DualSourceDialer::from_global_conf(conf, dns));
        let dns_strategy = dialer.dns_strategy();
        let dialer_for_probe = Some(Arc::clone(&dialer));
        Arc::new(Self {
            name: "direct".to_string(),
            kind: OutboundKind::Direct,
            dns_strategy,
            has_fixed_or_redirect_server: false,
            use_tls: false,
            skip_cert_verify: false,
            sni: None,
            send_tcp_pp: None,
            send_udp_ppv2: false,
            probe_target: None,
            probe_is_udp_only: false,
            healthy: AtomicBool::new(true),
            base_dialer: dialer_for_probe,
            hy2_outbound: None,
            connector: dialer,
        })
    }

    /// Constructs a built-in `"block"` [`CompiledOutbound`] rejecting all TCP/UDP connections immediately.
    pub fn builtin_block() -> Arc<Self> {
        Arc::new(Self {
            name: "block".to_string(),
            kind: OutboundKind::Block,
            dns_strategy: DnsStrategy::Ipv4First,
            has_fixed_or_redirect_server: false,
            use_tls: false,
            skip_cert_verify: false,
            sni: None,
            send_tcp_pp: None,
            send_udp_ppv2: false,
            probe_target: None,
            probe_is_udp_only: false,
            healthy: AtomicBool::new(true),
            base_dialer: None,
            hy2_outbound: None,
            connector: Arc::new(BlockOutbound {
                name: "block".to_string(),
            }),
        })
    }

    /// Dials a raw TCP probe connection to `addr` honoring this outbound's configured `listen*` bind IP
    /// (always disabling lazy TFO so the active health probe verifies a real 3-way TCP handshake).
    pub async fn probe_tcp_socket(&self, addr: SocketAddr) -> Result<()> {
        if let Some(ref dialer) = self.base_dialer {
            let listen_ips = dialer.effective_listen_ips(None);
            let stream = dialer.dial_probe_candidate_no_tfo(addr, &listen_ips).await?;
            drop(stream);
            Ok(())
        } else {
            let stream = TcpStream::connect(addr).await?;
            drop(stream);
            Ok(())
        }
    }

    /// Performs a real protocol-level UDP/QUIC session handshake (`Hysteria2` HTTP/3 `/auth` or `Mieru` UDP handshake)
    /// within `timeout`, returning `true` only when the remote endpoint completes authentication.
    pub async fn probe_udp_only_handshake(&self, timeout: Duration) -> bool {
        let probe_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let meta = ConnectionMeta::new(probe_peer, "udp");
        if self.kind == OutboundKind::Hysteria2
            && let Some(ref hy_out) = self.hy2_outbound
        {
            return matches!(
                tokio::time::timeout(timeout, hy_out.probe_auth_handshake(&meta)).await,
                Ok(Ok(()))
            );
        }
        match tokio::time::timeout(timeout, self.connector.connect_datagram(&meta)).await {
            Ok(Ok(dgram)) => {
                drop(dgram);
                true
            }
            _ => false,
        }
    }
}

impl OutboundConnector for CompiledOutbound {
    fn protocol_name(&self) -> &'static str {
        self.connector.protocol_name()
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let fut = async {
                let mut stream = self.connector.connect_stream(target, meta).await?;
                //  ->: write TCP Proxy Protocol header onto the connected outbound stream
                if let Some(ver) = self.send_tcp_pp {
                    let hdr = encode_outbound_pp_header(ver, false, Some(target), meta)?;
                    stream.write_all(&hdr).await?;
                }
                Ok(stream)
            };
            if matches!(self.kind, OutboundKind::Direct | OutboundKind::Block) {
                fut.await
            } else {
                tokio::time::timeout(REMOTE_OUTBOUND_HANDSHAKE_TIMEOUT, fut)
                    .await
                    .map_err(|_| {
                        anyhow!(
                            "outbound '{}' ({}) connect_stream handshake timed out after 15s",
                            self.name,
                            self.kind.as_str()
                        )
                    })?
            }
        })
    }

    fn connect_stream_with_vision<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<
        'a,
        Result<(
            BoxStream,
            Option<Arc<soga_proxy::transport::tls::VisionDirectControl>>,
        )>,
    > {
        Box::pin(async move {
            let fut = async {
                let (mut stream, vision) = self
                    .connector
                    .connect_stream_with_vision(target, meta)
                    .await?;
                if let Some(ver) = self.send_tcp_pp {
                    let hdr = encode_outbound_pp_header(ver, false, Some(target), meta)?;
                    stream.write_all(&hdr).await?;
                }
                Ok((stream, vision))
            };
            if matches!(self.kind, OutboundKind::Direct | OutboundKind::Block) {
                fut.await
            } else {
                tokio::time::timeout(REMOTE_OUTBOUND_HANDSHAKE_TIMEOUT, fut)
                    .await
                    .map_err(|_| {
                        anyhow!(
                            "outbound '{}' ({}) connect_stream handshake timed out after 15s",
                            self.name,
                            self.kind.as_str()
                        )
                    })?
            }
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            let fut = async {
                let dgram = self.connector.connect_datagram(meta).await?;
                if !self.send_udp_ppv2 {
                    return Ok(dgram);
                }
                //  -> (`): prepend PPv2 UDP header on initial packet
                let hdr = encode_outbound_pp_header(ProxyProtocolVersion::V2, true, None, meta)?;
                Ok(Box::new(RouteUdpPpV2Datagram::new(dgram, hdr)) as BoxDatagram)
            };
            if matches!(self.kind, OutboundKind::Direct | OutboundKind::Block) {
                fut.await
            } else {
                tokio::time::timeout(REMOTE_OUTBOUND_HANDSHAKE_TIMEOUT, fut)
                    .await
                    .map_err(|_| {
                        anyhow!(
                            "outbound '{}' ({}) connect_datagram handshake timed out after 15s",
                            self.name,
                            self.kind.as_str()
                        )
                    })?
            }
        })
    }
}

fn build_stream_transport_chain(
    raw: &RawOut,
    out_name: &str,
    kind: OutboundKind,
    server_addr: &TargetAddr,
    base_dialer: Arc<dyn OutboundConnector>,
) -> Result<(Arc<dyn OutboundConnector>, bool, String)> {
    let transport_kind = TransportKind::from_name(&raw.network)?;
    let has_reality = !raw.reality_public_key.trim().is_empty();
    //  (Trojan) & (AnyTLS): Trojan and AnyTLS always enable TLS by default,
    // regardless of whether `tls = true` or `sni` was explicitly specified in `routes.toml`.
    let use_tls =
        raw.tls || has_reality || matches!(kind, OutboundKind::Trojan | OutboundKind::AnyTls);

    if transport_kind == TransportKind::H2 && !use_tls {
        bail!("{} needs tls", transport_kind.as_str());
    }

    let sni_host = if !raw.sni.trim().is_empty() {
        raw.sni.trim().to_string()
    } else {
        raw.server.trim().to_string()
    };

    let mut layers: Vec<Arc<dyn OutboundTransportLayer>> = Vec::new();

    // Layer 1: REALITY uTLS or TLS 1.2/1.3 ( line 297141: `allow_insecure = raw.skip_cert_verify`)
    if has_reality {
        let (pk_str, inline_sid) = match raw.reality_public_key.trim().split_once(':') {
            Some((pk, sid)) => (pk.trim(), sid.trim()),
            None => (raw.reality_public_key.trim(), raw.short_id.trim()),
        };
        let reality_raw = RealityConfig {
            dest: format!("{sni_host}:443"),
            server_names: vec![sni_host.clone()],
            private_key: String::new(),
            public_key: pk_str.to_string(),
            short_ids: if inline_sid.is_empty() {
                Vec::new()
            } else {
                vec![inline_sid.to_string()]
            },
            spider_x: String::new(),
            fingerprint: "chrome".to_string(),
        };
        let r_cfg = RealityOutboundConfig::from_reality_config(&reality_raw)?;
        layers.push(Arc::new(RealityOutbound::new(r_cfg)));
    } else if use_tls {
        let alpn = match transport_kind {
            TransportKind::H2 | TransportKind::Grpc => vec!["h2".to_string()],
            TransportKind::Ws | TransportKind::Http => vec!["http/1.1".to_string()],
            _ => vec!["h2".to_string(), "http/1.1".to_string()],
        };
        let tls_out = TlsOutbound::new(TlsOutboundConfig {
            server_name: Some(sni_host.clone()),
            alpn,
            allow_insecure: raw.skip_cert_verify,
            extra_roots: Vec::new(),
        })?;
        layers.push(Arc::new(tls_out));
    }

    // Layer 2: Stream framing / obfuscation layer
    match transport_kind {
        TransportKind::Tcp | TransportKind::Udp => {
            if kind == OutboundKind::Shadowsocks && !raw.obfs.trim().is_empty() {
                let obfs_lower = raw.obfs.trim().to_ascii_lowercase();
                if obfs_lower != "plain" && obfs_lower != "none" {
                    let mode = SimpleObfsMode::from_name(&obfs_lower)?;
                    let host = if raw.obfs_param.trim().is_empty() {
                        sni_host.clone()
                    } else {
                        raw.obfs_param.trim().to_string()
                    };
                    layers.push(Arc::new(SimpleObfsOutbound::new(
                        SimpleObfsOutboundConfig {
                            mode,
                            host,
                            path: raw.ws_path.clone(),
                        },
                    )));
                }
            } else if kind == OutboundKind::Ssr && !raw.obfs.trim().is_empty() {
                let (obfs_kind, _) = SsrObfsKind::parse_name(&raw.obfs)?;
                if obfs_kind != SsrObfsKind::Plain {
                    let cipher_name = if raw.cipher.trim().is_empty() {
                        "aes-256-cfb"
                    } else {
                        raw.cipher.trim()
                    };
                    let key_len = SsrCipher::from_name(cipher_name)
                        .map(SsrCipher::node_key_len)
                        .unwrap_or(16)
                        .max(16);
                    let master_key = evp_bytes_to_key_md5(raw.password.as_bytes(), key_len);
                    let host = if raw.obfs_param.trim().is_empty() {
                        sni_host.clone()
                    } else {
                        raw.obfs_param.trim().to_string()
                    };
                    layers.push(Arc::new(SsrObfsOutbound::new(SsrObfsOutboundConfig {
                        kind: obfs_kind,
                        master_key,
                        host,
                        path: raw.ws_path.clone(),
                    })));
                }
            }
        }
        TransportKind::Ws => {
            let clean_path = strip_ws_ed_query(&raw.ws_path);
            layers.push(Arc::new(WsOutbound::new(WsOutboundConfig {
                path: clean_path,
                host: sni_host.clone(),
                ..WsOutboundConfig::default()
            })));
        }
        TransportKind::H2 => {
            layers.push(Arc::new(H2Outbound::new(H2OutboundConfig {
                path: raw.ws_path.clone(),
                host: sni_host.clone(),
                ..H2OutboundConfig::default()
            })));
        }
        TransportKind::Http => {
            layers.push(Arc::new(HttpOutbound::new(HttpOutboundConfig {
                path: raw.ws_path.clone(),
                host: sni_host.clone(),
                ..HttpOutboundConfig::default()
            })));
        }
        TransportKind::Grpc => {
            layers.push(Arc::new(GrpcOutbound::new(GrpcOutboundConfig {
                service_name: raw.service_name.clone(),
                authority: sni_host.clone(),
                ..GrpcOutboundConfig::default()
            })));
        }
        TransportKind::Xhttp => {
            let x_cfg = XhttpConfig {
                host: sni_host.clone(),
                path: raw.ws_path.clone(),
                mode: raw.xhttp_mode.clone(),
                extra: Default::default(),
                ..XhttpConfig::default()
            };
            layers.push(Arc::new(XhttpOutbound::new(
                x_cfg,
                XmuxPoolConfig::default(),
            )?));
        }
        TransportKind::Quic => {
            bail!("out '{out_name}': network='quic' is only valid with type='hysteria2'");
        }
    }

    let chain = OutboundChain::new(base_dialer, layers).with_server_target(server_addr.clone());
    Ok((Arc::new(chain), use_tls, sni_host))
}

fn strip_ws_ed_query(ws_path: &str) -> String {
    let trimmed = ws_path.trim();
    if trimmed.is_empty() {
        return "/".to_string();
    }
    let Some((base, query)) = trimmed.split_once('?') else {
        return trimmed.to_string();
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|kv| {
            let k = kv.split('=').next().unwrap_or("").trim();
            !k.eq_ignore_ascii_case("ed")
        })
        .collect();
    if kept.is_empty() {
        if base.is_empty() {
            "/".to_string()
        } else {
            base.to_string()
        }
    } else {
        format!("{base}?{}", kept.join("&"))
    }
}

/// Convenience helper constructing a standard global `DirectOutbound` from `Conf`.
pub fn build_global_direct_outbound(conf: &Conf) -> Arc<DirectOutbound> {
    Arc::new(DirectOutbound::from_options(
        conf.listen.tfo,
        conf.listen.mptcp,
        conf.listen.auto_out_ip,
        conf.dns.dns_strategy,
    ))
}

/// Constructs a global direct [`OutboundConnector`] wired to [`DnsResolver`] (`dns.yml`).
pub fn build_global_direct_outbound_with_dns(
    conf: &Conf,
    dns: Option<Arc<DnsResolver>>,
) -> Arc<dyn OutboundConnector> {
    Arc::new(DualSourceDialer::from_global_conf(conf, dns))
}

#[cfg(test)]
mod tests {
    use soga_config::{CliArgs, load_with_env};
    use soga_proxy::transport::proxy_protocol::{
        ParseStatus, try_parse_proxy_header, unwrap_udp_proxy_protocol,
    };
    use tokio::net::TcpListener;

    use super::*;
    use crate::dns::{DNS_QCLASS_IN, DNS_QTYPE_A, DnsResolver, skip_dns_name};
    use crate::route::out::PortField;
    use crate::rules::GeoStore;

    #[tokio::test]
    async fn test_dual_source_dialer_connect_datagram_multiplexes_ipv4_and_ipv6() {
        let echo_v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_v4 = echo_v4.local_addr().unwrap();
        let task_v4 = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (n, peer) = echo_v4.recv_from(&mut buf).await.unwrap();
            echo_v4.send_to(&buf[..n], peer).await.unwrap();
        });

        let maybe_v6 = UdpSocket::bind("[::1]:0").await;
        let conf = load_with_env(&CliArgs::default(), Some("nodes=ss:1"), &[]).unwrap();

        let raw = RawOut {
            name: "dual-direct".to_string(),
            out_type: "direct".to_string(),
            listen_ipv4: Some(Ipv4Addr::LOCALHOST),
            listen_ipv6: maybe_v6.as_ref().ok().map(|_| Ipv6Addr::LOCALHOST),
            ..RawOut::default()
        };

        let compiled = CompiledOutbound::build(&raw, 0, &conf).unwrap();
        let meta = ConnectionMeta::new("127.0.0.1:50000".parse().unwrap(), "udp");
        let dgram = compiled.connect_datagram(&meta).await.unwrap();

        dgram
            .send_to(b"hello-v4", &TargetAddr::from(addr_v4))
            .await
            .unwrap();
        let (rep4, src4) = dgram.recv_from().await.unwrap();
        assert_eq!(rep4.as_ref(), b"hello-v4");
        assert_eq!(src4, TargetAddr::from(addr_v4));
        task_v4.await.unwrap();

        if let Ok(echo_v6) = maybe_v6 {
            let addr_v6 = echo_v6.local_addr().unwrap();
            let task_v6 = tokio::spawn(async move {
                let mut buf = [0u8; 128];
                let (n, peer) = echo_v6.recv_from(&mut buf).await.unwrap();
                echo_v6.send_to(&buf[..n], peer).await.unwrap();
            });

            dgram
                .send_to(b"hello-v6", &TargetAddr::from(addr_v6))
                .await
                .unwrap();
            let (rep6, src6) = dgram.recv_from().await.unwrap();
            assert_eq!(rep6.as_ref(), b"hello-v6");
            assert_eq!(src6, TargetAddr::from(addr_v6));
            task_v6.await.unwrap();
        }
    }

    #[test]
    fn test_compiled_outbound_builds_hy2_up_mbps_vless_xudp_and_vmess_alter_id() {
        let conf = load_with_env(&CliArgs::default(), Some("nodes=vless:1"), &[]).unwrap();

        let hy_raw = RawOut {
            name: "hy2-bw".to_string(),
            out_type: "hysteria2".to_string(),
            server: "198.51.100.10".to_string(),
            port: PortField::Single(8443),
            password: "secret".to_string(),
            skip_cert_verify: true,
            up_mbps: 50,
            down_mbps: 200,
            ..RawOut::default()
        };
        let hy = CompiledOutbound::build(&hy_raw, 0, &conf).unwrap();
        assert_eq!(hy.kind(), OutboundKind::Hysteria2);
        assert!(hy.uses_tls());
        assert!(hy.skip_cert_verify());
        assert_eq!(hy.sni(), Some("198.51.100.10"));

        let vless_raw = RawOut {
            name: "vless-xudp".to_string(),
            out_type: "vless".to_string(),
            server: "198.51.100.11".to_string(),
            port: PortField::Single(443),
            uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".to_string(),
            flow: "xtls-rprx-vision".to_string(),
            xudp: true,
            ..RawOut::default()
        };
        let vless = CompiledOutbound::build(&vless_raw, 1, &conf).unwrap();
        assert_eq!(vless.kind(), OutboundKind::Vless);

        let vmess_raw = RawOut {
            name: "vmess-aid".to_string(),
            out_type: "vmess".to_string(),
            server: "198.51.100.12".to_string(),
            port: PortField::Single(443),
            uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".to_string(),
            alter_id: 16,
            ..RawOut::default()
        };
        let vmess = CompiledOutbound::build(&vmess_raw, 2, &conf).unwrap();
        assert_eq!(vmess.kind(), OutboundKind::Vmess);
    }

    #[test]
    fn test_trojan_and_anytls_enable_default_tls_and_sni_fallback() {
        let conf = load_with_env(&CliArgs::default(), Some("nodes=trojan:1"), &[]).unwrap();

        // `trojan` without `tls = true` or `sni` over `tcp` AND over `ws` must enable TLS with SNI = `server`
        for net in ["tcp", "ws", "h2", "grpc"] {
            let trojan_raw = RawOut {
                name: format!("trojan-{net}"),
                out_type: "trojan".to_string(),
                server: "trojan-edge.example.com".to_string(),
                port: PortField::Single(443),
                password: "pw".to_string(),
                network: net.to_string(),
                tls: false,
                skip_cert_verify: true,
                ..RawOut::default()
            };
            let built = CompiledOutbound::build(&trojan_raw, 0, &conf).unwrap();
            assert!(built.uses_tls(), "trojan over {net} must default to TLS");
            assert!(built.skip_cert_verify());
            assert_eq!(built.sni(), Some("trojan-edge.example.com"));
        }

        // `anytls` without `tls = true` or `sni` must also enable TLS with SNI = `server`
        let anytls_raw = RawOut {
            name: "anytls-default-tls".to_string(),
            out_type: "anytls".to_string(),
            server: "anytls-edge.example.com".to_string(),
            port: PortField::Single(443),
            password: "pw".to_string(),
            tls: false,
            skip_cert_verify: true,
            ..RawOut::default()
        };
        let anytls = CompiledOutbound::build(&anytls_raw, 1, &conf).unwrap();
        assert!(anytls.uses_tls());
        assert!(anytls.skip_cert_verify());
        assert_eq!(anytls.sni(), Some("anytls-edge.example.com"));
    }

    #[tokio::test]
    async fn test_redirect_tcp_proxy_protocol_and_udp_reply_source_restoration_plus_udp_ppv2() {
        let conf = load_with_env(&CliArgs::default(), Some("nodes=ss:1"), &[]).unwrap();

        // 1. `redirect` TCP with `send_tcp_proxy_protocol = 2` (from `true`) writes PPv2 header
        let tcp_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_srv_addr = tcp_srv.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let (mut sock, _) = tcp_srv.accept().await.unwrap();
            let mut buf = Vec::new();
            sock.read_to_end(&mut buf).await.unwrap();
            buf
        });

        let redir_tcp_raw = RawOut {
            name: "redir-pp".to_string(),
            out_type: "redirect".to_string(),
            server: "127.0.0.1".to_string(),
            port: PortField::Single(tcp_srv_addr.port()),
            send_tcp_proxy_protocol: 2,
            ..RawOut::default()
        };
        let redir_tcp = CompiledOutbound::build(&redir_tcp_raw, 0, &conf).unwrap();
        let client_peer: SocketAddr = "198.51.100.88:54321".parse().unwrap();
        let local_in: SocketAddr = "203.0.113.10:8443".parse().unwrap();
        let mut meta = ConnectionMeta::new(client_peer, "tcp");
        meta.local_addr = Some(local_in);

        let mut stream = redir_tcp
            .connect_stream(&TargetAddr::new("original.example.com", 443), &meta)
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        drop(stream);

        let received = srv_task.await.unwrap();
        let ParseStatus::Complete { header, consumed } = try_parse_proxy_header(&received).unwrap()
        else {
            panic!("expected PPv2 header on redirected TCP stream");
        };
        assert_eq!(header.version, ProxyProtocolVersion::V2);
        assert!(!header.is_udp);
        assert_eq!(header.source, Some(client_peer));
        assert_eq!(header.destination, Some(local_in));
        assert_eq!(&received[consumed..], b"ping");

        // 2. `redirect` UDP with `send_udp_proxy_protocol = true` encapsulates PPv2 on outer UDP packet
        //    AND restores the client's requested `TargetAddr` on `recv_from`!
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_srv_addr = udp_srv.local_addr().unwrap();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            // Packet 1 carries PPv2 UDP header
            let (n1, peer1) = udp_srv.recv_from(&mut buf).await.unwrap();
            let (pp_hdr, body1) = unwrap_udp_proxy_protocol(&buf[..n1], true).unwrap();
            let hdr = pp_hdr.expect("first packet must carry PPv2 UDP header");
            assert!(hdr.is_udp);
            assert_eq!(hdr.source, Some(client_peer));
            udp_srv.send_to(body1, peer1).await.unwrap();

            // Packet 2 has raw payload (PPv2 sent only on first packet per)
            let (n2, peer2) = udp_srv.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n2], b"pkt-2");
            udp_srv.send_to(&buf[..n2], peer2).await.unwrap();
        });

        let redir_udp_raw = RawOut {
            name: "redir-udp".to_string(),
            out_type: "redirect".to_string(),
            server: "127.0.0.1".to_string(),
            port: PortField::Single(udp_srv_addr.port()),
            send_udp_proxy_protocol: true,
            ..RawOut::default()
        };
        let redir_udp = CompiledOutbound::build(&redir_udp_raw, 1, &conf).unwrap();
        let mut udp_meta = ConnectionMeta::new(client_peer, "udp");
        udp_meta.local_addr = Some(local_in);
        let dgram = redir_udp.connect_datagram(&udp_meta).await.unwrap();

        let orig_target = TargetAddr::new("8.8.8.8", 53);
        dgram.send_to(b"pkt-1", &orig_target).await.unwrap();
        let (rep1, restored_src1) = dgram.recv_from().await.unwrap();
        assert_eq!(rep1.as_ref(), b"pkt-1");
        assert_eq!(restored_src1, orig_target);

        dgram.send_to(b"pkt-2", &orig_target).await.unwrap();
        let (rep2, restored_src2) = dgram.recv_from().await.unwrap();
        assert_eq!(rep2.as_ref(), b"pkt-2");
        assert_eq!(restored_src2, orig_target);

        udp_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_proxy_server_domain_resolves_through_injected_dns_resolver() {
        // Spin up a mock UDP DNS server answering `proxy-upstream.soga.internal -> 127.0.0.1`
        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_port = dns_sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
                let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
                let q_end = skip_dns_name(&buf[..n], 12).unwrap() + 4;
                let mut out = BytesMut::with_capacity(64);
                out.put_u16(tx_id);
                out.put_u16(0x8180);
                out.put_u16(1);
                out.put_u16(1);
                out.put_u16(0);
                out.put_u16(0);
                out.put_slice(&buf[12..q_end]);
                out.put_u16(0xC00C);
                out.put_u16(DNS_QTYPE_A);
                out.put_u16(DNS_QCLASS_IN);
                out.put_u32(60);
                out.put_u16(4);
                out.put_slice(&Ipv4Addr::LOCALHOST.octets());
                let _ = dns_sock.send_to(&out, peer).await;
            }
        });

        let conf = load_with_env(&CliArgs::default(), Some("nodes=ss:1"), &[]).unwrap();
        let geo = GeoStore::from_in_memory(None, None).unwrap();
        let dns = DnsResolver::new(&conf, geo);
        let yaml = format!(
            "\"udp://127.0.0.1:{dns_port}\":\n  strategy: ipv4_only\n  rules:\n    - \"domain:soga.internal\"\n"
        );
        dns.reload_dns_yaml_bytes(yaml.as_bytes()).unwrap();

        // Start a minimal HTTP CONNECT proxy listener on 127.0.0.1:0
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let proxy_task = tokio::spawn(async move {
            let (mut s, _) = proxy_listener.accept().await.unwrap();
            let mut req = [0u8; 256];
            let n = s.read(&mut req).await.unwrap();
            assert!(std::str::from_utf8(&req[..n]).unwrap().starts_with("CONNECT "));
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut body = [0u8; 4];
            s.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"test");
        });

        // `server = "proxy-upstream.soga.internal"` does not exist in OS DNS — only `dns.yml` can resolve it!
        let http_out_raw = RawOut {
            name: "split-dns-http-proxy".to_string(),
            out_type: "http".to_string(),
            server: "proxy-upstream.soga.internal".to_string(),
            port: PortField::Single(proxy_port),
            ..RawOut::default()
        };
        let compiled =
            CompiledOutbound::build_with_dns(&http_out_raw, 0, &conf, Some(dns)).unwrap();
        let meta = ConnectionMeta::new("198.51.100.1:40000".parse().unwrap(), "tcp");
        let mut tunneled = compiled
            .connect_stream(&TargetAddr::new("target.example.org", 80), &meta)
            .await
            .unwrap();
        tunneled.write_all(b"test").await.unwrap();
        tunneled.flush().await.unwrap();
        proxy_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_socks5_and_mieru_udp_outbounds_resolve_server_via_dns_and_relay_datagrams() {
        use soga_proxy::protocol::mieru::{MieruInbound, MieruInboundConfig};
        use soga_proxy::protocol::socks::{Socks5Inbound, Socks5InboundConfig};
        use soga_proxy::{InboundOutcome, InboundProtocolHandler, ProxyUser};

        tokio::time::timeout(Duration::from_secs(15), async {
            // 1. Mock UDP DNS server answering `*.soga.internal -> 127.0.0.1`
            let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let dns_port = dns_sock.local_addr().unwrap().port();
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
                    let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
                    let q_end = skip_dns_name(&buf[..n], 12).unwrap() + 4;
                    let mut out = BytesMut::with_capacity(64);
                    out.put_u16(tx_id);
                    out.put_u16(0x8180);
                    out.put_u16(1);
                    out.put_u16(1);
                    out.put_u16(0);
                    out.put_u16(0);
                    out.put_slice(&buf[12..q_end]);
                    out.put_u16(0xC00C);
                    out.put_u16(DNS_QTYPE_A);
                    out.put_u16(DNS_QCLASS_IN);
                    out.put_u32(60);
                    out.put_u16(4);
                    out.put_slice(&Ipv4Addr::LOCALHOST.octets());
                    let _ = dns_sock.send_to(&out, peer).await;
                }
            });

            let conf = load_with_env(&CliArgs::default(), Some("nodes=ss:1"), &[]).unwrap();
            let geo = GeoStore::from_in_memory(None, None).unwrap();
            let dns = DnsResolver::new(&conf, geo);
            let yaml = format!(
                "\"udp://127.0.0.1:{dns_port}\":\n  strategy: ipv4_only\n  rules:\n    - \"domain:soga.internal\"\n"
            );
            dns.reload_dns_yaml_bytes(yaml.as_bytes()).unwrap();

            // 2. Local shared-port SOCKS5 server accepting `UDP ASSOCIATE`
            let users = vec![ProxyUser {
                id: 7,
                speed_limit_bps: 0,
                device_limit: 0,
                tcp_limit: 0,
                credential: PanelCredential::UserPass {
                    username: "u1".to_string(),
                    password: "p1".to_string(),
                },
            }];
            let mut socks_in_cfg = Socks5InboundConfig::open_default();
            socks_in_cfg.udp_bind_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
            let socks_in = Arc::new(Socks5Inbound::new(socks_in_cfg, &users));
            let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let socks_addr = socks_listener.local_addr().unwrap();
            let socks_udp = UdpSocket::bind(socks_addr).await.unwrap();

            let socks_in_tcp = Arc::clone(&socks_in);
            let socks_ctrl_srv = tokio::spawn(async move {
                let (sock, peer) = socks_listener.accept().await.unwrap();
                let mut m = ConnectionMeta::new(peer, "tcp");
                m.local_addr = Some(socks_addr);
                let outcome = socks_in_tcp.handle_stream(Box::new(sock), m).await.unwrap();
                assert!(matches!(outcome, InboundOutcome::Drained));
            });

            let socks_in_udp = Arc::clone(&socks_in);
            let socks_udp_srv = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let (n, peer) = socks_udp.recv_from(&mut buf).await.unwrap();
                let (dst, payload, uid) =
                    socks_in_udp.decode_udp_packet(&buf[..n], peer.ip()).unwrap();
                assert_eq!(uid, Some(7));
                let resp = socks_in_udp.encode_udp_packet(&dst, &payload).unwrap();
                socks_udp.send_to(&resp, peer).await.unwrap();
            });

            let socks_raw = RawOut {
                name: "socks-udp-dns".to_string(),
                out_type: "socks".to_string(),
                server: "socks-node.soga.internal".to_string(),
                port: PortField::Single(socks_addr.port()),
                username: "u1".to_string(),
                password: "p1".to_string(),
                listen: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                listen_strategy: "ipv6_first".to_string(), // single-stack IPv4 must override ipv6_first!
                ..RawOut::default()
            };
            let socks_out =
                CompiledOutbound::build_with_dns(&socks_raw, 0, &conf, Some(Arc::clone(&dns)))
                    .unwrap();
            let meta = ConnectionMeta::new("198.51.100.2:41000".parse().unwrap(), "udp");
            let socks_dgram = socks_out.connect_datagram(&meta).await.unwrap();
            let target = TargetAddr::new("1.1.1.1", 53);
            socks_dgram.send_to(b"socks-udp-ok", &target).await.unwrap();
            let (rep, rep_src) = socks_dgram.recv_from().await.unwrap();
            assert_eq!(rep.as_ref(), b"socks-udp-ok");
            assert_eq!(rep_src, target);
            drop(socks_dgram);
            socks_udp_srv.await.unwrap();
            socks_ctrl_srv.await.unwrap();

            // 3. Local Mieru v3 UDP server accepting UDP session over split-DNS domain
            let mieru_in = Arc::new(MieruInbound::new(
                MieruInboundConfig {
                    transport: MieruTransport::Udp,
                    ..MieruInboundConfig::default()
                },
                &users,
            ));
            let (bound_addrs, mut out_rx, mut guard) = mieru_in
                .start_udp_only_listeners(IpAddr::V4(Ipv4Addr::LOCALHOST), &[0])
                .await
                .unwrap();
            let mieru_port = bound_addrs[0].port();
            let mieru_srv = tokio::spawn(async move {
                if let Some(InboundOutcome::Datagram { datagram, .. }) = out_rx.recv().await {
                    let (pkt, dst) = datagram.recv_from().await.unwrap();
                    datagram.send_to(&pkt, &dst).await.unwrap();
                } else {
                    panic!("expected Mieru UDP datagram session");
                }
            });

            let mieru_raw = RawOut {
                name: "mieru-udp-dns".to_string(),
                out_type: "mieru".to_string(),
                server: "mieru-node.soga.internal".to_string(),
                port: PortField::Single(mieru_port),
                network: "udp".to_string(),
                username: "u1".to_string(),
                password: "p1".to_string(),
                ..RawOut::default()
            };
            let mieru_out =
                CompiledOutbound::build_with_dns(&mieru_raw, 1, &conf, Some(dns)).unwrap();
            let mieru_dgram = mieru_out.connect_datagram(&meta).await.unwrap();
            mieru_dgram.send_to(b"mieru-udp-ok", &target).await.unwrap();
            let (m_rep, m_src) = mieru_dgram.recv_from().await.unwrap();
            assert_eq!(m_rep.as_ref(), b"mieru-udp-ok");
            assert_eq!(m_src, target);
            mieru_srv.await.unwrap();
            drop(mieru_dgram);
            drop(mieru_out);
            guard.shutdown().await;
        })
        .await
        .expect("socks5 + mieru udp dns test timed out");
    }

    #[tokio::test]
    async fn test_direct_outbound_with_server_restores_udp_reply_source_addr() {
        let conf = load_with_env(&CliArgs::default(), Some("nodes=ss:1"), &[]).unwrap();
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_port = udp_srv.local_addr().unwrap().port();
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            for _ in 0..2 {
                let (n, peer) = udp_srv.recv_from(&mut buf).await.unwrap();
                udp_srv.send_to(&buf[..n], peer).await.unwrap();
            }
        });

        let meta = ConnectionMeta::new("198.51.100.5:42000".parse().unwrap(), "udp");

        // 1. `type = "direct"` with `server` + `port > 0` (`FixedOutbound`)
        let raw_fixed = RawOut {
            name: "direct-fixed-dns".to_string(),
            out_type: "direct".to_string(),
            server: "127.0.0.1".to_string(),
            port: PortField::Single(srv_port),
            ..RawOut::default()
        };
        let out_fixed = CompiledOutbound::build(&raw_fixed, 0, &conf).unwrap();
        assert!(out_fixed.has_fixed_or_redirect_server());
        assert!(!CompiledOutbound::builtin_direct(&conf, None).has_fixed_or_redirect_server());
        let dgram_fixed = out_fixed.connect_datagram(&meta).await.unwrap();
        let orig1 = TargetAddr::new("8.8.8.8", 53);
        dgram_fixed.send_to(b"fixed-q", &orig1).await.unwrap();
        let (rep1, src1) = dgram_fixed.recv_from().await.unwrap();
        assert_eq!(rep1.as_ref(), b"fixed-q");
        assert_eq!(src1, orig1);

        // 2. `type = "direct"` with `server` and `port = 0` (`RedirectOutbound` preserving port)
        let raw_redir = RawOut {
            name: "direct-host-redir".to_string(),
            out_type: "direct".to_string(),
            server: "127.0.0.1".to_string(),
            port: PortField::Single(0),
            ..RawOut::default()
        };
        let out_redir = CompiledOutbound::build(&raw_redir, 1, &conf).unwrap();
        let dgram_redir = out_redir.connect_datagram(&meta).await.unwrap();
        let orig2 = TargetAddr::new("9.9.9.9", srv_port);
        dgram_redir.send_to(b"redir-q", &orig2).await.unwrap();
        let (rep2, src2) = dgram_redir.recv_from().await.unwrap();
        assert_eq!(rep2.as_ref(), b"redir-q");
        assert_eq!(src2, orig2);

        srv_task.await.unwrap();
    }

    #[test]
    fn test_q4_malformed_ssr_protocol_param_fallback_and_q6_quic_tls13_aliases() {
        let conf = load_with_env(&CliArgs::default(), Some("nodes=ss:1"), &[]).unwrap();
        let raw_ssr = RawOut {
            name: "ssr-bad-param".to_string(),
            out_type: "ssr".to_string(),
            server: "127.0.0.1".to_string(),
            port: PortField::Single(8388),
            cipher: "aes-128-cfb".to_string(),
            password: "node-secret".to_string(),
            protocol: "auth_chain_b".to_string(),
            protocol_param: "malformed_without_colon".to_string(),
            obfs: "tls1.2_ticket_auth".to_string(),
            ..RawOut::default()
        };
        let built = CompiledOutbound::build(&raw_ssr, 0, &conf)
            .expect("malformed SSR protocol_param must fall back without invalidating routes.toml (Q4)");
        assert_eq!(built.name(), "ssr-bad-param");

        // `Q6`: `tls_max_version = "tls1.3"` and `"TLS1.3"` must be accepted for Hysteria2 / QUIC!
        for ok_ver in ["1.3", "tls1.3", "TLS1.3"] {
            let c = load_with_env(
                &CliArgs::default(),
                Some(&format!("nodes=hysteria:1\ntls_max_version={ok_ver}")),
                &[],
            )
            .unwrap();
            let rcgen::CertifiedKey { cert, signing_key } =
                rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
            let mat = Arc::new(
                crate::cert::ResolvedTlsMaterial::from_pem_str(
                    &cert.pem(),
                    &signing_key.serialize_pem(),
                )
                .unwrap(),
            );
            let mut pnode = soga_panel::PanelNodeConfig::new(soga_config::ServerType::Hysteria, 443);
            pnode.tls_mode = soga_proxy::TlsMode::Tls;
            crate::inbound::prevalidate_node_inbound_config(
                soga_config::NodeSpec::new(1, soga_config::ServerType::Hysteria),
                &c,
                &pnode,
                &[],
                Some(&mat),
            )
            .unwrap_or_else(|e| panic!("tls_max_version={ok_ver} must be accepted (Q6): {e}"));
        }

        // Hysteria2 and Mieru outbounds must ignore `send_tcp_proxy_protocol` instead of injecting PP inside the tunnel.
        for (otype, net) in [("hysteria2", ""), ("mieru", "tcp"), ("mieru", "udp")] {
            let raw_tunnel = RawOut {
                name: format!("{otype}-{net}-pp"),
                out_type: otype.to_string(),
                server: "127.0.0.1".to_string(),
                port: PortField::Single(8443),
                username: "u1".to_string(),
                password: "pw1".to_string(),
                network: net.to_string(),
                send_tcp_proxy_protocol: 2,
                send_udp_proxy_protocol: true,
                ..RawOut::default()
            };
            let built_tunnel = CompiledOutbound::build(&raw_tunnel, 0, &conf).unwrap();
            assert!(
                built_tunnel.send_tcp_pp.is_none(),
                "{otype} ({net}) outbound must not send inner TCP Proxy Protocol to target website"
            );
            assert!(!built_tunnel.send_udp_ppv2);
        }
    }
}
