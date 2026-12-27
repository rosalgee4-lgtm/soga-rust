pub mod closed;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use hashbrown::HashMap;
use parking_lot::Mutex;
use soga_config::{Conf, DnsStrategy, NodeSpec, ServerType};
use soga_proxy::mux::{accept_uot_stream, detect_uot_destination};
use soga_proxy::outbound::{Dialer, DialerConfig};
use soga_proxy::{
    BoxDatagram, BoxStream, ConnectionMeta, InboundOutcome, TargetAddr, TargetHost, canonical_ip,
};
use tokio_util::sync::CancellationToken;
use tracing::debug;

pub use closed::ClosedGuard;

use crate::access_log::{AccessLogCloseReason, AccessLogHub, AccessLogSessionGuard};
use crate::audit::{AuditEngine, AuditRequest, AuditVerdict};
use crate::ip_cache::IpCacheManager;
use crate::limit::NodeLimiters;
use crate::relay::copy_bidirectional_adaptive;
use crate::route::Router;
use crate::sniff::{SniffConfig, UdpSessionSniffer, sniff_stream};
use crate::udp::{ActivityTimer, UdpPacketDecision, UdpSession};
use crate::user::CoreUserStore;

#[derive(Clone, Debug)]
struct DispatchPolicy {
    tcp_timeout: Option<Duration>,
    udp_timeout: Duration,
    sniff: SniffConfig,
    fallback_dialer: Dialer,
}

impl DispatchPolicy {
    fn from_conf(conf: &Conf, node_forbidden_bt: bool) -> Self {
        // with `<= 0` disabling idle timeout (`None`).
        let tcp_timeout = if conf.listen.tcp_timeout > 0 {
            Some(Duration::from_secs(
                (conf.listen.tcp_timeout as u64).saturating_mul(60),
            ))
        } else {
            None
        };
        let udp_mins = conf.listen.udp_timeout.max(1) as u64;
        let udp_timeout = Duration::from_secs(udp_mins.saturating_mul(60));
        let sniff = SniffConfig::from_audit_conf(&conf.audit_sniff, node_forbidden_bt);

        let mut fb_cfg = DialerConfig::default();
        fb_cfg.tcp_opts.tfo = conf.listen.tfo;
        fb_cfg.tcp_opts.mptcp = conf.listen.mptcp;
        fb_cfg.dns_strategy = conf.dns.dns_strategy;

        Self {
            tcp_timeout,
            udp_timeout,
            sniff,
            fallback_dialer: Dialer::new(fb_cfg),
        }
    }
}

fn outcome_user_id(outcome: &InboundOutcome) -> Option<u32> {
    match outcome {
        InboundOutcome::Stream { meta, .. }
        | InboundOutcome::Datagram { meta, .. }
        | InboundOutcome::Fallback { meta, .. } => meta.user_id,
        InboundOutcome::Drained | InboundOutcome::MultiplexedSessions { .. } => None,
    }
}

#[inline]
fn canonical_target_addr(addr: &TargetAddr) -> TargetAddr {
    match &addr.host {
        TargetHost::Ip(ip) => TargetAddr::new(canonical_ip(*ip), addr.port),
        TargetHost::Domain(dom) => TargetAddr::new(dom.to_ascii_lowercase().as_str(), addr.port),
    }
}

fn order_ips_for_strategy(ips: &[IpAddr], strategy: DnsStrategy) -> Vec<IpAddr> {
    match strategy {
        DnsStrategy::Ipv6Only => ips.iter().copied().filter(IpAddr::is_ipv6).collect(),
        DnsStrategy::Ipv4Only => ips.iter().copied().filter(IpAddr::is_ipv4).collect(),
        DnsStrategy::Ipv6First => {
            let mut out = Vec::with_capacity(ips.len());
            out.extend(ips.iter().copied().filter(IpAddr::is_ipv6));
            out.extend(ips.iter().copied().filter(IpAddr::is_ipv4));
            out
        }
        DnsStrategy::Ipv4First => {
            let mut out = Vec::with_capacity(ips.len());
            out.extend(ips.iter().copied().filter(IpAddr::is_ipv4));
            out.extend(ips.iter().copied().filter(IpAddr::is_ipv6));
            out
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_udp_target(
    audit: &AuditEngine,
    user_id: Option<u32>,
    real_ip: IpAddr,
    target: &TargetAddr,
    sniffed_domain: Option<&str>,
    sniff_protocol: Option<&str>,
    is_bittorrent: bool,
    payload: &[u8],
    use_direct_target_dial: bool,
    direct_dns_strategy: DnsStrategy,
    global_dns_strategy: DnsStrategy,
) -> AuditVerdict {
    let initial = audit
        .evaluate(&AuditRequest {
            user_id,
            client_ip: Some(real_ip),
            target,
            sniffed_domain,
            sniff_protocol,
            is_bittorrent,
            is_udp: true,
            payload: Some(payload),
            dns_strategy_override: None,
        })
        .await;

    let AuditVerdict::Allow { resolved_ips } = initial else {
        return initial;
    };

    if !use_direct_target_dial {
        return AuditVerdict::Allow { resolved_ips };
    }

    let mut base_ips = resolved_ips;
    if base_ips.is_empty()
        && let Some(lit_ip) = target.host.as_ip()
    {
        base_ips.push(lit_ip);
    }

    let filtered = order_ips_for_strategy(&base_ips, direct_dns_strategy);
    let needs_override_resolve = target.host.as_domain().is_some()
        && (filtered.is_empty()
            || (direct_dns_strategy == DnsStrategy::Ipv6First
                && !base_ips.iter().any(IpAddr::is_ipv6)
                && global_dns_strategy == DnsStrategy::Ipv4Only)
            || (direct_dns_strategy == DnsStrategy::Ipv4First
                && !base_ips.iter().any(IpAddr::is_ipv4)
                && global_dns_strategy == DnsStrategy::Ipv6Only));

    if needs_override_resolve {
        match audit
            .evaluate(&AuditRequest {
                user_id,
                client_ip: Some(real_ip),
                target,
                sniffed_domain,
                sniff_protocol,
                is_bittorrent,
                is_udp: true,
                payload: Some(payload),
                dns_strategy_override: Some(direct_dns_strategy),
            })
            .await
        {
            AuditVerdict::Allow {
                resolved_ips: extra_ips,
            } => {
                for ip in extra_ips {
                    if !base_ips.contains(&ip) {
                        base_ips.push(ip);
                    }
                }
            }
            reject @ AuditVerdict::Reject(_) => return reject,
        }
    }

    AuditVerdict::Allow {
        resolved_ips: base_ips,
    }
}

///
/// Orchestrates:
/// 1. `IpCacheManager` source-IP -> user hint recording
/// 2. Sing-box `UoT` (`sp.udp-over-tcp.arpa` / `sp.v2.udp-over-tcp.arpa`) upgrade
/// 3. `NodeLimiters` connection/device admission + `ClosedGuard` RAII lifecycle + rate-limiter wrapping
/// 4. Non-destructive TCP (`PrefixedStream`) & UDP (`QUIC v1/v2/draft-29` + `BitTorrent`) sniffing + `sniff_redirect`
/// 5. 7-stage `AuditEngine` evaluation & DNS resolution
/// 6. `Router` outbound selection & dialing
/// 7. `AccessLogHub` telemetry recording
/// 8. Adaptive `copy_bidirectional_adaptive` (`4 KiB -> 16,000 B`, `30s` idle shrink) / stackless `UdpSession` relay
pub struct Dispatcher {
    spec: NodeSpec,
    policy: ArcSwap<DispatchPolicy>,
    user_store: Arc<CoreUserStore>,
    ip_cache: Arc<IpCacheManager>,
    limiters: Arc<NodeLimiters>,
    audit: Arc<AuditEngine>,
    router: Arc<Router>,
    access_log: Arc<AccessLogHub>,
    cancel: CancellationToken,
}

impl std::fmt::Debug for Dispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dispatcher")
            .field("spec", &self.spec)
            .finish()
    }
}

impl Dispatcher {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        spec: NodeSpec,
        conf: &Conf,
        node_forbidden_bt: bool,
        user_store: Arc<CoreUserStore>,
        ip_cache: Arc<IpCacheManager>,
        limiters: Arc<NodeLimiters>,
        audit: Arc<AuditEngine>,
        router: Arc<Router>,
        access_log: Arc<AccessLogHub>,
        cancel: CancellationToken,
    ) -> Arc<Self> {
        Arc::new(Self {
            spec,
            policy: ArcSwap::from_pointee(DispatchPolicy::from_conf(conf, node_forbidden_bt)),
            user_store,
            ip_cache,
            limiters,
            audit,
            router,
            access_log,
            cancel,
        })
    }

    pub fn update_policy(&self, conf: &Conf, node_forbidden_bt: bool) {
        self.policy
            .store(Arc::new(DispatchPolicy::from_conf(conf, node_forbidden_bt)));
    }

    /// Entry point driving any [`InboundOutcome`] produced by an inbound listener or protocol handler.
    pub async fn dispatch(self: &Arc<Self>, outcome: InboundOutcome) {
        match outcome {
            InboundOutcome::Drained => {}

            InboundOutcome::MultiplexedSessions { mut sessions } => {
                let mut observed_user_cancel: Option<CancellationToken> = None;
                loop {
                    let user_cancelled_fut = async {
                        match &observed_user_cancel {
                            Some(tok) => tok.cancelled().await,
                            None => std::future::pending::<()>().await,
                        }
                    };

                    let maybe_sub = tokio::select! {
                        biased;
                        _ = self.cancel.cancelled() => None,
                        _ = user_cancelled_fut => None,
                        item = sessions.recv() => item,
                    };
                    let Some(sub_outcome) = maybe_sub else {
                        break;
                    };

                    if observed_user_cancel.is_none()
                        && let Some(uid) = outcome_user_id(&sub_outcome)
                    {
                        match self.user_store.user_cancel_token(uid) {
                            Some(tok) if !tok.is_cancelled() => {
                                observed_user_cancel = Some(tok);
                            }
                            _ => break,
                        }
                    }

                    let this = Arc::clone(self);
                    tokio::spawn(async move {
                        this.dispatch_boxed(sub_outcome).await;
                    });
                }
            }

            InboundOutcome::Fallback {
                stream,
                meta,
                fallback_target,
            } => {
                self.handle_fallback(stream, meta, fallback_target).await;
            }

            InboundOutcome::Stream { stream, meta } => {
                self.handle_stream(stream, meta).await;
            }

            InboundOutcome::Datagram { datagram, meta } => {
                self.handle_datagram(datagram, meta).await;
            }
        }
    }

    pub fn dispatch_boxed(self: Arc<Self>, outcome: InboundOutcome) -> soga_proxy::BoxFuture<'static, ()> {
        Box::pin(async move {
            self.dispatch(outcome).await;
        })
    }

    async fn handle_fallback(
        &self,
        mut client_stream: BoxStream,
        meta: ConnectionMeta,
        fallback_target: TargetAddr,
    ) {
        let policy = self.policy.load_full();
        let Ok(mut backend) = policy
            .fallback_dialer
            .dial_tcp(&fallback_target, Some(&meta))
            .await
        else {
            return;
        };

        let _ = copy_bidirectional_adaptive(
            &mut client_stream,
            &mut backend,
            policy.tcp_timeout,
            |_| {},
            |_| {},
        )
        .await;
    }

    async fn handle_stream(self: &Arc<Self>, mut stream: BoxStream, mut meta: ConnectionMeta) {
        let peer_ip = canonical_ip(meta.peer_addr.ip());
        let real_ip = meta.effective_client_ip();

        let user_cancel = if let Some(uid) = meta.user_id {
            let Some(tok) = self.user_store.user_cancel_token(uid) else {
                return;
            };
            if tok.is_cancelled() {
                return;
            }
            self.ip_cache.record(real_ip, uid);
            Some(tok)
        } else {
            None
        };

        let Some(orig_target) = meta.target.clone() else {
            return;
        };

        // 1. Check Sing-box UDP-over-TCP (`sp.udp-over-tcp.arpa` v1 or `sp.v2.udp-over-tcp.arpa` v2)
        if let Some(uot_ver) = detect_uot_destination(&orig_target) {
            if let Ok((uot_dgram, initial_target)) = accept_uot_stream(stream, uot_ver).await {
                meta.network = "udp";
                meta.target = initial_target;
                self.handle_datagram(uot_dgram, meta).await;
            }
            return;
        }

        let policy = self.policy.load_full();

        // 3. Connection & device limit check + RAII `ClosedGuard` construction
        let permit = if let Some(uid) = meta.user_id {
            match self.limiters.try_acquire_connection_with_cid(
                uid,
                peer_ip,
                real_ip,
                true,
                meta.ssr_client_id,
            ) {
                Ok(p) => Some(p),
                Err(reason) => {
                    debug!(
                        node = %self.spec,
                        user_id = uid,
                        ip = %real_ip,
                        reason = %reason,
                        "rejected TCP connection due to user/node limit"
                    );
                    return;
                }
            }
        } else {
            None
        };

        let guard = ClosedGuard::new(
            permit,
            Arc::clone(&self.user_store),
            Arc::clone(&self.limiters),
            meta.user_id,
            peer_ip,
            real_ip,
        )
        .with_ssr_cid(meta.ssr_client_id)
        .with_skip_traffic_accounting(meta.skip_traffic_accounting);

        // 4. Non-destructive first-packet TCP sniffing (`PrefixedStream` zero-byte-loss replay)
        let (sniff_res, next_stream) = sniff_stream(stream, &policy.sniff).await;
        stream = next_stream;

        if let Some(ref dom) = sniff_res.domain {
            meta.sniffed_host = Some(dom.clone());
        }

        let mut effective_target = orig_target.clone();
        if policy.sniff.sniff_redirect
            && let Some(ref dom) = sniff_res.domain
            && !dom.is_empty()
        {
            effective_target.host = TargetHost::Domain(dom.clone());
        }

        // 5. 7-stage ordered Audit & DNS resolution pipeline
        let verdict = self
            .audit
            .evaluate(&AuditRequest {
                user_id: meta.user_id,
                client_ip: Some(real_ip),
                target: &effective_target,
                sniffed_domain: sniff_res.domain.as_deref(),
                sniff_protocol: sniff_res.protocol,
                is_bittorrent: sniff_res.is_bittorrent,
                is_udp: false,
                payload: (!sniff_res.preread.is_empty()).then_some(sniff_res.preread.as_ref()),
                dns_strategy_override: None,
            })
            .await;

        let resolved_ips = match verdict {
            AuditVerdict::Allow { resolved_ips } => resolved_ips,
            AuditVerdict::Reject(reason) => {
                debug!(
                    node = %self.spec,
                    user_id = ?meta.user_id,
                    target = %effective_target,
                    reason = %reason,
                    "TCP stream rejected by audit engine"
                );
                return;
            }
        };

        let primary_resolved_ip = resolved_ips.first().copied();

        // 6. Outbound route selection & stream dialing
        let Some(selected) = self.router.select_outbound_for_node(
            &effective_target,
            primary_resolved_ip,
            sniff_res.domain.as_deref(),
            sniff_res.protocol,
            Some(real_ip),
            meta.user_id,
            Some(self.spec.node_id),
            false,
        ) else {
            return;
        };

        // When dialing directly (without a fixed/redirect `server`), filter/order post-DNS audited IPs
        // according to `selected.dns_strategy()` and attempt each candidate IP in order for multi-IP failover
        // without TOCTOU DNS rebinding.
        let use_direct_target_dial =
            selected.is_direct() && !selected.has_fixed_or_redirect_server();
        let (mut outbound_stream, dialed_ip) = if use_direct_target_dial {
            let out_strategy = selected.dns_strategy();
            let mut base_ips = resolved_ips.clone();
            if base_ips.is_empty()
                && let Some(lit_ip) = effective_target.host.as_ip()
            {
                base_ips.push(lit_ip);
            }

            let needs_override_resolve = effective_target.host.as_domain().is_some()
                && match out_strategy {
                    DnsStrategy::Ipv6Only => !base_ips.iter().any(IpAddr::is_ipv6),
                    DnsStrategy::Ipv4Only => !base_ips.iter().any(IpAddr::is_ipv4),
                    DnsStrategy::Ipv6First => {
                        !base_ips.iter().any(IpAddr::is_ipv6)
                            && policy.fallback_dialer.config().dns_strategy == DnsStrategy::Ipv4Only
                    }
                    DnsStrategy::Ipv4First => {
                        !base_ips.iter().any(IpAddr::is_ipv4)
                            && policy.fallback_dialer.config().dns_strategy == DnsStrategy::Ipv6Only
                    }
                };

            if needs_override_resolve {
                let re_verdict = self
                    .audit
                    .evaluate(&AuditRequest {
                        user_id: meta.user_id,
                        client_ip: Some(real_ip),
                        target: &effective_target,
                        sniffed_domain: sniff_res.domain.as_deref(),
                        sniff_protocol: sniff_res.protocol,
                        is_bittorrent: sniff_res.is_bittorrent,
                        is_udp: false,
                        payload: (!sniff_res.preread.is_empty())
                            .then_some(sniff_res.preread.as_ref()),
                        dns_strategy_override: Some(out_strategy),
                    })
                    .await;

                match re_verdict {
                    AuditVerdict::Allow {
                        resolved_ips: extra_ips,
                    } => {
                        for ip in extra_ips {
                            if !base_ips.contains(&ip) {
                                base_ips.push(ip);
                            }
                        }
                    }
                    AuditVerdict::Reject(reason) => {
                        debug!(
                            node = %self.spec,
                            user_id = ?meta.user_id,
                            target = %effective_target,
                            reason = %reason,
                            "TCP stream rejected by audit engine on strategy-specific DNS lookup"
                        );
                        return;
                    }
                }
            }

            let candidate_ips = order_ips_for_strategy(&base_ips, out_strategy);
            if candidate_ips.is_empty() {
                debug!(
                    node = %self.spec,
                    outbound = %selected.name,
                    target = %effective_target,
                    strategy = ?out_strategy,
                    "direct outbound TCP dial skipped: no audited IP matches dns_strategy"
                );
                return;
            }

            let mut connected = None;
            let mut last_err = None;
            for cand_ip in candidate_ips {
                let dial_target = TargetAddr::new(cand_ip, effective_target.port);
                match selected.connector.connect_stream(&dial_target, &meta).await {
                    Ok(s) => {
                        connected = Some((s, Some(cand_ip)));
                        break;
                    }
                    Err(err) => {
                        last_err = Some((dial_target, err));
                    }
                }
            }

            match connected {
                Some(pair) => pair,
                None => {
                    if let Some((failed_target, err)) = last_err {
                        debug!(
                            node = %self.spec,
                            outbound = %selected.name,
                            target = %failed_target,
                            error = %err,
                            "outbound TCP dial failed"
                        );
                    }
                    return;
                }
            }
        } else {
            match selected
                .connector
                .connect_stream(&effective_target, &meta)
                .await
            {
                Ok(s) => (s, primary_resolved_ip),
                Err(err) => {
                    debug!(
                        node = %self.spec,
                        outbound = %selected.name,
                        target = %effective_target,
                        error = %err,
                        "outbound TCP dial failed"
                    );
                    return;
                }
            }
        };

        // 7. Wrap inbound stream with dynamic token-bucket / Redis water-filling rate limiters
        let host_label = sniff_res
            .domain
            .clone()
            .unwrap_or_else(|| orig_target.host.host_str());
        if let Some(uid) = meta.user_id {
            stream = self.limiters.wrap_stream_with_cid(
                stream,
                uid,
                peer_ip,
                real_ip,
                Some(host_label.as_str()),
                meta.ssr_client_id,
            );
        }

        // 8. Open AccessLog session ( ->): always records `real_ip`
        //    to local 8-field sink and tracks live upload/download byte deltas + close reason for Protobuf push.
        let access_session = if self.access_log.is_enabled() {
            let dest_ip = if use_direct_target_dial {
                dialed_ip.or(primary_resolved_ip)
            } else {
                primary_resolved_ip.or_else(|| effective_target.host.as_ip())
            };
            self.access_log.open_tcp_session(
                self.spec.node_id,
                meta.user_id.unwrap_or(0),
                real_ip,
                host_label,
                dest_ip,
                effective_target.port,
            )
        } else {
            None
        };

        // template at (dispatch L345, xref)
        debug!("{real_ip} -> {effective_target}");

        // 9. Adaptive full-duplex relay (`4 KiB -> 16,000 B`, `30s` idle shrink)
        let relay_fut = copy_bidirectional_adaptive(
            &mut stream,
            &mut outbound_stream,
            policy.tcp_timeout,
            |n| {
                guard.add_up(n);
                if let Some(ref sess) = access_session {
                    sess.add_upload(n);
                }
            },
            |n| {
                guard.add_down(n);
                if let Some(ref sess) = access_session {
                    sess.add_download(n);
                }
            },
        );

        let user_cancelled_fut = async {
            match &user_cancel {
                Some(tok) => tok.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };

        let (end_reason, close_reason) = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => ("cancelled".to_string(), AccessLogCloseReason::Closed),
            _ = user_cancelled_fut => ("user cancelled".to_string(), AccessLogCloseReason::Kicked),
            res = relay_fut => match res {
                Ok(_) => ("eof".to_string(), AccessLogCloseReason::Closed),
                Err(err) => {
                    let reason = if err.kind() == std::io::ErrorKind::TimedOut {
                        AccessLogCloseReason::IdleTimeout
                    } else {
                        AccessLogCloseReason::Closed
                    };
                    (err.to_string(), reason)
                }
            },
        };
        if let Some(sess) = access_session {
            sess.close_with_reason(close_reason);
        }
        // template at (dispatch L367, xref)
        debug!("{real_ip} -> {effective_target} ended: {end_reason}");

        guard.flush_traffic();
    }

    async fn handle_datagram(&self, mut datagram: BoxDatagram, mut meta: ConnectionMeta) {
        let peer_ip = canonical_ip(meta.peer_addr.ip());
        let real_ip = meta.effective_client_ip();

        let user_cancel = if let Some(uid) = meta.user_id {
            let Some(tok) = self.user_store.user_cancel_token(uid) else {
                return;
            };
            if tok.is_cancelled() {
                return;
            }
            self.ip_cache.record(real_ip, uid);
            Some(tok)
        } else {
            None
        };

        if self.spec.server_type == ServerType::Ssr
            && meta.ssr_client_id.is_none()
            && let Some(uid) = meta.user_id
        {
            meta.ssr_client_id = self
                .limiters
                .lookup_active_ssr_cid_for_ip(uid, real_ip)
                .or_else(|| {
                    let raw_ip = meta.real_peer_addr.ip();
                    (raw_ip != real_ip)
                        .then(|| self.limiters.lookup_active_ssr_cid_for_ip(uid, raw_ip))
                        .flatten()
                });
        }

        let policy = self.policy.load_full();

        let permit = if let Some(uid) = meta.user_id {
            match self.limiters.try_acquire_connection_with_cid(
                uid,
                peer_ip,
                real_ip,
                false,
                meta.ssr_client_id,
            ) {
                Ok(p) => Some(p),
                Err(reason) => {
                    debug!(
                        node = %self.spec,
                        user_id = uid,
                        ip = %real_ip,
                        reason = %reason,
                        "rejected UDP session due to user/node limit"
                    );
                    return;
                }
            }
        } else {
            None
        };

        let guard = ClosedGuard::new(
            permit,
            Arc::clone(&self.user_store),
            Arc::clone(&self.limiters),
            meta.user_id,
            peer_ip,
            real_ip,
        )
        .with_ssr_cid(meta.ssr_client_id)
        .with_skip_traffic_accounting(meta.skip_traffic_accounting);

        if let Some(uid) = meta.user_id {
            let init_host = meta.target.as_ref().map(|t| t.host.host_str());
            datagram = self.limiters.wrap_datagram_with_cid(
                datagram,
                uid,
                peer_ip,
                real_ip,
                init_host.as_deref(),
                meta.ssr_client_id,
            );
        }

        // Dial outbound UDP association using initial destination hint (or generic UDP route)
        let init_target = meta
            .target
            .clone()
            .unwrap_or_else(|| TargetAddr::new("0.0.0.0", 0));

        let Some(selected) = self.router.select_outbound_for_node(
            &init_target,
            init_target.host.as_ip(),
            meta.sniffed_host.as_deref(),
            None,
            Some(real_ip),
            meta.user_id,
            Some(self.spec.node_id),
            true,
        ) else {
            return;
        };

        let Ok(outbound_dgram) = selected.connector.connect_datagram(&meta).await else {
            return;
        };

        const MAX_VERIFIED_UDP_TARGETS: usize = 256;

        let activity = Arc::new(ActivityTimer::new());
        let mut sniffer = UdpSessionSniffer::new();
        // Per-session audited target cache avoiding re-running AuditEngine/DNS lookup and duplicate AccessLog entries
        // on every packet in a 60fps QUIC/gaming stream (capped at 256 targets to prevent memory bloat).
        let verified_targets: Arc<Mutex<HashMap<TargetAddr, Option<TargetAddr>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let logged_targets: Arc<Mutex<HashMap<TargetAddr, Option<Arc<AccessLogSessionGuard>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let downlink_log_targets: Arc<Mutex<HashMap<TargetAddr, Arc<AccessLogSessionGuard>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let active_log_session: Arc<Mutex<Option<Arc<AccessLogSessionGuard>>>> =
            Arc::new(Mutex::new(None));
        let use_direct_target_dial =
            selected.is_direct() && !selected.has_fixed_or_redirect_server();
        let direct_dns_strategy = selected.dns_strategy();
        let global_dns_strategy = policy.fallback_dialer.config().dns_strategy;
        let sniff_cfg = policy.sniff;
        let remote_log_on = self.access_log.is_remote_enabled();
        let user_cancel_check = user_cancel.clone();
        let activity_check = Arc::clone(&activity);
        let active_up_log = Arc::clone(&active_log_session);
        let active_down_log = Arc::clone(&active_log_session);
        let downlink_log_on_down = Arc::clone(&downlink_log_targets);

        let udp_res = UdpSession::relay_datagrams(
            datagram,
            outbound_dgram,
            activity,
            policy.udp_timeout,
            self.cancel.child_token(),
            user_cancel,
            |payload, pkt_target| {
                let sniff_out = if sniff_cfg.any_udp_enabled() {
                    sniffer.inspect(&payload, &sniff_cfg)
                } else {
                    Default::default()
                };
                let awaiting_quic = sniffer.is_awaiting_quic_fragments(&sniff_cfg);

                if sniff_out.is_bittorrent {
                    let audit_ref = Arc::clone(&self.audit);
                    let uid = meta.user_id;
                    return Box::pin(async move {
                        let v = evaluate_udp_target(
                            &audit_ref,
                            uid,
                            real_ip,
                            &pkt_target,
                            None,
                            Some("bt"),
                            true,
                            &payload,
                            use_direct_target_dial,
                            direct_dns_strategy,
                            global_dns_strategy,
                        )
                        .await;
                        match v {
                            AuditVerdict::Allow { resolved_ips } => {
                                if use_direct_target_dial {
                                    let ordered =
                                        order_ips_for_strategy(&resolved_ips, direct_dns_strategy);
                                    match ordered.first().copied() {
                                        Some(rip) => UdpPacketDecision::Forward {
                                            effective_target: TargetAddr::new(rip, pkt_target.port),
                                        },
                                        None => UdpPacketDecision::DropPacket,
                                    }
                                } else {
                                    UdpPacketDecision::Forward {
                                        effective_target: pkt_target,
                                    }
                                }
                            }
                            AuditVerdict::Reject(_) => UdpPacketDecision::TerminateSession,
                        }
                    })
                        as std::pin::Pin<
                            Box<dyn std::future::Future<Output = UdpPacketDecision> + Send>,
                        >;
                }

                let mut effective_target = pkt_target.clone();
                if sniff_cfg.sniff_redirect
                    && let Some(ref dom) = sniff_out.domain
                    && !dom.is_empty()
                {
                    effective_target.host = TargetHost::Domain(dom.clone());
                }

                if sniff_out.domain.is_none() {
                    let cached = {
                        let guard = verified_targets.lock();
                        guard
                            .get(&effective_target)
                            .or_else(|| guard.get(&pkt_target))
                            .cloned()
                    };
                    if let Some(cached) = cached {
                        if remote_log_on && cached.is_some() {
                            let existing_sess = logged_targets
                                .lock()
                                .get(&pkt_target)
                                .and_then(Clone::clone);
                            if existing_sess.is_some() {
                                *active_log_session.lock() = existing_sess;
                            }
                        }
                        return Box::pin(async move {
                            match cached {
                                Some(dest) => UdpPacketDecision::Forward {
                                    effective_target: dest,
                                },
                                None => UdpPacketDecision::DropPacket,
                            }
                        });
                    }
                }

                let audit_ref = Arc::clone(&self.audit);
                let access_log_ref = Arc::clone(&self.access_log);
                let verified_ref = Arc::clone(&verified_targets);
                let logged_ref = Arc::clone(&logged_targets);
                let downlink_map_ref = Arc::clone(&downlink_log_targets);
                let active_sess_ref = Arc::clone(&active_log_session);
                let uid = meta.user_id;
                let node_id = self.spec.node_id;
                let sniff_dom = sniff_out.domain.clone();
                let sniff_proto = sniff_out.protocol;
                let orig_pkt_target = pkt_target.clone();
                let cache_ptr_target = effective_target.clone();

                let res_fut = async move {
                    let verdict = evaluate_udp_target(
                        &audit_ref,
                        uid,
                        real_ip,
                        &cache_ptr_target,
                        sniff_dom.as_deref(),
                        sniff_proto,
                        false,
                        &payload,
                        use_direct_target_dial,
                        direct_dns_strategy,
                        global_dns_strategy,
                    )
                    .await;

                    let result = match verdict {
                        AuditVerdict::Allow { resolved_ips } => {
                            let candidate_ips = if use_direct_target_dial
                                && (matches!(
                                    direct_dns_strategy,
                                    DnsStrategy::Ipv4Only | DnsStrategy::Ipv6Only
                                ) || direct_dns_strategy != global_dns_strategy)
                            {
                                order_ips_for_strategy(&resolved_ips, direct_dns_strategy)
                            } else {
                                resolved_ips
                            };
                            if use_direct_target_dial && candidate_ips.is_empty() {
                                debug!(
                                    node = node_id,
                                    target = %cache_ptr_target,
                                    strategy = ?direct_dns_strategy,
                                    "direct outbound UDP packet dropped: no audited IP matches dns_strategy"
                                );
                                None
                            } else {
                                let primary_ip = candidate_ips.first().copied();
                                let send_dest = if use_direct_target_dial
                                    && let Some(rip) = primary_ip
                                {
                                    TargetAddr::new(rip, cache_ptr_target.port)
                                } else {
                                    cache_ptr_target.clone()
                                };

                                if access_log_ref.is_enabled() {
                                    let existing_entry = {
                                        let lg = logged_ref.lock();
                                        lg.get(&orig_pkt_target).cloned()
                                    };
                                    let mut cleared_old = false;
                                    let sess_opt = match existing_entry {
                                        Some(existing) => existing,
                                        None => {
                                            let host_str = sniff_dom
                                                .clone()
                                                .unwrap_or_else(|| cache_ptr_target.host.host_str());
                                            let opened = access_log_ref
                                                .open_udp_session(
                                                    node_id,
                                                    uid.unwrap_or(0),
                                                    real_ip,
                                                    host_str,
                                                    primary_ip
                                                        .or_else(|| cache_ptr_target.host.as_ip()),
                                                    cache_ptr_target.port,
                                                )
                                                .map(Arc::new);
                                            let mut lg = logged_ref.lock();
                                            if lg.len() >= MAX_VERIFIED_UDP_TARGETS
                                                && !lg.contains_key(&orig_pkt_target)
                                            {
                                                for (_, old_sess) in lg.drain() {
                                                    if let Some(s) = old_sess {
                                                        s.close_with_reason(
                                                            AccessLogCloseReason::Closed,
                                                        );
                                                    }
                                                }
                                                cleared_old = true;
                                            }
                                            lg.insert(orig_pkt_target.clone(), opened.clone());
                                            opened
                                        }
                                    };
                                    if let Some(ref sess) = sess_opt {
                                        {
                                            let mut dl_map = downlink_map_ref.lock();
                                            if cleared_old {
                                                dl_map.clear();
                                            }
                                            dl_map.insert(
                                                canonical_target_addr(&orig_pkt_target),
                                                Arc::clone(sess),
                                            );
                                            dl_map.insert(
                                                canonical_target_addr(&cache_ptr_target),
                                                Arc::clone(sess),
                                            );
                                            dl_map.insert(
                                                canonical_target_addr(&send_dest),
                                                Arc::clone(sess),
                                            );
                                            for &ip in &candidate_ips {
                                                dl_map.insert(
                                                    TargetAddr::new(
                                                        canonical_ip(ip),
                                                        cache_ptr_target.port,
                                                    ),
                                                    Arc::clone(sess),
                                                );
                                            }
                                        }
                                        *active_sess_ref.lock() = Some(Arc::clone(sess));
                                    }
                                }

                                Some(send_dest)
                            }
                        }
                        AuditVerdict::Reject(_) => None,
                    };

                    if !awaiting_quic || result.is_none() {
                        let mut map = verified_ref.lock();
                        if map.len() >= MAX_VERIFIED_UDP_TARGETS
                            && !map.contains_key(&cache_ptr_target)
                        {
                            map.clear();
                        }
                        map.insert(cache_ptr_target.clone(), result.clone());
                        if orig_pkt_target != cache_ptr_target && map.len() < MAX_VERIFIED_UDP_TARGETS {
                            map.insert(orig_pkt_target, result.clone());
                        }
                    }

                    result
                };

                Box::pin(async move {
                    match res_fut.await {
                        Some(dest) => UdpPacketDecision::Forward {
                            effective_target: dest,
                        },
                        None => UdpPacketDecision::DropPacket,
                    }
                })
            },
            |n| {
                guard.add_up(n);
                if remote_log_on
                    && let Some(ref sess) = *active_up_log.lock()
                {
                    sess.add_upload(n);
                }
            },
            |n, src_addr| {
                guard.add_down(n);
                if remote_log_on {
                    let matched = {
                        let canon = canonical_target_addr(src_addr);
                        downlink_log_on_down.lock().get(&canon).cloned()
                    };
                    if let Some(sess) = matched {
                        sess.add_download(n);
                    } else if let Some(ref sess) = *active_down_log.lock() {
                        sess.add_download(n);
                    }
                }
            },
        )
        .await;

        let close_reason = if user_cancel_check
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            AccessLogCloseReason::Kicked
        } else if activity_check.is_expired(policy.udp_timeout)
            || matches!(&udp_res, Err(e) if e.kind() == std::io::ErrorKind::TimedOut)
        {
            AccessLogCloseReason::IdleTimeout
        } else {
            AccessLogCloseReason::Closed
        };
        *active_log_session.lock() = None;
        downlink_log_targets.lock().clear();
        for (_, maybe_sess) in logged_targets.lock().drain() {
            if let Some(sess) = maybe_sess {
                sess.close_with_reason(close_reason);
            }
        }

        let udp_end_reason = match udp_res {
            Ok(_) => "eof".to_string(),
            Err(err) => err.to_string(),
        };
        // template at (dispatch L393, xref)
        debug!("{real_ip} udp ended: {udp_end_reason}");

        guard.flush_traffic();
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use soga_config::{CliArgs, load_with_env};
    use soga_proxy::{PanelCredential, ProxyUser};
    use tokio::net::UdpSocket;
    use tokio::sync::mpsc;

    use super::*;
    use crate::services::Services;
    use crate::udp::ChannelInboundDatagram;

    #[tokio::test]
    async fn test_handle_datagram_caches_verified_targets_and_deduplicates_access_log() {
        // 1. Local UDP echo target
        let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_sock.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..25 {
                let (n, peer) = echo_sock.recv_from(&mut buf).await.unwrap();
                echo_sock.send_to(&buf[..n], peer).await.unwrap();
            }
        });

        // 2. Enable local file access_log so every `access_log.record(...)` writes one line to disk
        let log_dir = std::env::temp_dir().join(format!(
            "soga_udp_access_dedup_{}",
            uuid::Uuid::new_v4()
        ));
        let conf_str = format!(
            "nodes=ss:9\nip_user_cache_save_enable=false\nban_private_ip=false\naccess_log_enable=true\naccess_log_mode=local\naccess_log_dir={}\n",
            log_dir.display()
        );
        let conf = Arc::new(load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap());
        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let spec = NodeSpec::new(9, ServerType::Ss);

        let user = ProxyUser {
            id: 77,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("pw".to_string()),
        };
        let users = [user];
        let user_store = Arc::new(CoreUserStore::from_users(&users));
        let ip_cache = IpCacheManager::load_and_spawn(&conf, spec, services.cancel.child_token()).await;
        let limiters = services.limiters.for_node(spec, 0, 0);
        limiters.update_users(&users);
        let audit = AuditEngine::new(
            &conf,
            Some(Arc::clone(&services.geo)),
            Arc::clone(&services.dns),
            Arc::clone(&services.global_block_list),
            Arc::clone(&services.global_white_list),
        );
        let disp = Dispatcher::new(
            spec,
            &conf,
            false,
            Arc::clone(&user_store),
            Arc::clone(&ip_cache),
            limiters,
            audit,
            Arc::clone(&services.router),
            Arc::clone(&services.access_log),
            services.cancel.child_token(),
        );

        let (up_tx, up_rx) = mpsc::channel::<(Bytes, TargetAddr)>(64);
        let (down_tx, mut down_rx) = mpsc::channel::<(Bytes, TargetAddr)>(64);
        let dgram = ChannelInboundDatagram::new(up_rx, move |b, t| {
            let tx = down_tx.clone();
            async move {
                let len = b.len();
                let _ = tx.send((b, t)).await;
                Ok(len)
            }
        });

        let mut meta = ConnectionMeta::new("127.0.0.1:44444".parse().unwrap(), "udp");
        meta.user_id = Some(77);
        meta.target = Some(TargetAddr::from(echo_addr));

        let disp_run = Arc::clone(&disp);
        let session_task = tokio::spawn(async move {
            disp_run
                .dispatch(InboundOutcome::Datagram {
                    datagram: Box::new(dgram),
                    meta,
                })
                .await;
        });

        // 3. Send 25 UDP packets in the same session to `echo_addr`
        let target = TargetAddr::from(echo_addr);
        for seq in 0..25u8 {
            up_tx
                .send((Bytes::from(vec![b'P', seq]), target.clone()))
                .await
                .unwrap();
            let (reply, _) = down_rx.recv().await.unwrap();
            assert_eq!(reply.as_ref(), &[b'P', seq]);
        }

        drop(up_tx);
        echo_task.await.unwrap();
        session_task.await.unwrap();
        services.access_log.flush().await;

        // 4. Verify strictly ONE AccessLogRecord was written across all 25 packets!
        let mut total_lines = 0usize;
        let mut rd = tokio::fs::read_dir(&log_dir).await.unwrap();
        while let Some(entry) = rd.next_entry().await.unwrap() {
            if entry.path().extension().is_some_and(|e| e == "log") {
                let content = tokio::fs::read_to_string(entry.path()).await.unwrap();
                total_lines += content.lines().filter(|l| !l.trim().is_empty()).count();
            }
        }
        assert_eq!(
            total_lines, 1,
            "25 UDP packets to the same target in one session must write strictly 1 access log record"
        );

        services.shutdown().await;
        let _ = tokio::fs::remove_dir_all(&log_dir).await;
    }

    #[test]
    fn test_order_ips_for_strategy_filters_and_prioritizes_families() {
        let v4_a: IpAddr = "198.51.100.1".parse().unwrap();
        let v6_a: IpAddr = "2001:db8::1".parse().unwrap();
        let v4_b: IpAddr = "198.51.100.2".parse().unwrap();
        let v6_b: IpAddr = "2001:db8::2".parse().unwrap();
        let mixed = [v4_a, v6_a, v4_b, v6_b];

        assert_eq!(
            order_ips_for_strategy(&mixed, DnsStrategy::Ipv4Only),
            vec![v4_a, v4_b]
        );
        assert_eq!(
            order_ips_for_strategy(&mixed, DnsStrategy::Ipv6Only),
            vec![v6_a, v6_b]
        );
        assert_eq!(
            order_ips_for_strategy(&mixed, DnsStrategy::Ipv4First),
            vec![v4_a, v4_b, v6_a, v6_b]
        );
        assert_eq!(
            order_ips_for_strategy(&mixed, DnsStrategy::Ipv6First),
            vec![v6_a, v6_b, v4_a, v4_b]
        );
    }

    #[tokio::test]
    async fn test_multiplexed_sessions_closes_immediately_on_user_revocation() {
        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=hysteria:15\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let spec = NodeSpec::new(15, ServerType::Hysteria);

        let user = ProxyUser {
            id: 88,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("pw88".to_string()),
        };
        let user_store = Arc::new(CoreUserStore::from_users(std::slice::from_ref(&user)));
        let ip_cache =
            IpCacheManager::load_and_spawn(&conf, spec, services.cancel.child_token()).await;
        let limiters = services.limiters.for_node(spec, 0, 0);
        limiters.update_users(std::slice::from_ref(&user));
        let audit = AuditEngine::new(
            &conf,
            Some(Arc::clone(&services.geo)),
            Arc::clone(&services.dns),
            Arc::clone(&services.global_block_list),
            Arc::clone(&services.global_white_list),
        );
        let disp = Dispatcher::new(
            spec,
            &conf,
            false,
            Arc::clone(&user_store),
            ip_cache,
            limiters,
            audit,
            Arc::clone(&services.router),
            Arc::clone(&services.access_log),
            services.cancel.child_token(),
        );

        let (tx, rx) = mpsc::channel::<InboundOutcome>(8);
        let disp_task = tokio::spawn({
            let d = Arc::clone(&disp);
            async move {
                d.dispatch(InboundOutcome::MultiplexedSessions { sessions: rx })
                    .await;
            }
        });

        // Emit initial child stream for uid=88 so MultiplexedSessions latches uid=88's cancel token
        let (client_io, _peer_io) = tokio::io::duplex(64);
        let mut child_meta = ConnectionMeta::new("127.0.0.1:49999".parse().unwrap(), "tcp");
        child_meta.user_id = Some(88);
        // target = None causes handle_stream to exit cleanly while MultiplexedSessions stays open
        tx.send(InboundOutcome::Stream {
            stream: Box::new(client_io),
            meta: child_meta,
        })
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!tx.is_closed());

        // Revoke uid=88 -> MultiplexedSessions loop must break and drop `rx` immediately!
        user_store.update_users(&[]);
        tokio::time::timeout(Duration::from_secs(2), disp_task)
            .await
            .expect("MultiplexedSessions must close promptly when user is revoked")
            .unwrap();
        assert!(tx.is_closed());

        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_handle_stream_direct_multi_ip_failover_and_strategy_filtering() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // Bind TCP echo server strictly on IPv4 127.0.0.1 (leaving [::1]:port unbound -> ConnectionRefused)
        let v4_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = v4_listener.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let (mut sock, _) = v4_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=vless:16\nban_private_ip=false\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        // Configure direct outbound with ipv6_first so [::1] is tried first (fails) and fails over to 127.0.0.1!
        let routes_toml = r#"
enable = true
default_out = "v6first-direct"

[[outs]]
name = "v6first-direct"
type = "direct"
listen_strategy = "ipv6_first"
"#;
        services
            .router
            .reload_routes_toml_bytes(routes_toml.as_bytes())
            .unwrap();

        let spec = NodeSpec::new(16, ServerType::Vless);
        let user = ProxyUser {
            id: 91,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("pw91".to_string()),
        };
        let user_store = Arc::new(CoreUserStore::from_users(std::slice::from_ref(&user)));
        let ip_cache =
            IpCacheManager::load_and_spawn(&conf, spec, services.cancel.child_token()).await;
        let limiters = services.limiters.for_node(spec, 0, 0);
        limiters.update_users(std::slice::from_ref(&user));
        let audit = AuditEngine::new(
            &conf,
            Some(Arc::clone(&services.geo)),
            Arc::clone(&services.dns),
            Arc::clone(&services.global_block_list),
            Arc::clone(&services.global_white_list),
        );
        let disp = Dispatcher::new(
            spec,
            &conf,
            false,
            user_store,
            ip_cache,
            limiters,
            audit,
            Arc::clone(&services.router),
            Arc::clone(&services.access_log),
            services.cancel.child_token(),
        );

        let (mut client_side, server_side) = tokio::io::duplex(256);
        let mut meta = ConnectionMeta::new("127.0.0.1:52222".parse().unwrap(), "tcp");
        meta.user_id = Some(91);
        meta.target = Some(TargetAddr::new("localhost", port));

        let disp_handle = tokio::spawn(async move {
            disp.dispatch(InboundOutcome::Stream {
                stream: Box::new(server_side),
                meta,
            })
            .await;
        });

        client_side.write_all(b"failover-ok").await.unwrap();
        client_side.shutdown().await.unwrap();
        let mut out = Vec::new();
        client_side.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"failover-ok");

        echo_task.await.unwrap();
        disp_handle.await.unwrap();
        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_dispatch_tcp_timeout_minutes_node_id_routing_and_access_log_real_ip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. `tcp_timeout` in `soga.conf` is in minutes (`* 60`), with `0` -> `None`
        let conf_2m = load_with_env(
            &CliArgs::default(),
            Some("nodes=vless:77\ntcp_timeout=2\nudp_timeout=3"),
            &[],
        )
        .unwrap();
        let pol_2m = DispatchPolicy::from_conf(&conf_2m, false);
        assert_eq!(pol_2m.tcp_timeout, Some(Duration::from_secs(120)));
        assert_eq!(pol_2m.udp_timeout, Duration::from_secs(180));

        let conf_0 = load_with_env(
            &CliArgs::default(),
            Some("nodes=vless:77\ntcp_timeout=0"),
            &[],
        )
        .unwrap();
        let pol_0 = DispatchPolicy::from_conf(&conf_0, false);
        assert_eq!(pol_0.tcp_timeout, None);

        // 2. `node_id:77` direct route binding + unmatched node immediate close + `AccessLogHub` logs `real_ip`
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let (mut sock, _) = target_listener.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let log_dir = std::env::temp_dir().join(format!(
            "soga_dispatch_real_ip_{}",
            uuid::Uuid::new_v4()
        ));
        let conf_str = format!(
            "nodes=vless:77,78\nban_private_ip=false\nsubmit_real_ip=false\nip_user_cache_save_enable=false\naccess_log_enable=true\naccess_log_mode=local\naccess_log_dir={}\n",
            log_dir.display()
        );
        let conf = Arc::new(load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap());
        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let routes_toml = r#"
enable = true

[[routes]]
rules = ["node_id:77"]
  [[routes.Outs]]
  name = "node77-direct"
  type = "direct"
"#;
        services
            .router
            .reload_routes_toml_bytes(routes_toml.as_bytes())
            .unwrap();

        let users = [ProxyUser {
            id: 99,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("pw99".to_string()),
        }];
        let user_store = Arc::new(CoreUserStore::from_users(&users));

        // Node 78 does NOT match `node_id:77` and `routes.toml` has no `default_out` -> must close without hitting echo server!
        let spec78 = NodeSpec::new(78, ServerType::Vless);
        let ip_cache78 =
            IpCacheManager::load_and_spawn(&conf, spec78, services.cancel.child_token()).await;
        let limiters78 = services.limiters.for_node(spec78, 0, 0);
        limiters78.update_users(&users);
        let audit78 = AuditEngine::new(
            &conf,
            Some(Arc::clone(&services.geo)),
            Arc::clone(&services.dns),
            Arc::clone(&services.global_block_list),
            Arc::clone(&services.global_white_list),
        );
        let disp78 = Dispatcher::new(
            spec78,
            &conf,
            false,
            Arc::clone(&user_store),
            ip_cache78,
            limiters78,
            audit78,
            Arc::clone(&services.router),
            Arc::clone(&services.access_log),
            services.cancel.child_token(),
        );
        let (mut cli78, srv78) = tokio::io::duplex(128);
        let mut meta78 = ConnectionMeta::new("127.0.0.1:41111".parse().unwrap(), "tcp");
        meta78.user_id = Some(99);
        meta78.target = Some(TargetAddr::new("127.0.0.1", target_port));
        disp78
            .dispatch(InboundOutcome::Stream {
                stream: Box::new(srv78),
                meta: meta78,
            })
            .await;
        let mut buf78 = Vec::new();
        cli78.read_to_end(&mut buf78).await.unwrap();
        assert!(buf78.is_empty(), "unmatched node 78 must close without dialing target");

        // Node 77 matches `node_id:77` (ignoring domain/IP rules) and logs `real_peer_addr` (`203.0.113.77`) even with `submit_real_ip=false`
        let spec77 = NodeSpec::new(77, ServerType::Vless);
        let ip_cache77 =
            IpCacheManager::load_and_spawn(&conf, spec77, services.cancel.child_token()).await;
        let limiters77 = services.limiters.for_node(spec77, 0, 0);
        limiters77.update_users(&users);
        let audit77 = AuditEngine::new(
            &conf,
            Some(Arc::clone(&services.geo)),
            Arc::clone(&services.dns),
            Arc::clone(&services.global_block_list),
            Arc::clone(&services.global_white_list),
        );
        let disp77 = Dispatcher::new(
            spec77,
            &conf,
            false,
            Arc::clone(&user_store),
            ip_cache77,
            limiters77,
            audit77,
            Arc::clone(&services.router),
            Arc::clone(&services.access_log),
            services.cancel.child_token(),
        );
        let (mut cli77, srv77) = tokio::io::duplex(128);
        let mut meta77 = ConnectionMeta::new("127.0.0.1:42222".parse().unwrap(), "tcp");
        meta77.real_peer_addr = "203.0.113.77:53333".parse().unwrap();
        meta77.user_id = Some(99);
        meta77.target = Some(TargetAddr::new("127.0.0.1", target_port));

        let h77 = tokio::spawn(async move {
            disp77
                .dispatch(InboundOutcome::Stream {
                    stream: Box::new(srv77),
                    meta: meta77,
                })
                .await;
        });
        cli77.write_all(b"node77-ok").await.unwrap();
        cli77.shutdown().await.unwrap();
        let mut out77 = Vec::new();
        cli77.read_to_end(&mut out77).await.unwrap();
        assert_eq!(out77, b"node77-ok");

        echo_task.await.unwrap();
        h77.await.unwrap();
        services.access_log.flush().await;

        let mut log_text = String::new();
        let mut rd = tokio::fs::read_dir(&log_dir).await.unwrap();
        while let Some(entry) = rd.next_entry().await.unwrap() {
            if entry.path().extension().is_some_and(|e| e == "log") {
                log_text.push_str(&tokio::fs::read_to_string(entry.path()).await.unwrap());
            }
        }
        assert!(
            log_text.contains("|77|99|203.0.113.77|"),
            "access log must record real client IP 203.0.113.77 rather than proxy peer 127.0.0.1, got: {log_text}"
        );

        services.shutdown().await;
        let _ = tokio::fs::remove_dir_all(&log_dir).await;
    }

    #[tokio::test]
    async fn test_ssr_cid_single_device_slot_preserved_across_closed_guard_traffic_flushes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            while let Ok(n) = sock.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                sock.write_all(&buf[..n]).await.unwrap();
            }
            let _ = sock.shutdown().await;
        });

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=ssr:5\nban_private_ip=false\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let spec = NodeSpec::new(5, ServerType::Ssr);
        let users = [ProxyUser {
            id: 55,
            speed_limit_bps: 0,
            device_limit: 2,
            tcp_limit: 0,
            credential: PanelCredential::Password("ssr-pw".to_string()),
        }];
        let user_store = Arc::new(CoreUserStore::from_users(&users));
        let ip_cache =
            IpCacheManager::load_and_spawn(&conf, spec, services.cancel.child_token()).await;
        let limiters = services.limiters.for_node(spec, 0, 0);
        limiters.update_users(&users);
        let audit = AuditEngine::new(
            &conf,
            Some(Arc::clone(&services.geo)),
            Arc::clone(&services.dns),
            Arc::clone(&services.global_block_list),
            Arc::clone(&services.global_white_list),
        );
        let disp = Dispatcher::new(
            spec,
            &conf,
            false,
            user_store,
            ip_cache,
            Arc::clone(&limiters),
            audit,
            Arc::clone(&services.router),
            Arc::clone(&services.access_log),
            services.cancel.child_token(),
        );

        // Device 1 (`ssr_client_id = Some(0x1111)`) transfers 20 KiB (> 16 KiB ClosedGuard flush stride)
        let (mut cli1, srv1) = tokio::io::duplex(32 * 1024);
        let mut meta1 = ConnectionMeta::new("203.0.113.10:50001".parse().unwrap(), "tcp");
        meta1.user_id = Some(55);
        meta1.ssr_client_id = Some(0x1111);
        meta1.target = Some(TargetAddr::new("127.0.0.1", echo_port));

        let disp_c = Arc::clone(&disp);
        let h1 = tokio::spawn(async move {
            disp_c
                .dispatch(InboundOutcome::Stream {
                    stream: Box::new(srv1),
                    meta: meta1,
                })
                .await;
        });

        let payload = vec![0x42; 20 * 1024];
        cli1.write_all(&payload).await.unwrap();
        cli1.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        cli1.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed.len(), 20 * 1024);
        echo_task.await.unwrap();
        h1.await.unwrap();

        // Device 1 is within idle expiry window (occupying 1 slot: `Cid(0x1111)`).
        // Device 2 (`Cid(0x2222)`) MUST still be admitted under `device_limit = 2`!
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let ip2: IpAddr = "203.0.113.20".parse().unwrap();
        let p2 = limiters
            .try_acquire_connection_with_cid(55, peer, ip2, true, Some(0x2222))
            .expect("2nd SSR device must be admitted because 1st SSR device only took 1 Cid slot");
        assert!(
            limiters
                .try_acquire_connection_with_cid(55, peer, ip2, true, Some(0x3333))
                .is_err(),
            "3rd SSR device must hit device_limit = 2"
        );
        drop(p2);
        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_handle_datagram_direct_outbound_honors_ipv6_only_dns_strategy() {
        let v4_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let v4_addr = v4_echo.local_addr().unwrap();

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=ss:18\nban_private_ip=false\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let routes_toml = r#"
enable = true
default_out = "v6only-direct"

[[outs]]
name = "v6only-direct"
type = "direct"
listen_strategy = "ipv6_only"
"#;
        services
            .router
            .reload_routes_toml_bytes(routes_toml.as_bytes())
            .unwrap();

        let spec = NodeSpec::new(18, ServerType::Ss);
        let users = [ProxyUser {
            id: 61,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("pw".to_string()),
        }];
        let user_store = Arc::new(CoreUserStore::from_users(&users));
        let ip_cache =
            IpCacheManager::load_and_spawn(&conf, spec, services.cancel.child_token()).await;
        let limiters = services.limiters.for_node(spec, 0, 0);
        limiters.update_users(&users);
        let audit = AuditEngine::new(
            &conf,
            Some(Arc::clone(&services.geo)),
            Arc::clone(&services.dns),
            Arc::clone(&services.global_block_list),
            Arc::clone(&services.global_white_list),
        );
        let disp = Dispatcher::new(
            spec,
            &conf,
            false,
            user_store,
            ip_cache,
            limiters,
            audit,
            Arc::clone(&services.router),
            Arc::clone(&services.access_log),
            services.cancel.child_token(),
        );

        if let Ok(v6_echo) = UdpSocket::bind("[::1]:0").await {
            let v6_addr = v6_echo.local_addr().unwrap();
            let v6_task = tokio::spawn(async move {
                let mut buf = [0u8; 128];
                let (n, peer) = v6_echo.recv_from(&mut buf).await.unwrap();
                v6_echo.send_to(&buf[..n], peer).await.unwrap();
            });

            let (up_tx, up_rx) = mpsc::channel::<(Bytes, TargetAddr)>(16);
            let (down_tx, mut down_rx) = mpsc::channel::<(Bytes, TargetAddr)>(16);
            let dgram = ChannelInboundDatagram::new(up_rx, move |b, t| {
                let tx = down_tx.clone();
                async move {
                    let len = b.len();
                    let _ = tx.send((b, t)).await;
                    Ok(len)
                }
            });

            let mut meta = ConnectionMeta::new("127.0.0.1:45555".parse().unwrap(), "udp");
            meta.user_id = Some(61);
            meta.target = Some(TargetAddr::from(v6_addr));

            let h = tokio::spawn(async move {
                disp.dispatch(InboundOutcome::Datagram {
                    datagram: Box::new(dgram),
                    meta,
                })
                .await;
            });

            // 1. Send packet to IPv4 destination -> must be dropped cleanly by ipv6_only strategy!
            up_tx
                .send((Bytes::from_static(b"v4-must-drop"), TargetAddr::from(v4_addr)))
                .await
                .unwrap();
            // 2. Send packet to IPv6 destination -> must succeed on the same session!
            up_tx
                .send((Bytes::from_static(b"v6-ok"), TargetAddr::from(v6_addr)))
                .await
                .unwrap();

            let (reply, src) = tokio::time::timeout(Duration::from_secs(2), down_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply.as_ref(), b"v6-ok");
            assert_eq!(src, TargetAddr::from(v6_addr));

            let mut v4_buf = [0u8; 32];
            assert!(
                tokio::time::timeout(Duration::from_millis(40), v4_echo.recv_from(&mut v4_buf))
                    .await
                    .is_err(),
                "IPv4 target must never receive packets from an ipv6_only direct outbound"
            );

            drop(up_tx);
            v6_task.await.unwrap();
            h.await.unwrap();
        }

        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_multi_target_udp_remote_access_log_attributes_downlink_to_replying_target() {
        use crate::soga_panel::access_log::{DecodedAccessLogBatch, decode_access_log_protobuf};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let panel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let panel_addr = panel_listener.local_addr().unwrap();
        let batches = Arc::new(Mutex::new(Vec::<DecodedAccessLogBatch>::new()));
        let batches_srv = Arc::clone(&batches);
        let panel_srv = tokio::spawn(async move {
            // 1. GET /soga/getConfig
            {
                let (mut sock, _) = panel_listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await.unwrap();
                let body = r#"{"success":true,"data":{"access_log_enable":true}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            // 2. POST /soga/submitAccessLog
            let (mut sock, _) = panel_listener.accept().await.unwrap();
            let mut buf = Vec::with_capacity(2048);
            let mut chunk = [0u8; 512];
            let mut hpos_opt = None;
            let mut total_opt = None;
            loop {
                let n = sock.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if total_opt.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    hpos_opt = Some(pos);
                    let hdrs = String::from_utf8_lossy(&buf[..pos]);
                    let clen = hdrs
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    total_opt = Some(pos + 4 + clen);
                }
                if let Some(exp) = total_opt
                    && buf.len() >= exp
                {
                    break;
                }
            }
            let hpos = hpos_opt.unwrap();
            let total = total_opt.unwrap();
            let decoded = decode_access_log_protobuf(&buf[hpos + 4..total]).unwrap();
            batches_srv.lock().push(decoded);
            let body = r#"{"success":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        // Two distinct UDP targets; Target A waits until Target B also received its uplink packet
        // before replying, so `active_log_session` points to Target B when Target A's reply arrives!
        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        let (b_got_tx, b_got_rx) = tokio::sync::oneshot::channel::<()>();

        let task_a = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (_n, peer) = sock_a.recv_from(&mut buf).await.unwrap();
            let _ = b_got_rx.await;
            sock_a.send_to(&vec![0xAA; 300], peer).await.unwrap();
        });
        let task_b = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (_n, peer) = sock_b.recv_from(&mut buf).await.unwrap();
            let _ = b_got_tx.send(());
            tokio::time::sleep(Duration::from_millis(25)).await;
            sock_b.send_to(&vec![0xBB; 700], peer).await.unwrap();
        });

        let conf_str = format!(
            "nodes=ss:21\nban_private_ip=false\nip_user_cache_save_enable=false\nwebapi_url=https://panel.test/\nsoga_panel_url=http://{panel_addr}\nsoga_panel_key=k123"
        );
        let conf = Arc::new(load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap());
        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        // Ensure initial getConfig has enabled remote access log before session opens
        for _ in 0..40 {
            if services.access_log.is_remote_enabled() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(services.access_log.is_remote_enabled());

        let spec = NodeSpec::new(21, ServerType::Ss);
        let users = [ProxyUser {
            id: 33,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("pw".to_string()),
        }];
        let user_store = Arc::new(CoreUserStore::from_users(&users));
        let ip_cache =
            IpCacheManager::load_and_spawn(&conf, spec, services.cancel.child_token()).await;
        let limiters = services.limiters.for_node(spec, 0, 0);
        limiters.update_users(&users);
        let audit = AuditEngine::new(
            &conf,
            Some(Arc::clone(&services.geo)),
            Arc::clone(&services.dns),
            Arc::clone(&services.global_block_list),
            Arc::clone(&services.global_white_list),
        );
        let disp = Dispatcher::new(
            spec,
            &conf,
            false,
            user_store,
            ip_cache,
            limiters,
            audit,
            Arc::clone(&services.router),
            Arc::clone(&services.access_log),
            services.cancel.child_token(),
        );

        let (up_tx, up_rx) = mpsc::channel::<(Bytes, TargetAddr)>(16);
        let (down_tx, mut down_rx) = mpsc::channel::<(Bytes, TargetAddr)>(16);
        let dgram = ChannelInboundDatagram::new(up_rx, move |b, t| {
            let tx = down_tx.clone();
            async move {
                let len = b.len();
                let _ = tx.send((b, t)).await;
                Ok(len)
            }
        });

        let mut meta = ConnectionMeta::new("127.0.0.1:46666".parse().unwrap(), "udp");
        meta.user_id = Some(33);
        meta.target = Some(TargetAddr::from(addr_a));

        let sess_handle = tokio::spawn(async move {
            disp.dispatch(InboundOutcome::Datagram {
                datagram: Box::new(dgram),
                meta,
            })
            .await;
        });

        // Uplink 10 bytes -> Target A, then Uplink 20 bytes -> Target B
        up_tx
            .send((Bytes::from(vec![1u8; 10]), TargetAddr::from(addr_a)))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        up_tx
            .send((Bytes::from(vec![2u8; 20]), TargetAddr::from(addr_b)))
            .await
            .unwrap();

        let (r1, _) = down_rx.recv().await.unwrap();
        let (r2, _) = down_rx.recv().await.unwrap();
        assert_eq!(r1.len() + r2.len(), 1_000);

        drop(up_tx);
        task_a.await.unwrap();
        task_b.await.unwrap();
        sess_handle.await.unwrap();

        services.access_log.flush().await;
        panel_srv.await.unwrap();

        let captured = batches.lock();
        assert_eq!(captured.len(), 1);
        let entries = &captured[0].entries;
        assert_eq!(entries.len(), 2);

        let entry_a = entries
            .iter()
            .find(|e| e.dest_port == addr_a.port())
            .expect("Target A entry");
        let entry_b = entries
            .iter()
            .find(|e| e.dest_port == addr_b.port())
            .expect("Target B entry");
        assert_eq!(entry_a.upload_bytes, 10);
        assert_eq!(
            entry_a.download_bytes, 300,
            "Target A downlink must be attributed to Target A, not last-uplink Target B"
        );
        assert_eq!(entry_b.upload_bytes, 20);
        assert_eq!(entry_b.download_bytes, 700);

        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_n12_direct_udp_preserves_dns_yml_group_strategy_and_falls_back_on_strict_outbound() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        use std::sync::atomic::{AtomicUsize, Ordering};

        use bytes::{BufMut, BytesMut};
        use crate::dns::{DNS_QCLASS_IN, skip_dns_name};

        const QTYPE_AAAA: u16 = 28;

        let a_queries = Arc::new(AtomicUsize::new(0));
        let aaaa_queries = Arc::new(AtomicUsize::new(0));
        let a_q_srv = Arc::clone(&a_queries);
        let aaaa_q_srv = Arc::clone(&aaaa_queries);

        // Mock DNS server answering both A (127.0.0.1) and AAAA (::1)
        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_port = dns_sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
                let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
                let name_end = skip_dns_name(&buf[..n], 12).unwrap();
                let qtype = u16::from_be_bytes([buf[name_end], buf[name_end + 1]]);
                let q_end = name_end + 4;

                let mut out = BytesMut::with_capacity(64);
                out.put_u16(tx_id);
                out.put_u16(0x8180);
                out.put_u16(1);
                out.put_u16(1);
                out.put_u16(0);
                out.put_u16(0);
                out.put_slice(&buf[12..q_end]);
                out.put_u16(0xC00C);
                out.put_u16(qtype);
                out.put_u16(DNS_QCLASS_IN);
                out.put_u32(60);
                if qtype == QTYPE_AAAA {
                    aaaa_q_srv.fetch_add(1, Ordering::Relaxed);
                    out.put_u16(16);
                    out.put_slice(&Ipv6Addr::LOCALHOST.octets());
                } else {
                    a_q_srv.fetch_add(1, Ordering::Relaxed);
                    out.put_u16(4);
                    out.put_slice(&Ipv4Addr::LOCALHOST.octets());
                }
                let _ = dns_sock.send_to(&out, peer).await;
            }
        });

        let v4_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let v4_port = v4_echo.local_addr().unwrap().port();
        let v4_task = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (n, peer) = v4_echo.recv_from(&mut buf).await.unwrap();
            v4_echo.send_to(&buf[..n], peer).await.unwrap();
        });

        // Global conf uses `dns_strategy=ipv6_first`, while `dns.yml` group explicitly forces `strategy: ipv4_only`!
        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=ss:91\ndns_strategy=ipv6_first\nban_private_ip=false\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let dns_yaml = format!(
            "\"udp://127.0.0.1:{dns_port}\":\n  strategy: ipv4_only\n  rules:\n    - \"domain:soga.internal\"\n"
        );
        services
            .dns
            .reload_dns_yaml_bytes(dns_yaml.as_bytes())
            .unwrap();

        let spec = NodeSpec::new(91, ServerType::Ss);
        let users = [ProxyUser {
            id: 91,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("pw".to_string()),
        }];
        let user_store = Arc::new(CoreUserStore::from_users(&users));
        let ip_cache =
            IpCacheManager::load_and_spawn(&conf, spec, services.cancel.child_token()).await;
        let limiters = services.limiters.for_node(spec, 0, 0);
        limiters.update_users(&users);
        let audit = AuditEngine::new(
            &conf,
            Some(Arc::clone(&services.geo)),
            Arc::clone(&services.dns),
            Arc::clone(&services.global_block_list),
            Arc::clone(&services.global_white_list),
        );
        let disp = Dispatcher::new(
            spec,
            &conf,
            false,
            user_store,
            ip_cache,
            limiters,
            audit,
            Arc::clone(&services.router),
            Arc::clone(&services.access_log),
            services.cancel.child_token(),
        );

        // 1. Default `direct` (`Ipv6First`) MUST honor `dns.yml`'s `strategy: ipv4_only` without sending any AAAA query!
        let (up_tx, up_rx) = mpsc::channel::<(Bytes, TargetAddr)>(8);
        let (down_tx, mut down_rx) = mpsc::channel::<(Bytes, TargetAddr)>(8);
        let dgram = ChannelInboundDatagram::new(up_rx, move |b, t| {
            let tx = down_tx.clone();
            async move {
                let len = b.len();
                let _ = tx.send((b, t)).await;
                Ok(len)
            }
        });
        let mut meta = ConnectionMeta::new("127.0.0.1:47771".parse().unwrap(), "udp");
        meta.user_id = Some(91);
        let dom_target = TargetAddr::new("v4group.soga.internal", v4_port);
        meta.target = Some(dom_target.clone());

        let disp_c = Arc::clone(&disp);
        let h1 = tokio::spawn(async move {
            disp_c
                .dispatch(InboundOutcome::Datagram {
                    datagram: Box::new(dgram),
                    meta,
                })
                .await;
        });

        up_tx
            .send((Bytes::from_static(b"n12-group-v4"), dom_target))
            .await
            .unwrap();
        let (rep, _) = tokio::time::timeout(Duration::from_secs(2), down_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rep.as_ref(), b"n12-group-v4");
        assert!(a_queries.load(Ordering::Relaxed) >= 1);
        assert_eq!(
            aaaa_queries.load(Ordering::Relaxed),
            0,
            "direct UDP must preserve dns.yml group ipv4_only strategy instead of overriding with ipv6_first"
        );
        drop(up_tx);
        v4_task.await.unwrap();
        h1.await.unwrap();

        // 2. When a direct outbound explicitly forces `listen_strategy = "ipv6_only"`, empty IPv6 after first
        //    `ipv4_only` group lookup triggers fallback lookup with `Some(Ipv6Only)` to fetch AAAA!
        if let Ok(v6_echo) = UdpSocket::bind("[::1]:0").await {
            let v6_port = v6_echo.local_addr().unwrap().port();
            let v6_task = tokio::spawn(async move {
                let mut buf = [0u8; 128];
                let (n, peer) = v6_echo.recv_from(&mut buf).await.unwrap();
                v6_echo.send_to(&buf[..n], peer).await.unwrap();
            });

            let routes_toml = r#"
enable = true
default_out = "strict-v6-direct"

[[outs]]
name = "strict-v6-direct"
type = "direct"
listen_strategy = "ipv6_only"
"#;
            services
                .router
                .reload_routes_toml_bytes(routes_toml.as_bytes())
                .unwrap();

            let (up_tx2, up_rx2) = mpsc::channel::<(Bytes, TargetAddr)>(8);
            let (down_tx2, mut down_rx2) = mpsc::channel::<(Bytes, TargetAddr)>(8);
            let dgram2 = ChannelInboundDatagram::new(up_rx2, move |b, t| {
                let tx = down_tx2.clone();
                async move {
                    let len = b.len();
                    let _ = tx.send((b, t)).await;
                    Ok(len)
                }
            });
            let mut meta2 = ConnectionMeta::new("127.0.0.1:47772".parse().unwrap(), "udp");
            meta2.user_id = Some(91);
            let dom_target2 = TargetAddr::new("dual.soga.internal", v6_port);
            meta2.target = Some(dom_target2.clone());

            let h2 = tokio::spawn(async move {
                disp.dispatch(InboundOutcome::Datagram {
                    datagram: Box::new(dgram2),
                    meta: meta2,
                })
                .await;
            });

            up_tx2
                .send((Bytes::from_static(b"n12-fallback-v6"), dom_target2))
                .await
                .unwrap();
            let (rep2, _) = tokio::time::timeout(Duration::from_secs(2), down_rx2.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(rep2.as_ref(), b"n12-fallback-v6");
            assert!(aaaa_queries.load(Ordering::Relaxed) >= 1);

            drop(up_tx2);
            v6_task.await.unwrap();
            h2.await.unwrap();
        }

        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_n24_direct_outbound_with_server_does_not_prefilter_opposite_family_client_target() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // Redirected local IPv4 TCP + UDP echo endpoints
        let tcp_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_srv.local_addr().unwrap().port();
        let tcp_task = tokio::spawn(async move {
            let (mut sock, _) = tcp_srv.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_srv.local_addr().unwrap().port();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (n, peer) = udp_srv.recv_from(&mut buf).await.unwrap();
            udp_srv.send_to(&buf[..n], peer).await.unwrap();
        });

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=ss:92\nban_private_ip=false\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let routes_toml = format!(
            r#"
enable = true

[[routes]]
protocol = "tcp"
rules = ["*"]
  [[routes.outs]]
  name = "direct-fixed-v4-tcp"
  type = "direct"
  server = "127.0.0.1"
  port = {tcp_port}
  listen_ipv4 = "127.0.0.1"

[[routes]]
protocol = "udp"
rules = ["*"]
  [[routes.outs]]
  name = "direct-fixed-v4-udp"
  type = "direct"
  server = "127.0.0.1"
  port = {udp_port}
  listen_ipv4 = "127.0.0.1"
"#
        );
        services
            .router
            .reload_routes_toml_bytes(routes_toml.as_bytes())
            .unwrap();

        let spec = NodeSpec::new(92, ServerType::Ss);
        let users = [ProxyUser {
            id: 92,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("pw".to_string()),
        }];
        let user_store = Arc::new(CoreUserStore::from_users(&users));
        let ip_cache =
            IpCacheManager::load_and_spawn(&conf, spec, services.cancel.child_token()).await;
        let limiters = services.limiters.for_node(spec, 0, 0);
        limiters.update_users(&users);
        let audit = AuditEngine::new(
            &conf,
            Some(Arc::clone(&services.geo)),
            Arc::clone(&services.dns),
            Arc::clone(&services.global_block_list),
            Arc::clone(&services.global_white_list),
        );
        let disp = Dispatcher::new(
            spec,
            &conf,
            false,
            user_store,
            ip_cache,
            limiters,
            audit,
            Arc::clone(&services.router),
            Arc::clone(&services.access_log),
            services.cancel.child_token(),
        );

        // 1. Client requests IPv6 target `[2001:4860:4860::8888]:443` over TCP -> redirected cleanly to IPv4 `127.0.0.1:tcp_port`!
        let v6_tcp_target = TargetAddr::new("2001:4860:4860::8888".parse::<IpAddr>().unwrap(), 443);
        let (mut cli_tcp, srv_tcp) = tokio::io::duplex(256);
        let mut tcp_meta = ConnectionMeta::new("127.0.0.1:48881".parse().unwrap(), "tcp");
        tcp_meta.user_id = Some(92);
        tcp_meta.target = Some(v6_tcp_target);

        let disp_tcp = Arc::clone(&disp);
        let h_tcp = tokio::spawn(async move {
            disp_tcp
                .dispatch(InboundOutcome::Stream {
                    stream: Box::new(srv_tcp),
                    meta: tcp_meta,
                })
                .await;
        });
        cli_tcp.write_all(b"n24-tcp-v6-to-v4").await.unwrap();
        cli_tcp.shutdown().await.unwrap();
        let mut tcp_echoed = Vec::new();
        cli_tcp.read_to_end(&mut tcp_echoed).await.unwrap();
        assert_eq!(tcp_echoed, b"n24-tcp-v6-to-v4");
        tcp_task.await.unwrap();
        h_tcp.await.unwrap();

        // 2. Client requests IPv6 target `[2001:4860:4860::8888]:53` over UDP -> redirected cleanly to IPv4 `127.0.0.1:udp_port`
        //    AND reply source TargetAddr is restored to `[2001:4860:4860::8888]:53`!
        let v6_udp_target = TargetAddr::new("2001:4860:4860::8888".parse::<IpAddr>().unwrap(), 53);
        let (up_tx, up_rx) = mpsc::channel::<(Bytes, TargetAddr)>(8);
        let (down_tx, mut down_rx) = mpsc::channel::<(Bytes, TargetAddr)>(8);
        let dgram = ChannelInboundDatagram::new(up_rx, move |b, t| {
            let tx = down_tx.clone();
            async move {
                let len = b.len();
                let _ = tx.send((b, t)).await;
                Ok(len)
            }
        });
        let mut udp_meta = ConnectionMeta::new("127.0.0.1:48882".parse().unwrap(), "udp");
        udp_meta.user_id = Some(92);
        udp_meta.target = Some(v6_udp_target.clone());

        let h_udp = tokio::spawn(async move {
            disp.dispatch(InboundOutcome::Datagram {
                datagram: Box::new(dgram),
                meta: udp_meta,
            })
            .await;
        });

        up_tx
            .send((Bytes::from_static(b"n24-udp-v6-to-v4"), v6_udp_target.clone()))
            .await
            .unwrap();
        let (udp_rep, restored_src) = tokio::time::timeout(Duration::from_secs(2), down_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(udp_rep.as_ref(), b"n24-udp-v6-to-v4");
        assert_eq!(restored_src, v6_udp_target);

        drop(up_tx);
        udp_task.await.unwrap();
        h_udp.await.unwrap();
        services.shutdown().await;
    }

    #[tokio::test]
    async fn test_issue_13_native_ssr_udp_reuses_active_cid_from_same_device_ip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_echo.local_addr().unwrap().port();
        let (tcp_hold_tx, tcp_hold_rx) = tokio::sync::oneshot::channel::<()>();
        let tcp_task = tokio::spawn(async move {
            let (mut sock, _) = tcp_echo.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            let _ = tcp_hold_rx.await;
            let _ = sock.shutdown().await;
        });

        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_echo.local_addr().unwrap();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, peer) = udp_echo.recv_from(&mut buf).await.unwrap();
            udp_echo.send_to(&buf[..n], peer).await.unwrap();
        });

        let conf = Arc::new(
            load_with_env(
                &CliArgs::default(),
                Some("nodes=ssr:93\nban_private_ip=false\nip_user_cache_save_enable=false"),
                &[],
            )
            .unwrap(),
        );
        let services = Services::new(Arc::clone(&conf)).await.unwrap();
        let spec = NodeSpec::new(93, ServerType::Ssr);

        // Strict `device_limit = 1` so TCP (`Cid(424242)`) + native UDP (`ssr_client_id = None`)
        // from the same `203.0.113.55` only succeeds if UDP looks up and reuses `Cid(424242)`!
        let users = [ProxyUser {
            id: 93,
            speed_limit_bps: 0,
            device_limit: 1,
            tcp_limit: 0,
            credential: PanelCredential::Password("ssr-pw".to_string()),
        }];
        let user_store = Arc::new(CoreUserStore::from_users(&users));
        let ip_cache =
            IpCacheManager::load_and_spawn(&conf, spec, services.cancel.child_token()).await;
        let limiters = services.limiters.for_node(spec, 0, 0);
        limiters.update_users(&users);
        let audit = AuditEngine::new(
            &conf,
            Some(Arc::clone(&services.geo)),
            Arc::clone(&services.dns),
            Arc::clone(&services.global_block_list),
            Arc::clone(&services.global_white_list),
        );
        let disp = Dispatcher::new(
            spec,
            &conf,
            false,
            user_store,
            ip_cache,
            limiters,
            audit,
            Arc::clone(&services.router),
            Arc::clone(&services.access_log),
            services.cancel.child_token(),
        );

        let (mut cli_tcp, srv_tcp) = tokio::io::duplex(256);
        let mut tcp_meta = ConnectionMeta::new("203.0.113.55:50001".parse().unwrap(), "tcp");
        tcp_meta.user_id = Some(93);
        tcp_meta.ssr_client_id = Some(424_242);
        tcp_meta.target = Some(TargetAddr::new("127.0.0.1", tcp_port));

        let disp_tcp = Arc::clone(&disp);
        let h_tcp = tokio::spawn(async move {
            disp_tcp
                .dispatch(InboundOutcome::Stream {
                    stream: Box::new(srv_tcp),
                    meta: tcp_meta,
                })
                .await;
        });

        cli_tcp.write_all(b"ssr-tcp").await.unwrap();
        let mut tcp_rep = [0u8; 7];
        cli_tcp.read_exact(&mut tcp_rep).await.unwrap();
        assert_eq!(&tcp_rep, b"ssr-tcp");

        // Now send native SSR UDP (`ssr_client_id = None`) from the SAME IP `203.0.113.55` while TCP is active
        let (up_tx, up_rx) = mpsc::channel::<(Bytes, TargetAddr)>(8);
        let (down_tx, mut down_rx) = mpsc::channel::<(Bytes, TargetAddr)>(8);
        let dgram = ChannelInboundDatagram::new(up_rx, move |b, t| {
            let tx = down_tx.clone();
            async move {
                let len = b.len();
                let _ = tx.send((b, t)).await;
                Ok(len)
            }
        });
        let mut udp_meta = ConnectionMeta::new("203.0.113.55:50002".parse().unwrap(), "udp");
        udp_meta.user_id = Some(93);
        udp_meta.ssr_client_id = None;
        udp_meta.target = Some(TargetAddr::from(udp_addr));

        let h_udp = tokio::spawn(async move {
            disp.dispatch(InboundOutcome::Datagram {
                datagram: Box::new(dgram),
                meta: udp_meta,
            })
            .await;
        });

        up_tx
            .send((Bytes::from_static(b"ssr-udp-same-cid"), TargetAddr::from(udp_addr)))
            .await
            .unwrap();
        let (udp_rep, _) = tokio::time::timeout(Duration::from_secs(2), down_rx.recv())
            .await
            .expect("native SSR UDP from same IP must share active TCP cid under device_limit=1")
            .unwrap();
        assert_eq!(udp_rep.as_ref(), b"ssr-udp-same-cid");

        drop(up_tx);
        let _ = tcp_hold_tx.send(());
        drop(cli_tcp);
        udp_task.await.unwrap();
        tcp_task.await.unwrap();
        h_udp.await.unwrap();
        h_tcp.await.unwrap();
        services.shutdown().await;
    }
}
