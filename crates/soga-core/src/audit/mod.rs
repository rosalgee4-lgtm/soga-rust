use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use hashbrown::HashSet;
use parking_lot::Mutex;
use soga_config::{Conf, DnsStrategy};
use soga_panel::{AuditLogRecord, PanelAuditRule};
use soga_proxy::{TargetAddr, TargetHost, canonical_ip};

use crate::dns::{CompiledPanelDnsRoutes, DnsResolver};
use crate::rules::{AuditRuleIndex, BareRuleMode, GeoStore, MatchInput, PortRangeSet, RuleIndex};
use crate::sniff::{is_tcp_bittorrent_payload, is_udp_bittorrent_packet};

/// Reason a connection or datagram was rejected by the 7-stage [`AuditEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditRejectReason {
    BlockList,
    ForbiddenPort(u16),
    ForbiddenBitTorrent,
    PrivateIpPreDns(IpAddr),
    PanelAuditRule { audit_id: u32 },
    DnsResolutionFailed(String),
    PrivateIpPostDns(IpAddr),
}

impl std::fmt::Display for AuditRejectReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BlockList => f.write_str("blocked by blockList / node block_rules"),
            Self::ForbiddenPort(p) => write!(f, "blocked by forbidden_ports ({p})"),
            Self::ForbiddenBitTorrent => f.write_str("blocked by forbidden_bit_torrent"),
            Self::PrivateIpPreDns(ip) => write!(f, "blocked literal private/reserved IP ({ip})"),
            Self::PanelAuditRule { audit_id } => {
                write!(f, "blocked by panel audit rule #{audit_id}")
            }
            Self::DnsResolutionFailed(msg) => write!(f, "DNS resolution failed: {msg}"),
            Self::PrivateIpPostDns(ip) => {
                write!(f, "blocked post-DNS private/reserved IP ({ip})")
            }
        }
    }
}

/// Outcome of the 7-stage [`AuditEngine::evaluate`] pipeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditVerdict {
    Allow {
        /// Resolved destination IP addresses (non-empty for both literal IP targets and resolved domains).
        resolved_ips: Vec<IpAddr>,
    },
    Reject(AuditRejectReason),
}

/// Connection/packet context evaluated by [`AuditEngine::evaluate`].
#[derive(Clone, Copy, Debug)]
pub struct AuditRequest<'a> {
    pub user_id: Option<u32>,
    pub client_ip: Option<IpAddr>,
    pub target: &'a TargetAddr,
    pub sniffed_domain: Option<&'a str>,
    pub sniff_protocol: Option<&'a str>,
    pub is_bittorrent: bool,
    pub is_udp: bool,
    pub payload: Option<&'a [u8]>,
    pub dns_strategy_override: Option<DnsStrategy>,
}

/// Comprehensive SSRF / private / loopback / link-local / CGNAT / ULA / multicast IP detector.
pub fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // 0.0.0.0/8 (This network / unspecified)
            o[0] == 0
                // 10.0.0.0/8 (RFC 1918)
                || o[0] == 10
                // 100.64.0.0/10 (RFC 6598 Carrier-Grade NAT)
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                // 127.0.0.0/8 (Loopback)
                || o[0] == 127
                // 169.254.0.0/16 (Link-Local / Cloud IMDS 169.254.169.254)
                || (o[0] == 169 && o[1] == 254)
                // 172.16.0.0/12 (RFC 1918)
                || (o[0] == 172 && (o[1] & 0xF0) == 16)
                // 192.168.0.0/16 (RFC 1918)
                || (o[0] == 192 && o[1] == 168)
                // 224.0.0.0/4 (Multicast) & 240.0.0.0/4 (Reserved + 255.255.255.255 Broadcast)
                || o[0] >= 224
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            // `::` (Unspecified) or `::1` (Loopback)
            v6.is_unspecified()
                || v6.is_loopback()
                // `fc00::/7` (RFC 4193 Unique Local Address)
                || (seg[0] & 0xfe00) == 0xfc00
                // `fe80::/10` (Link-Local)
                || (seg[0] & 0xffc0) == 0xfe80
                // `ff00::/8` (Multicast)
                || (seg[0] & 0xff00) == 0xff00
        }
    }
}

#[derive(Clone, Debug)]
struct GlobalAuditPolicy {
    forbidden_bit_torrent: bool,
    forbidden_ports: PortRangeSet,
    ban_private_ip: bool,
    exempt_user_ids: HashSet<u32>,
    detect_packet: bool,
    detect_packet_max_len: usize,
}

impl GlobalAuditPolicy {
    fn from_conf(conf: &Conf) -> Self {
        let a = &conf.audit_sniff;
        let mut forbidden_ports = PortRangeSet::new();
        for item in &a.forbidden_ports {
            forbidden_ports.insert_spec(item);
        }

        let mut exempt_user_ids = HashSet::new();
        for raw_uid in &a.block_list_white_user_id {
            for tok in raw_uid.split(',') {
                if let Ok(uid) = tok.trim().parse::<u32>() {
                    exempt_user_ids.insert(uid);
                }
            }
        }

        Self {
            forbidden_bit_torrent: a.forbidden_bit_torrent,
            forbidden_ports,
            ban_private_ip: a.ban_private_ip,
            exempt_user_ids,
            detect_packet: a.detect_packet,
            detect_packet_max_len: a.detect_packet_max_len.max(1) as usize,
        }
    }
}

/// Node-scoped 7-stage ordered traffic audit & DNS resolution engine.
///
/// ### Ordered 7-Stage Pipeline
/// 1. **Whitelist Short-Circuit**: `block_list_white_user_id`, global `whiteList`, and panel `white_list`.
/// 2. **BlockList & Forbidden Ports**: local/remote `blockList`, panel `block_rules`, and `forbidden_ports`.
/// 3. **BitTorrent Detection**: `forbidden_bit_torrent` (global OR node-level) across TCP & UDP signatures.
/// 4. **Pre-DNS `ban_private_ip`**: rejects literal private/reserved IPv4/IPv6 destinations before network dial.
/// 5. **Panel `PanelAuditRule` (`id`, `rule`)**: matches domain, IP, and optional `detect_packet` payload;
///    records `AuditLogRecord { user_id, audit_id }` into the thread-safe submission queue before rejecting!
/// 6. **DNS Resolution**: resolves target domain via [`DnsResolver`] (with `PanelDnsRoute` overrides) and
///    re-verifies IP-based `blockList` / `PanelAuditRule` against resolved IPs.
/// 7. **Post-DNS `ban_private_ip` Re-Verification**: blocks DNS rebinding to `127.0.0.1`, `169.254.169.254`,
///    RFC 1918, CGNAT, or IPv6 ULA/loopback!
pub struct AuditEngine {
    dns: Arc<DnsResolver>,
    global_block_list: Arc<RuleIndex>,
    global_white_list: Arc<RuleIndex>,
    global_policy: ArcSwap<GlobalAuditPolicy>,
    node_white_list: RuleIndex,
    node_block_rules: RuleIndex,
    panel_audit_rules: AuditRuleIndex,
    node_forbidden_bt: std::sync::atomic::AtomicBool,
    panel_dns_routes: ArcSwap<CompiledPanelDnsRoutes>,
    audit_log_queue: Mutex<Vec<AuditLogRecord>>,
    audit_log_dedup: Mutex<HashSet<(u32, u32)>>,
}

impl std::fmt::Debug for AuditEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEngine")
            .field("queued_audit_logs", &self.audit_log_queue.lock().len())
            .finish()
    }
}

impl AuditEngine {
    pub fn new(
        conf: &Conf,
        geo: Option<Arc<GeoStore>>,
        dns: Arc<DnsResolver>,
        global_block_list: Arc<RuleIndex>,
        global_white_list: Arc<RuleIndex>,
    ) -> Arc<Self> {
        Arc::new(Self {
            dns,
            global_block_list,
            global_white_list,
            global_policy: ArcSwap::from_pointee(GlobalAuditPolicy::from_conf(conf)),
            node_white_list: RuleIndex::with_mode(geo.clone(), BareRuleMode::DomainSuffix),
            node_block_rules: RuleIndex::with_mode(geo.clone(), BareRuleMode::DomainSuffix),
            panel_audit_rules: AuditRuleIndex::new(geo),
            node_forbidden_bt: std::sync::atomic::AtomicBool::new(false),
            panel_dns_routes: ArcSwap::from_pointee(CompiledPanelDnsRoutes::default()),
            audit_log_queue: Mutex::new(Vec::new()),
            audit_log_dedup: Mutex::new(HashSet::new()),
        })
    }

    pub fn update_global_conf(&self, conf: &Conf) {
        self.global_policy
            .store(Arc::new(GlobalAuditPolicy::from_conf(conf)));
    }

    /// Hot-updates panel-pushed node audit rules, node block rules, node whitelist, `forbidden_bit_torrent`, and `dns_routes`.
    pub fn update_panel_policy(
        &self,
        audit_rules: &[PanelAuditRule],
        node_block_rules: &[String],
        node_white_list: &[String],
        node_forbidden_bt: bool,
        compiled_dns_routes: CompiledPanelDnsRoutes,
    ) {
        let _ = self.panel_audit_rules.update_rules(audit_rules);
        let _ = self.node_block_rules.reload_from_lines(node_block_rules);
        let _ = self.node_white_list.reload_from_lines(node_white_list);
        self.node_forbidden_bt
            .store(node_forbidden_bt, std::sync::atomic::Ordering::Relaxed);
        self.panel_dns_routes.store(Arc::new(compiled_dns_routes));
    }

    /// Recompiles node-scoped Geo rules when `GeoStore` updates `.dat` files.
    pub fn recompile_geo(&self) {
        let _ = self.node_white_list.recompile();
        let _ = self.node_block_rules.recompile();
        let _ = self.panel_audit_rules.recompile();
    }

    fn enqueue_audit_hit(&self, user_id: Option<u32>, audit_id: u32) {
        let Some(uid) = user_id else {
            return;
        };
        let mut dedup = self.audit_log_dedup.lock();
        if dedup.insert((uid, audit_id)) {
            self.audit_log_queue.lock().push(AuditLogRecord {
                user_id: uid,
                audit_id,
            });
        }
    }

    /// Atomically drains accumulated `AuditLogRecord` items for `panel.submit(...)`.
    pub fn drain_audit_logs(&self) -> Vec<AuditLogRecord> {
        self.audit_log_dedup.lock().clear();
        std::mem::take(&mut *self.audit_log_queue.lock())
    }

    #[inline]
    pub fn panel_dns_routes(&self) -> Arc<CompiledPanelDnsRoutes> {
        self.panel_dns_routes.load_full()
    }

    /// Executes the ordered audit & DNS resolution pipeline ( -> ->).
    pub async fn evaluate(&self, req: &AuditRequest<'_>) -> AuditVerdict {
        let policy = self.global_policy.load_full();
        let network = if req.is_udp { "udp" } else { "tcp" };

        let user_exempt = req
            .user_id
            .is_some_and(|uid| policy.exempt_user_ids.contains(&uid));

        // -------------------------------------------------------------------
        // Pre-target stream/datagram protocol & DPI checks (`:17875..18195`)
        // -------------------------------------------------------------------
        if !user_exempt {
            let forbid_bt = policy.forbidden_bit_torrent
                || self
                    .node_forbidden_bt
                    .load(std::sync::atomic::Ordering::Relaxed);
            if forbid_bt {
                let payload_is_bt = req.payload.is_some_and(|p| {
                    if req.is_udp {
                        is_udp_bittorrent_packet(p)
                    } else {
                        is_tcp_bittorrent_payload(p)
                    }
                });
                if req.is_bittorrent || req.sniff_protocol == Some("bt") || payload_is_bt {
                    return AuditVerdict::Reject(AuditRejectReason::ForbiddenBitTorrent);
                }
            }

            // `:17968, 18100..18195`: `detect_packet` runs regex-only DPI against both
            // `panel_audit_rules` and `blockList` (`global_block_list` / `node_block_rules`)
            // on non-TLS/non-QUIC packet payloads truncated to `detect_packet_max_len`.
            if policy.detect_packet
                && req.sniff_protocol != Some("tls")
                && req.sniff_protocol != Some("quic")
                && let Some(buf) = req.payload
            {
                let dpi = &buf[..buf.len().min(policy.detect_packet_max_len)];
                if !dpi.is_empty() {
                    if let Some(audit_id) = self.panel_audit_rules.match_payload_audit_id(dpi) {
                        self.enqueue_audit_hit(req.user_id, audit_id);
                        return AuditVerdict::Reject(AuditRejectReason::PanelAuditRule { audit_id });
                    }
                    if self.global_block_list.matches_payload_regex(dpi)
                        || self.node_block_rules.matches_payload_regex(dpi)
                    {
                        return AuditVerdict::Reject(AuditRejectReason::BlockList);
                    }
                }
            }
        }

        // -------------------------------------------------------------------
        // Target DNS Resolution (`:16587..16667`):
        // Resolves `TargetHost::Domain` BEFORE so IP/GeoIP `whiteList` rules
        // naturally take precedence over catch-all `blockList` rules (`port:1-65535`).
        // -------------------------------------------------------------------
        let (resolved_ips, is_literal_ip) = match &req.target.host {
            TargetHost::Ip(ip) => (vec![canonical_ip(*ip)], true),
            TargetHost::Domain(dom) => {
                let p_routes = self.panel_dns_routes.load_full();
                let p_opt = (!p_routes.is_empty()).then_some(&*p_routes);
                match self
                    .dns
                    .resolve_with_context(dom, req.dns_strategy_override, req.client_ip, p_opt)
                    .await
                {
                    Ok(ips) => (ips, false),
                    Err(err) => {
                        return AuditVerdict::Reject(AuditRejectReason::DnsResolutionFailed(
                            err.to_string(),
                        ));
                    }
                }
            }
        };

        // -------------------------------------------------------------------
        // `:16670..16748` -> `:15759..15852`:
        // Pass 1 evaluates `(target.as_domain(), &resolved_ips, port)`.
        // Pass 2 (only if Pass 1 allowed and `sniffed_domain` differs from `target.as_domain()`)
        // evaluates `(Some(sniffed_domain), &resolved_ips, port)` so a spoofed `Host` / SNI
        // can never whitelist a blocked target, nor can a benign target whitelist a blocked SNI.
        // -------------------------------------------------------------------
        if !user_exempt {
            let primary_domain = req.target.host.as_domain();
            if let Err(reason) = self.evaluate_b160f0_rules(
                primary_domain,
                &resolved_ips,
                req,
                network,
                &policy.forbidden_ports,
            ) {
                return AuditVerdict::Reject(reason);
            }

            if let Some(sniff_dom) = req.sniffed_domain.filter(|s| !s.is_empty())
                && Some(sniff_dom) != primary_domain
                && let Err(reason) = self.evaluate_b160f0_rules(
                    Some(sniff_dom),
                    &resolved_ips,
                    req,
                    network,
                    &policy.forbidden_ports,
                )
            {
                return AuditVerdict::Reject(reason);
            }
        }

        // -------------------------------------------------------------------
        // `ban_private_ip` Verification (`:15853..15905` + SSRF multi-A / Host-spoof guard):
        // Rejects any private/reserved destination IP unless that specific IP is explicitly matched
        // by an `ip:` / `cidr:` / `geoip:` rule in `global_white_list` or `node_white_list`.
        // -------------------------------------------------------------------
        if policy.ban_private_ip {
            for &rip in &resolved_ips {
                if is_private_or_reserved_ip(rip) && !self.is_ip_explicitly_whitelisted(rip) {
                    let reason = if is_literal_ip {
                        AuditRejectReason::PrivateIpPreDns(rip)
                    } else {
                        AuditRejectReason::PrivateIpPostDns(rip)
                    };
                    return AuditVerdict::Reject(reason);
                }
            }
        }

        AuditVerdict::Allow { resolved_ips }
    }

    #[inline]
    fn is_ip_explicitly_whitelisted(&self, ip: IpAddr) -> bool {
        self.global_white_list.matches_ip_only(ip) || self.node_white_list.matches_ip_only(ip)
    }

    /// Evaluates one `(domain_opt, resolved_ips)` pass following `soga_core__audit_B160F0`:
    /// 1. `global_white_list` / `node_white_list` -> `Ok(())`
    /// 2. `panel_audit_rules` -> enqueue `AuditLogRecord` + `Err(PanelAuditRule)`
    /// 3. `forbidden_ports` / `global_block_list` / `node_block_rules` -> `Err(ForbiddenPort | BlockList)`
    fn evaluate_b160f0_rules(
        &self,
        domain_opt: Option<&str>,
        resolved_ips: &[IpAddr],
        req: &AuditRequest<'_>,
        network: &str,
        forbidden_ports: &PortRangeSet,
    ) -> Result<(), AuditRejectReason> {
        let index_matches = |idx: &RuleIndex| -> bool {
            if idx.is_empty() {
                return false;
            }
            let base = MatchInput {
                domain: domain_opt,
                ip: None,
                port: Some(req.target.port),
                network: Some(network),
                sniff_protocol: req.sniff_protocol,
                user_id: req.user_id,
                payload: None,
            };
            if resolved_ips.is_empty() {
                return idx.matches(&base);
            }
            for &ip in resolved_ips {
                let mut m = base;
                m.ip = Some(ip);
                if idx.matches(&m) {
                    return true;
                }
            }
            false
        };

        // 1. `whiteList` + panel `white_list` (`:15759, 15779`)
        if index_matches(&self.global_white_list) || index_matches(&self.node_white_list) {
            return Ok(());
        }

        // 2. `panel_audit_rules` (`:15781`)
        if !self.panel_audit_rules.is_empty() {
            let base = MatchInput {
                domain: domain_opt,
                ip: None,
                port: Some(req.target.port),
                network: Some(network),
                sniff_protocol: req.sniff_protocol,
                user_id: req.user_id,
                payload: None,
            };
            if resolved_ips.is_empty() {
                if let Some(audit_id) = self.panel_audit_rules.match_audit_id(&base) {
                    self.enqueue_audit_hit(req.user_id, audit_id);
                    return Err(AuditRejectReason::PanelAuditRule { audit_id });
                }
            } else {
                for &ip in resolved_ips {
                    let mut m = base;
                    m.ip = Some(ip);
                    if let Some(audit_id) = self.panel_audit_rules.match_audit_id(&m) {
                        self.enqueue_audit_hit(req.user_id, audit_id);
                        return Err(AuditRejectReason::PanelAuditRule { audit_id });
                    }
                }
            }
        }

        // 3. `forbidden_ports` + `global_block_list` + `node_block_rules` (`:15836`)
        if forbidden_ports.contains(req.target.port) {
            return Err(AuditRejectReason::ForbiddenPort(req.target.port));
        }
        if index_matches(&self.global_block_list) || index_matches(&self.node_block_rules) {
            return Err(AuditRejectReason::BlockList);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use bytes::{BufMut, BytesMut};
    use soga_config::{CliArgs, load_with_env};
    use tokio::net::UdpSocket;

    use super::*;
    use crate::dns::{DNS_QCLASS_IN, DNS_QTYPE_A, skip_dns_name};

    #[tokio::test]
    async fn test_7_stage_audit_pipeline_whitelist_bt_panel_audit_and_post_dns_rebinding_ban() {
        // Mock DNS server resolving `rebind.attacker.test` -> `169.254.169.254` (Cloud Metadata SSRF!)
        // and `safe.public.test` -> `93.184.216.34`
        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_port = dns_sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
                let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
                let q_end = skip_dns_name(&buf[..n], 12).unwrap() + 4;
                let q_str = String::from_utf8_lossy(&buf[12..q_end]).to_ascii_lowercase();
                let ip = if q_str.contains("rebind") {
                    Ipv4Addr::new(169, 254, 169, 254)
                } else {
                    Ipv4Addr::new(93, 184, 216, 34)
                };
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
                out.put_slice(&ip.octets());
                let _ = dns_sock.send_to(&out, peer).await;
            }
        });

        let conf_str = format!(
            "nodes=vless:1\n\
             default_dns=udp://127.0.0.1:{dns_port}\n\
             dns_strategy=ipv4_only\n\
             forbidden_bit_torrent=true\n\
             forbidden_ports=25,465\n\
             ban_private_ip=true\n\
             detect_packet=true\n\
             block_list_white_user_id=9999\n"
        );
        let conf = load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap();
        let geo = GeoStore::from_in_memory(None, None).unwrap();
        let dns = DnsResolver::new(&conf, Arc::clone(&geo));

        let block_idx = Arc::new(
            RuleIndex::from_lines(
                ["domain:blocked-malware.org"],
                Some(Arc::clone(&geo)),
                BareRuleMode::DomainSuffix,
            )
            .unwrap(),
        );
        let white_idx = Arc::new(
            RuleIndex::from_lines(
                ["full:vip.blocked-malware.org"],
                Some(Arc::clone(&geo)),
                BareRuleMode::DomainSuffix,
            )
            .unwrap(),
        );

        let engine = AuditEngine::new(&conf, Some(Arc::clone(&geo)), dns, block_idx, white_idx);
        engine.update_panel_policy(
            &[PanelAuditRule {
                id: 42,
                rule: r"regexp:(Subject|HELO|X-Spam-Inject)".to_string(),
            }],
            &[],
            &[],
            true,
            CompiledPanelDnsRoutes::default(),
        );

        // Stage 1: Whitelist short-circuit allows `vip.blocked-malware.org` even though `domain:blocked-malware.org` is in blockList!
        let t_vip = TargetAddr::new("vip.blocked-malware.org", 443);
        let v1 = engine
            .evaluate(&AuditRequest {
                user_id: Some(100),
                client_ip: None,
                target: &t_vip,
                sniffed_domain: None,
                sniff_protocol: None,
                is_bittorrent: false,
                is_udp: false,
                payload: None,
                dns_strategy_override: None,
            })
            .await;
        assert!(matches!(v1, AuditVerdict::Allow { .. }));

        // Stage 2: BlockList & Forbidden Port
        let t_blk = TargetAddr::new("sub.blocked-malware.org", 443);
        assert_eq!(
            engine
                .evaluate(&AuditRequest {
                    user_id: Some(100),
                    client_ip: None,
                    target: &t_blk,
                    sniffed_domain: None,
                    sniff_protocol: None,
                    is_bittorrent: false,
                    is_udp: false,
                    payload: None,
                    dns_strategy_override: None,
                })
                .await,
            AuditVerdict::Reject(AuditRejectReason::BlockList)
        );

        let t_smtp = TargetAddr::new("safe.public.test", 25);
        assert_eq!(
            engine
                .evaluate(&AuditRequest {
                    user_id: Some(100),
                    client_ip: None,
                    target: &t_smtp,
                    sniffed_domain: None,
                    sniff_protocol: None,
                    is_bittorrent: false,
                    is_udp: false,
                    payload: None,
                    dns_strategy_override: None,
                })
                .await,
            AuditVerdict::Reject(AuditRejectReason::ForbiddenPort(25))
        );

        // Stage 3: BitTorrent wire signature rejected!
        let t_safe = TargetAddr::new("safe.public.test", 6881);
        assert_eq!(
            engine
                .evaluate(&AuditRequest {
                    user_id: Some(100),
                    client_ip: None,
                    target: &t_safe,
                    sniffed_domain: None,
                    sniff_protocol: None,
                    is_bittorrent: false,
                    is_udp: false,
                    payload: Some(b"\x13BitTorrent protocol\x00\x00\x00\x00"),
                    dns_strategy_override: None,
                })
                .await,
            AuditVerdict::Reject(AuditRejectReason::ForbiddenBitTorrent)
        );

        // Stage 4: Pre-DNS literal private IP rejected!
        let t_priv = TargetAddr::new("127.0.0.1", 8080);
        assert_eq!(
            engine
                .evaluate(&AuditRequest {
                    user_id: Some(100),
                    client_ip: None,
                    target: &t_priv,
                    sniffed_domain: None,
                    sniff_protocol: None,
                    is_bittorrent: false,
                    is_udp: false,
                    payload: None,
                    dns_strategy_override: None,
                })
                .await,
            AuditVerdict::Reject(AuditRejectReason::PrivateIpPreDns(
                "127.0.0.1".parse().unwrap()
            ))
        );

        // Stage 5: Panel Audit Rule DPI match -> records `AuditLogRecord { user_id: 100, audit_id: 42 }`!
        let v5 = engine
            .evaluate(&AuditRequest {
                user_id: Some(100),
                client_ip: None,
                target: &TargetAddr::new("safe.public.test", 587),
                sniffed_domain: None,
                sniff_protocol: None,
                is_bittorrent: false,
                is_udp: false,
                payload: Some(b"EHLO mail\r\nX-Spam-Inject: true\r\n"),
                dns_strategy_override: None,
            })
            .await;
        assert_eq!(
            v5,
            AuditVerdict::Reject(AuditRejectReason::PanelAuditRule { audit_id: 42 })
        );
        assert_eq!(
            engine.drain_audit_logs(),
            vec![AuditLogRecord {
                user_id: 100,
                audit_id: 42
            }]
        );

        // Stage 6 & 7: Post-DNS `ban_private_ip` catches DNS rebinding to `169.254.169.254`!
        let t_rebind = TargetAddr::new("rebind.attacker.test", 80);
        assert_eq!(
            engine
                .evaluate(&AuditRequest {
                    user_id: Some(100),
                    client_ip: None,
                    target: &t_rebind,
                    sniffed_domain: None,
                    sniff_protocol: None,
                    is_bittorrent: false,
                    is_udp: false,
                    payload: None,
                    dns_strategy_override: None,
                })
                .await,
            AuditVerdict::Reject(AuditRejectReason::PrivateIpPostDns(
                "169.254.169.254".parse().unwrap()
            ))
        );

        // Clean public domain passes all 7 stages and returns resolved IP!
        let v_ok = engine
            .evaluate(&AuditRequest {
                user_id: Some(100),
                client_ip: None,
                target: &TargetAddr::new("safe.public.test", 443),
                sniffed_domain: None,
                sniff_protocol: Some("tls"),
                is_bittorrent: false,
                is_udp: false,
                payload: None,
                dns_strategy_override: None,
            })
            .await;
        assert_eq!(
            v_ok,
            AuditVerdict::Allow {
                resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
            }
        );
    }

    #[tokio::test]
    async fn test_ban_private_ip_rejects_multi_a_record_and_whitelisted_ssrf_bypasses() {
        // Mock DNS server returning TWO A records `[169.254.169.254, 1.1.1.1]` (and reverse order)
        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_port = dns_sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
                let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
                let q_end = skip_dns_name(&buf[..n], 12).unwrap() + 4;
                let q_str = String::from_utf8_lossy(&buf[12..q_end]).to_ascii_lowercase();
                let ips: [Ipv4Addr; 2] = if q_str.contains("publicfirst") {
                    [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(169, 254, 169, 254)]
                } else {
                    [Ipv4Addr::new(169, 254, 169, 254), Ipv4Addr::new(1, 1, 1, 1)]
                };

                let mut out = BytesMut::with_capacity(96);
                out.put_u16(tx_id);
                out.put_u16(0x8180);
                out.put_u16(1);
                out.put_u16(2); // ANCOUNT = 2
                out.put_u16(0);
                out.put_u16(0);
                out.put_slice(&buf[12..q_end]);
                for ip in ips {
                    out.put_u16(0xC00C);
                    out.put_u16(DNS_QTYPE_A);
                    out.put_u16(DNS_QCLASS_IN);
                    out.put_u32(60);
                    out.put_u16(4);
                    out.put_slice(&ip.octets());
                }
                let _ = dns_sock.send_to(&out, peer).await;
            }
        });

        let conf_str = format!(
            "nodes=vless:1\n\
             default_dns=udp://127.0.0.1:{dns_port}\n\
             dns_strategy=ipv4_only\n\
             ban_private_ip=true\n\
             block_list_white_user_id=9999\n"
        );
        let conf = load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap();
        let geo = GeoStore::from_in_memory(None, None).unwrap();
        let dns = DnsResolver::new(&conf, Arc::clone(&geo));

        let block_idx = Arc::new(RuleIndex::new(Some(Arc::clone(&geo))));
        // Whitelist contains both `ip:1.1.1.1/32` AND `domain:allowed.example`!
        let white_idx = Arc::new(
            RuleIndex::from_lines(
                ["ip:1.1.1.1/32", "domain:allowed.example"],
                Some(Arc::clone(&geo)),
                BareRuleMode::DomainSuffix,
            )
            .unwrap(),
        );

        let engine = AuditEngine::new(&conf, Some(Arc::clone(&geo)), dns, block_idx, white_idx);
        let imds_ip: IpAddr = "169.254.169.254".parse().unwrap();

        // 1. Multi-A-record `[169.254.169.254, 1.1.1.1]` where `1.1.1.1` matches `whiteList` -> PrivateIpPostDns!
        for host in ["evil.attacker.test", "publicfirst.attacker.test"] {
            let target = TargetAddr::new(host, 80);
            let verdict = engine
                .evaluate(&AuditRequest {
                    user_id: Some(100),
                    client_ip: None,
                    target: &target,
                    sniffed_domain: None,
                    sniff_protocol: None,
                    is_bittorrent: false,
                    is_udp: false,
                    payload: None,
                    dns_strategy_override: None,
                })
                .await;
            assert_eq!(
                verdict,
                AuditVerdict::Reject(AuditRejectReason::PrivateIpPostDns(imds_ip))
            );
        }

        // 2. Spoofed `Host: allowed.example` on literal target `169.254.169.254:80` -> PrivateIpPreDns!
        let literal_imds = TargetAddr::new("169.254.169.254", 80);
        assert_eq!(
            engine
                .evaluate(&AuditRequest {
                    user_id: Some(100),
                    client_ip: None,
                    target: &literal_imds,
                    sniffed_domain: Some("allowed.example"),
                    sniff_protocol: Some("http"),
                    is_bittorrent: false,
                    is_udp: false,
                    payload: None,
                    dns_strategy_override: None,
                })
                .await,
            AuditVerdict::Reject(AuditRejectReason::PrivateIpPreDns(imds_ip))
        );

        // 3. Whitelisted domain (`rebind.allowed.example`) AND exempt user (`9999`) resolving to private IP -> rejected!
        let whitelisted_rebind = TargetAddr::new("publicfirst.allowed.example", 443);
        assert_eq!(
            engine
                .evaluate(&AuditRequest {
                    user_id: Some(9999),
                    client_ip: None,
                    target: &whitelisted_rebind,
                    sniffed_domain: None,
                    sniff_protocol: None,
                    is_bittorrent: false,
                    is_udp: false,
                    payload: None,
                    dns_strategy_override: None,
                })
                .await,
            AuditVerdict::Reject(AuditRejectReason::PrivateIpPostDns(imds_ip))
        );
    }

    #[tokio::test]
    async fn test_pure_ip_whitelist_mode_explicit_private_ip_whitelist_and_blocklist_dpi() {
        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_port = dns_sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
                let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
                let q_end = skip_dns_name(&buf[..n], 12).unwrap() + 4;
                let q_str = String::from_utf8_lossy(&buf[12..q_end]).to_ascii_lowercase();
                let ip = if q_str.contains("one") {
                    Ipv4Addr::new(1, 1, 1, 1)
                } else if q_str.contains("intranet") {
                    Ipv4Addr::new(192, 168, 1, 10)
                } else {
                    Ipv4Addr::new(8, 8, 8, 8)
                };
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
                out.put_slice(&ip.octets());
                let _ = dns_sock.send_to(&out, peer).await;
            }
        });

        let conf_str = format!(
            "nodes=vless:1\n\
             default_dns=udp://127.0.0.1:{dns_port}\n\
             dns_strategy=ipv4_only\n\
             ban_private_ip=true\n\
             detect_packet=true\n"
        );
        let conf = load_with_env(&CliArgs::default(), Some(&conf_str), &[]).unwrap();
        let geo = GeoStore::from_in_memory(None, None).unwrap();
        let dns = DnsResolver::new(&conf, Arc::clone(&geo));

        // Pure whitelist mode (`docs/other/white-list.md`): `blockList = ["port:1-65535", "regexp:X-Block-DPI", "google"]`,
        // `whiteList = ["ip:1.1.1.1/32", "ip:192.168.0.0/16"]`
        let block_idx = Arc::new(
            RuleIndex::from_lines(
                ["port:1-65535", "regexp:X-Block-DPI", "google"],
                Some(Arc::clone(&geo)),
                BareRuleMode::DomainSuffix,
            )
            .unwrap(),
        );
        let white_idx = Arc::new(
            RuleIndex::from_lines(
                ["ip:1.1.1.1/32", "ip:192.168.0.0/16"],
                Some(Arc::clone(&geo)),
                BareRuleMode::DomainSuffix,
            )
            .unwrap(),
        );
        let engine = AuditEngine::new(&conf, Some(Arc::clone(&geo)), dns, block_idx, white_idx);

        // 1. Domain request resolving to `1.1.1.1` is ALLOWED in pure-whitelist mode despite `blockList = port:1-65535`!
        let v_allowed = engine
            .evaluate(&AuditRequest {
                user_id: Some(1),
                client_ip: None,
                target: &TargetAddr::new("one.allowed.test", 443),
                sniffed_domain: None,
                sniff_protocol: Some("http"),
                is_bittorrent: false,
                is_udp: false,
                // Contains `"google"` in HTTP body/query — must NOT trigger bare keyword `"google"` on payload!
                payload: Some(b"GET /?q=google HTTP/1.1\r\nHost: one.allowed.test\r\n\r\n"),
                dns_strategy_override: None,
            })
            .await;
        assert_eq!(
            v_allowed,
            AuditVerdict::Allow {
                resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]
            }
        );

        // 2. Domain request resolving to `8.8.8.8` (not in `whiteList`) is REJECTED by `blockList` (`port:1-65535`)!
        let v_denied = engine
            .evaluate(&AuditRequest {
                user_id: Some(1),
                client_ip: None,
                target: &TargetAddr::new("other.public.test", 443),
                sniffed_domain: None,
                sniff_protocol: None,
                is_bittorrent: false,
                is_udp: false,
                payload: None,
                dns_strategy_override: None,
            })
            .await;
        assert_eq!(v_denied, AuditVerdict::Reject(AuditRejectReason::BlockList));

        // 3. Explicit private IP CIDR in `whiteList` (`ip:192.168.0.0/16`) allows `192.168.1.10` (both literal and DNS-resolved) even with `ban_private_ip=true`!
        for t in [
            TargetAddr::new("192.168.1.10", 8080),
            TargetAddr::new("intranet.corp.test", 8080),
        ] {
            let v_lan = engine
                .evaluate(&AuditRequest {
                    user_id: Some(1),
                    client_ip: None,
                    target: &t,
                    sniffed_domain: None,
                    sniff_protocol: None,
                    is_bittorrent: false,
                    is_udp: false,
                    payload: None,
                    dns_strategy_override: None,
                })
                .await;
            assert_eq!(
                v_lan,
                AuditVerdict::Allow {
                    resolved_ips: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))]
                }
            );
        }

        // 4. Under normal `blockList` (without `port:1-65535`) + `whiteList = ["ip:192.168.0.0/16", "domain:one.allowed.test"]`:
        //    `192.168.1.10` is allowed, whereas non-whitelisted private IP `10.0.0.1` with spoofed `Host: one.allowed.test`
        //    is rejected with `PrivateIpPreDns(10.0.0.1)`!
        let normal_block_idx = Arc::new(
            RuleIndex::from_lines(
                ["regexp:X-Block-DPI"],
                Some(Arc::clone(&geo)),
                BareRuleMode::DomainSuffix,
            )
            .unwrap(),
        );
        let mixed_white_idx = Arc::new(
            RuleIndex::from_lines(
                ["ip:192.168.0.0/16", "domain:one.allowed.test"],
                Some(Arc::clone(&geo)),
                BareRuleMode::DomainSuffix,
            )
            .unwrap(),
        );
        let engine_priv = AuditEngine::new(
            &conf,
            Some(Arc::clone(&geo)),
            DnsResolver::new(&conf, Arc::clone(&geo)),
            normal_block_idx,
            mixed_white_idx,
        );
        let v_priv = engine_priv
            .evaluate(&AuditRequest {
                user_id: Some(1),
                client_ip: None,
                target: &TargetAddr::new("10.0.0.1", 80),
                sniffed_domain: Some("one.allowed.test"),
                sniff_protocol: Some("http"),
                is_bittorrent: false,
                is_udp: false,
                payload: None,
                dns_strategy_override: None,
            })
            .await;
        assert_eq!(
            v_priv,
            AuditVerdict::Reject(AuditRejectReason::PrivateIpPreDns(
                "10.0.0.1".parse().unwrap()
            ))
        );

        // 5. `detect_packet = true` (`:18110`) rejects HTTP payload matching `regexp:X-Block-DPI` in `blockList`!
        let v_dpi = engine
            .evaluate(&AuditRequest {
                user_id: Some(1),
                client_ip: None,
                target: &TargetAddr::new("one.allowed.test", 80),
                sniffed_domain: None,
                sniff_protocol: Some("http"),
                is_bittorrent: false,
                is_udp: false,
                payload: Some(b"GET / HTTP/1.1\r\nX-Block-DPI: yes\r\n\r\n"),
                dns_strategy_override: None,
            })
            .await;
        assert_eq!(v_dpi, AuditVerdict::Reject(AuditRejectReason::BlockList));
    }
}
