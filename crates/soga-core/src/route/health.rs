use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use soga_proxy::TargetHost;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use super::out::CompiledOutbound;
use crate::dns::DnsResolver;

pub const HEALTH_CHECK_BASE_INTERVAL: Duration = Duration::from_secs(5);

/// Maximum deterministic per-outbound phase jitter (`2,000 ms` = `0x7D0`).
pub const HEALTH_CHECK_MAX_JITTER_MS: u64 = 2000;

/// Individual TCP probe timeout (`3 seconds`).
pub const HEALTH_CHECK_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Individual authenticated UDP/QUIC handshake probe timeout (`5 seconds`).
pub const HEALTH_CHECK_UDP_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Computes deterministic per-outbound jitter in `0..2000 ms` (`SipHash(name) % 0x7D0`)
/// so hundreds of configured outbounds never probe in a synchronized thundering herd.
pub fn deterministic_outbound_jitter(name: &str, index: usize) -> Duration {
    let mut hasher = DefaultHasher::new();
    name.hash(&mut hasher);
    index.hash(&mut hasher);
    let ms = hasher.finish() % HEALTH_CHECK_MAX_JITTER_MS;
    Duration::from_millis(ms)
}

/// Probes a single [`CompiledOutbound`]'s upstream endpoint.
pub async fn probe_outbound_once(out: &CompiledOutbound, dns: &DnsResolver) -> bool {
    let Some(target) = out.probe_target() else {
        return true;
    };

    let candidates: Vec<SocketAddr> = match &target.host {
        TargetHost::Ip(ip) => vec![SocketAddr::new(*ip, target.port)],
        TargetHost::Domain(domain) => {
            match dns
                .resolve_with_context(domain, Some(out.dns_strategy()), None, None)
                .await
            {
                Ok(ips) => ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, target.port))
                    .collect(),
                Err(_) => return false,
            }
        }
    };

    if candidates.is_empty() {
        return false;
    }

    if out.probe_is_udp_only() {
        return out
            .probe_udp_only_handshake(HEALTH_CHECK_UDP_PROBE_TIMEOUT)
            .await;
    }

    for sa in candidates {
        if matches!(
            tokio::time::timeout(HEALTH_CHECK_PROBE_TIMEOUT, out.probe_tcp_socket(sa)).await,
            Ok(Ok(()))
        ) {
            return true;
        }
    }
    false
}

/// Spawns staggered background health-check tasks for every remote proxy outbound in `targets`.
pub fn spawn_health_checkers(
    targets: Vec<Arc<CompiledOutbound>>,
    dns: Arc<DnsResolver>,
    cancel: CancellationToken,
) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::new();

    for (idx, out) in targets.into_iter().enumerate() {
        if out.probe_target().is_none() {
            continue;
        }
        let dns_c = Arc::clone(&dns);
        let cancel_c = cancel.child_token();
        let initial_jitter = deterministic_outbound_jitter(out.name(), idx);
        let period = HEALTH_CHECK_BASE_INTERVAL + Duration::from_millis(initial_jitter.as_millis() as u64 / 4);

        handles.push(tokio::spawn(async move {
            tokio::select! {
                _ = cancel_c.cancelled() => return,
                _ = tokio::time::sleep(initial_jitter) => {}
            }

            loop {
                let ok = probe_outbound_once(&out, &dns_c).await;
                if let Some(transitioned_to) = out.set_healthy(ok) {
                    if transitioned_to {
                        info!("routes health check enable out: {}", out.name());
                    } else {
                        warn!("routes health check disable out: {}", out.name());
                    }
                }

                tokio::select! {
                    _ = cancel_c.cancelled() => break,
                    _ = tokio::time::sleep(period) => {}
                }
            }
        }));
    }

    handles
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use soga_config::{CliArgs, load_with_env};
    use soga_proxy::protocol::mieru::{MieruInbound, MieruInboundConfig, MieruTransport};
    use soga_proxy::{PanelCredential, ProxyUser};
    use tokio::net::UdpSocket;

    use super::*;
    use crate::route::out::{PortField, RawOut};
    use crate::rules::GeoStore;

    #[tokio::test]
    async fn test_probe_udp_only_outbound_verifies_real_mieru_udp_handshake() {
        let conf = load_with_env(&CliArgs::default(), Some("nodes=ss:1"), &[]).unwrap();
        let geo = GeoStore::from_in_memory(None, None).unwrap();
        let dns = DnsResolver::new(&conf, geo);

        // 1. A dummy plain UDP socket that never speaks Mieru must FAIL health probe
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blackhole_port = blackhole.local_addr().unwrap().port();
        // Close blackhole immediately so ICMP port unreachable fails fast without waiting full 5s
        drop(blackhole);

        let dead_raw = RawOut {
            name: "dead-mieru-udp".to_string(),
            out_type: "mieru".to_string(),
            server: "127.0.0.1".to_string(),
            port: PortField::Single(blackhole_port),
            network: "udp".to_string(),
            username: "u1".to_string(),
            password: "p1".to_string(),
            ..RawOut::default()
        };
        let dead_out =
            CompiledOutbound::build_with_dns(&dead_raw, 0, &conf, Some(Arc::clone(&dns))).unwrap();
        assert!(dead_out.probe_is_udp_only());
        assert!(
            !probe_outbound_once(&dead_out, &dns).await,
            "unbound/non-mieru UDP endpoint must fail health check"
        );

        // 2. A live Mieru v3 UDP server with matching credentials must PASS health probe
        let users = vec![ProxyUser {
            id: 1,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::UserPass {
                username: "u1".to_string(),
                password: "p1".to_string(),
            },
        }];
        let mieru_in = Arc::new(MieruInbound::new(
            MieruInboundConfig {
                transport: MieruTransport::Udp,
                ..MieruInboundConfig::default()
            },
            &users,
        ));
        let (bound_addrs, mut _out_rx, mut guard) = mieru_in
            .start_udp_only_listeners(IpAddr::V4(Ipv4Addr::LOCALHOST), &[0])
            .await
            .unwrap();
        let live_port = bound_addrs[0].port();

        let live_raw = RawOut {
            name: "live-mieru-udp".to_string(),
            out_type: "mieru".to_string(),
            server: "127.0.0.1".to_string(),
            port: PortField::Single(live_port),
            network: "udp".to_string(),
            username: "u1".to_string(),
            password: "p1".to_string(),
            ..RawOut::default()
        };
        let live_out =
            CompiledOutbound::build_with_dns(&live_raw, 1, &conf, Some(Arc::clone(&dns))).unwrap();
        assert!(
            probe_outbound_once(&live_out, &dns).await,
            "live authenticated Mieru UDP endpoint must pass health check"
        );

        guard.shutdown().await;
    }

    #[tokio::test]
    async fn test_probe_hysteria2_outbound_uses_auth_handshake_and_tcp_probe_uses_dialer() {
        use crate::cert::self_signed::generate_self_signed;
        use crate::inbound::build_rustls_server_config;
        use soga_config::ServerType;
        use soga_panel::PanelNodeConfig;
        use soga_proxy::protocol::hysteria2::{Hysteria2Inbound, Hysteria2InboundConfig};
        use tokio::net::TcpListener;

        let conf = load_with_env(&CliArgs::default(), Some("nodes=hysteria:1"), &[]).unwrap();
        let geo = GeoStore::from_in_memory(None, None).unwrap();
        let dns = DnsResolver::new(&conf, geo);

        let mat = generate_self_signed(&["hy2-probe.example.com".to_string()], "ec-256").unwrap();
        let panel_node = PanelNodeConfig::new(ServerType::Hysteria, 8443);
        let rustls_cfg = build_rustls_server_config(&conf, &panel_node, &mat).unwrap();
        let users = vec![ProxyUser {
            id: 7,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Password("hy2-valid-pw".to_string()),
        }];
        let hy_in = Arc::new(Hysteria2Inbound::new(
            Hysteria2InboundConfig::new(rustls_cfg),
            &users,
        ));
        let (bound_addr, mut _rx, mut hy_guard) = hy_in
            .start_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .unwrap();

        let valid_hy_raw = RawOut {
            name: "hy2-auth-ok".to_string(),
            out_type: "hysteria2".to_string(),
            server: "127.0.0.1".to_string(),
            port: PortField::Single(bound_addr.port()),
            password: "hy2-valid-pw".to_string(),
            sni: "hy2-probe.example.com".to_string(),
            skip_cert_verify: true,
            ..RawOut::default()
        };
        let valid_hy =
            CompiledOutbound::build_with_dns(&valid_hy_raw, 0, &conf, Some(Arc::clone(&dns)))
                .unwrap();
        assert!(
            probe_outbound_once(&valid_hy, &dns).await,
            "Hysteria2 auth handshake returning 233 must pass health check"
        );

        let bad_pw_raw = RawOut {
            name: "hy2-auth-fail".to_string(),
            password: "wrong-password".to_string(),
            ..valid_hy_raw
        };
        let bad_pw_hy =
            CompiledOutbound::build_with_dns(&bad_pw_raw, 1, &conf, Some(Arc::clone(&dns)))
                .unwrap();
        assert!(
            !probe_outbound_once(&bad_pw_hy, &dns).await,
            "Hysteria2 auth handshake with rejected credentials must fail health check"
        );
        hy_guard.shutdown().await;

        let tcp_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_srv.local_addr().unwrap().port();
        let tcp_accept = tokio::spawn(async move {
            let _ = tcp_srv.accept().await.unwrap();
        });
        let tcp_out_raw = RawOut {
            name: "tcp-dialer-probe".to_string(),
            out_type: "socks".to_string(),
            server: "127.0.0.1".to_string(),
            port: PortField::Single(tcp_port),
            listen: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ..RawOut::default()
        };
        let tcp_out =
            CompiledOutbound::build_with_dns(&tcp_out_raw, 2, &conf, Some(Arc::clone(&dns)))
                .unwrap();
        assert!(probe_outbound_once(&tcp_out, &dns).await);
        tcp_accept.await.unwrap();
    }
}
