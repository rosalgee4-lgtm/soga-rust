use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use soga_proxy::TargetHost;
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use super::out::CompiledOutbound;
use crate::dns::DnsResolver;

pub const HEALTH_CHECK_BASE_INTERVAL: Duration = Duration::from_secs(5);

/// Maximum deterministic per-outbound phase jitter (`2,000 ms` = `0x7D0`).
pub const HEALTH_CHECK_MAX_JITTER_MS: u64 = 2000;

/// Individual probe timeout (`3 seconds`).
pub const HEALTH_CHECK_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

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
        // QUIC / UDP-only endpoint reachability check via local kernel route socket connect
        for sa in candidates {
            let bind_spec = if sa.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
            if let Ok(sock) = UdpSocket::bind(bind_spec).await
                && sock.connect(sa).await.is_ok()
            {
                return true;
            }
        }
        return false;
    }

    for sa in candidates {
        if let Ok(Ok(stream)) =
            tokio::time::timeout(HEALTH_CHECK_PROBE_TIMEOUT, TcpStream::connect(sa)).await
        {
            drop(stream);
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
