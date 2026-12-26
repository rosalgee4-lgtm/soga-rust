use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use bytes::Bytes;

use crate::{
    AsyncDatagram, BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, OutboundConnector,
    TargetAddr, TargetHost,
};

/// Dynamic destination rewrite rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectRule {
    /// Exact host or `.domain.tld` suffix to match (`None` matches any host).
    pub match_host_suffix: Option<String>,
    /// Destination port to match (`None` matches any port).
    pub match_port: Option<u16>,
    /// Replacement target host (`None` preserves /sniffed host).
    pub replace_host: Option<TargetHost>,
    /// Replacement target port (`None` preserves port).
    pub replace_port: Option<u16>,
}

impl RedirectRule {
    pub fn matches(&self, addr: &TargetAddr) -> bool {
        if let Some(port) = self.match_port
            && addr.port != port
        {
            return false;
        }
        if let Some(ref pat) = self.match_host_suffix {
            let host_s = addr.host.host_str().to_ascii_lowercase();
            let pat_lower = pat.trim_start_matches('.').to_ascii_lowercase();
            if host_s != pat_lower && !host_s.ends_with(&format!(".{pat_lower}")) {
                return false;
            }
        }
        true
    }

    pub fn apply(&self, addr: &TargetAddr) -> TargetAddr {
        TargetAddr {
            host: self
                .replace_host
                .clone()
                .unwrap_or_else(|| addr.host.clone()),
            port: self.replace_port.unwrap_or(addr.port),
        }
    }
}

///
/// Applies TLS/HTTP domain-sniffing host overrides (`sniff_redirect` via `meta.sniffed_host`)
/// and ordered [`RedirectRule`] rewrites before delegating to `inner`.
#[derive(Clone)]
pub struct RedirectOutbound {
    sniff_redirect: bool,
    rules: Arc<Vec<RedirectRule>>,
    inner: Arc<dyn OutboundConnector>,
}

impl std::fmt::Debug for RedirectOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectOutbound")
            .field("sniff_redirect", &self.sniff_redirect)
            .field("rule_count", &self.rules.len())
            .field("inner", &self.inner.protocol_name())
            .finish()
    }
}

impl RedirectOutbound {
    pub fn new(
        sniff_redirect: bool,
        rules: Vec<RedirectRule>,
        inner: Arc<dyn OutboundConnector>,
    ) -> Self {
        Self {
            sniff_redirect,
            rules: Arc::new(rules),
            inner,
        }
    }

    /// Resolves the effective target address after applying `sniff_redirect` and rewrite rules.
    pub fn rewrite_target(&self, original: &TargetAddr, meta: Option<&ConnectionMeta>) -> TargetAddr {
        let mut effective = original.clone();
        if self.sniff_redirect
            && let Some(m) = meta
            && let Some(ref sniffed) = m.sniffed_host
            && !sniffed.is_empty()
        {
            effective.host = TargetHost::from(sniffed.as_str());
        }

        for rule in self.rules.iter() {
            if rule.matches(&effective) {
                effective = rule.apply(&effective);
                break;
            }
        }
        effective
    }
}

impl OutboundConnector for RedirectOutbound {
    fn protocol_name(&self) -> &'static str {
        "redirect"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let rewritten = self.rewrite_target(target, Some(meta));
            self.inner.connect_stream(&rewritten, meta).await
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            let dgram = self.inner.connect_datagram(meta).await?;
            if self.rules.is_empty() {
                return Ok(dgram);
            }
            Ok(Box::new(RedirectDatagram {
                rules: Arc::clone(&self.rules),
                inner: dgram,
                state: Mutex::new(RedirectDatagramState::default()),
            }) as BoxDatagram)
        })
    }
}

const MAX_REDIRECT_UDP_TRACKED: usize = 256;

#[derive(Default)]
struct RedirectDatagramState {
    by_effective: HashMap<TargetAddr, TargetAddr>,
    by_port: HashMap<u16, TargetAddr>,
    unredirected: HashSet<TargetAddr>,
    last_orig_target: Option<TargetAddr>,
}

impl RedirectDatagramState {
    fn record_redirected(&mut self, orig: &TargetAddr, effective: &TargetAddr) {
        if self.by_effective.len() >= MAX_REDIRECT_UDP_TRACKED
            && !self.by_effective.contains_key(effective)
        {
            self.by_effective.clear();
            self.by_port.clear();
        }
        self.by_effective.insert(effective.clone(), orig.clone());
        self.by_port.insert(effective.port, orig.clone());
        self.last_orig_target = Some(orig.clone());
    }

    fn record_unredirected(&mut self, orig: &TargetAddr) {
        if self.unredirected.len() >= MAX_REDIRECT_UDP_TRACKED
            && !self.unredirected.contains(orig)
        {
            self.unredirected.clear();
        }
        self.unredirected.insert(orig.clone());
    }

    fn restore_source(&self, recv_src: TargetAddr) -> TargetAddr {
        if let Some(orig) = self.by_effective.get(&recv_src) {
            return orig.clone();
        }
        if self.unredirected.contains(&recv_src) {
            return recv_src;
        }
        if let Some(orig) = self.by_port.get(&recv_src.port) {
            return orig.clone();
        }
        if let Some(ref orig) = self.last_orig_target {
            return orig.clone();
        }
        recv_src
    }
}

struct RedirectDatagram {
    rules: Arc<Vec<RedirectRule>>,
    inner: BoxDatagram,
    state: Mutex<RedirectDatagramState>,
}

impl AsyncDatagram for RedirectDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let mut effective = target.clone();
            let mut matched = false;
            for rule in self.rules.iter() {
                if rule.matches(&effective) {
                    effective = rule.apply(&effective);
                    matched = true;
                    break;
                }
            }
            {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if matched {
                    guard.record_redirected(target, &effective);
                } else {
                    guard.record_unredirected(target);
                }
            }
            self.inner.send_to(payload, &effective).await
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let (bytes, recv_src) = self.inner.recv_from().await?;
            let restored = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .restore_source(recv_src);
            Ok((bytes, restored))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::udp::{DirectUdpDatagram, UdpSocketOptions};
    use tokio::net::UdpSocket;

    #[tokio::test]
    async fn test_redirect_datagram_restores_original_target_on_recv_from() {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (n, peer) = srv.recv_from(&mut buf).await.unwrap();
            srv.send_to(&buf[..n], peer).await.unwrap();
        });

        struct MockConnector;
        impl OutboundConnector for MockConnector {
            fn protocol_name(&self) -> &'static str {
                "mock"
            }
            fn connect_stream<'a>(
                &'a self,
                _target: &'a TargetAddr,
                _meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, Result<BoxStream>> {
                Box::pin(async { anyhow::bail!("unused") })
            }
            fn connect_datagram<'a>(
                &'a self,
                _meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, Result<BoxDatagram>> {
                Box::pin(async {
                    Ok(
                        Box::new(DirectUdpDatagram::bind(&UdpSocketOptions::client_default())?)
                            as BoxDatagram,
                    )
                })
            }
        }

        let rule = RedirectRule {
            match_host_suffix: None,
            match_port: None,
            replace_host: Some(TargetHost::from("127.0.0.1")),
            replace_port: None,
        };
        let redir = RedirectOutbound::new(false, vec![rule], Arc::new(MockConnector));
        let meta = ConnectionMeta::new("127.0.0.1:51001".parse().unwrap(), "udp");
        let dgram = redir.connect_datagram(&meta).await.unwrap();

        let orig = TargetAddr::new("1.1.1.1", srv_addr.port());
        dgram.send_to(b"redir-udp", &orig).await.unwrap();
        let (reply, src) = dgram.recv_from().await.unwrap();
        assert_eq!(reply.as_ref(), b"redir-udp");
        assert_eq!(src, orig);
        srv_task.await.unwrap();
    }
}
