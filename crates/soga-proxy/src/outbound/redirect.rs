use std::io;
use std::sync::Arc;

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
            }) as BoxDatagram)
        })
    }
}

struct RedirectDatagram {
    rules: Arc<Vec<RedirectRule>>,
    inner: BoxDatagram,
}

impl AsyncDatagram for RedirectDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let mut effective = target.clone();
            for rule in self.rules.iter() {
                if rule.matches(&effective) {
                    effective = rule.apply(&effective);
                    break;
                }
            }
            self.inner.send_to(payload, &effective).await
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        self.inner.recv_from()
    }
}
