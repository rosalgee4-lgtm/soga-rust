pub mod target;

use std::sync::Arc;

use anyhow::Result;
use soga_crypto::TimedExactReplayFilter;

pub use self::target::{RealityAcceptOutcome, RealityMirroredError, accept_reality_inbound};
use super::{
    DEFAULT_REALITY_MAX_TIME_DIFF_SECS, parse_reality_key_base64, parse_short_id_hex,
};
use crate::outbound::Dialer;
use crate::{
    BoxFuture, BoxStream, ConnectionMeta, InboundTransportLayer, RealityConfig, TargetAddr,
};

/// Parsed, ready-to-run server configuration for [`RealityInbound`].
#[derive(Clone, Debug)]
pub struct RealityInboundConfig {
    pub dest: TargetAddr,
    pub server_names: Vec<String>,
    pub private_key: [u8; 32],
    pub short_ids: Vec<[u8; 8]>,
    pub max_time_diff_secs: u64,
}

impl RealityInboundConfig {
    /// Builds a [`RealityInboundConfig`] from the serialized [`RealityConfig`] schema.
    pub fn from_reality_config(raw: &RealityConfig) -> Result<Self> {
        let dest_str = if raw.dest.contains(':') {
            raw.dest.clone()
        } else {
            format!("{}:443", raw.dest.trim())
        };
        let dest = TargetAddr::from_host_port_str(&dest_str)?;
        let private_key = parse_reality_key_base64(&raw.private_key)?;

        let mut short_ids = Vec::with_capacity(raw.short_ids.len().max(1));
        if raw.short_ids.is_empty() {
            short_ids.push([0u8; 8]);
        } else {
            for s in &raw.short_ids {
                short_ids.push(parse_short_id_hex(s)?);
            }
        }

        Ok(Self {
            dest,
            server_names: raw.server_names.clone(),
            private_key,
            short_ids,
            max_time_diff_secs: DEFAULT_REALITY_MAX_TIME_DIFF_SECS,
        })
    }
}

/// Inbound REALITY transport layer (, dispatch table) supporting post-quantum
/// `X25519MLKEM768` (`0x11EC`) + `X25519` (`0x001D`), five-fold SessionID authentication,
/// temporary Ed25519 `HMAC-SHA512` certificate signing, and live `dest` passthrough mirroring.
#[derive(Clone, Debug)]
pub struct RealityInbound {
    config: RealityInboundConfig,
    replay_filter: Arc<TimedExactReplayFilter>,
    mirror_dialer: Dialer,
}

impl RealityInbound {
    pub fn new(config: RealityInboundConfig) -> Self {
        let window = config.max_time_diff_secs.saturating_mul(2).max(60);
        Self {
            config,
            replay_filter: Arc::new(TimedExactReplayFilter::new(window)),
            mirror_dialer: Dialer::default(),
        }
    }

    pub fn with_mirror_dialer(mut self, dialer: Dialer) -> Self {
        self.mirror_dialer = dialer;
        self
    }

    /// Accepts a connection and explicitly distinguishes authenticated REALITY streams from
    /// unauthenticated connections mirrored to `dest`.
    pub async fn accept(
        &self,
        stream: BoxStream,
        meta: ConnectionMeta,
    ) -> Result<RealityAcceptOutcome> {
        accept_reality_inbound(
            stream,
            meta,
            &self.config,
            &self.replay_filter,
            &self.mirror_dialer,
        )
        .await
    }
}

impl InboundTransportLayer for RealityInbound {
    fn name(&self) -> &'static str {
        "reality"
    }

    fn upgrade<'a>(
        &'a self,
        stream: BoxStream,
        meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<(BoxStream, ConnectionMeta)>> {
        Box::pin(async move {
            match self.accept(stream, meta).await? {
                RealityAcceptOutcome::Authenticated { stream, meta } => Ok((stream, meta)),
                RealityAcceptOutcome::MirroredToDest => {
                    Err(anyhow::Error::new(RealityMirroredError))
                }
            }
        })
    }
}
