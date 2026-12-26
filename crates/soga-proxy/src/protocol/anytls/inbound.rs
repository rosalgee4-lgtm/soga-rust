use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use arc_swap::ArcSwap;
use bytes::BytesMut;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

use crate::drain::drain_until_eof;
use crate::prefixed::PrefixedStream;
use crate::protocol::anytls::padding::PaddingScheme;
use crate::protocol::anytls::session::spawn_server_session_with_cancel;
use crate::user::ProxyUser;
use crate::{
    BoxFuture, BoxStream, ConnectionMeta, InboundOutcome, InboundProtocolHandler, TargetAddr,
    UserManager,
};

const AUTH_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Type alias delegating AnyTLS fallback prefix replay to the shared zero-copy [`PrefixedStream`].
pub type AnyTlsPrefixedStream = PrefixedStream<BoxStream>;

/// Computes `SHA256(password)` 32-byte authentication digest for `sing-anytls/0.0.11`.
pub fn compute_auth_hash(password: &str) -> [u8; 32] {
    let digest = Sha256::digest(password.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Configuration for [`AnyTlsInbound`].
#[derive(Clone, Debug)]
pub struct AnyTlsInboundConfig {
    /// Custom line-based `PaddingScheme` (defaults to `DEFAULT_PADDING_SCHEME` when `None`).
    pub padding_scheme: Option<Arc<PaddingScheme>>,
    /// Optional fallback HTTP/Web target (`anytls_fallback_addr` + `anytls_fallback_port`) on auth mismatch.
    pub fallback_target: Option<TargetAddr>,
    /// Handshake read timeout (defaults to 30 seconds).
    pub auth_timeout: Duration,
}

impl Default for AnyTlsInboundConfig {
    fn default() -> Self {
        Self {
            padding_scheme: None,
            fallback_target: None,
            auth_timeout: AUTH_READ_TIMEOUT,
        }
    }
}

/// `sing-anytls/0.0.11` Inbound Protocol Handler.
pub struct AnyTlsInbound {
    config: AnyTlsInboundConfig,
    padding: Arc<PaddingScheme>,
    users: UserManager,
    users_by_hash: ArcSwap<HashMap<[u8; 32], Arc<ProxyUser>>>,
}

impl AnyTlsInbound {
    pub fn new(config: AnyTlsInboundConfig, initial_users: &[ProxyUser]) -> Self {
        let padding = config
            .padding_scheme
            .clone()
            .unwrap_or_else(PaddingScheme::default_scheme);
        let map = Self::build_auth_map(initial_users);
        Self {
            config,
            padding,
            users: UserManager::from_users(initial_users),
            users_by_hash: ArcSwap::from_pointee(map),
        }
    }

    fn build_auth_map(users: &[ProxyUser]) -> HashMap<[u8; 32], Arc<ProxyUser>> {
        let mut map = HashMap::with_capacity(users.len());
        for u in users {
            let hash = compute_auth_hash(u.credential.as_secret_str());
            map.insert(hash, Arc::new(u.clone()));
        }
        map
    }
}

impl InboundProtocolHandler for AnyTlsInbound {
    fn protocol_name(&self) -> &'static str {
        "anytls"
    }

    fn update_users(&self, users: &[ProxyUser]) {
        let next = Self::build_auth_map(users);
        self.users_by_hash.store(Arc::new(next));
        self.users.update(users);
    }

    fn handle_stream<'a>(
        &'a self,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundOutcome>> {
        Box::pin(async move {
            meta.vision_direct_control = None;

            // Read up to 32 bytes for SHA256(password) without deadlocking short HTTP requests (< 32B)
            // when fallback is configured!
            let mut prefix = BytesMut::with_capacity(64);
            let auth_deadline = tokio::time::Instant::now() + self.config.auth_timeout;

            while prefix.len() < 32 {
                match tokio::time::timeout_at(auth_deadline, stream.read_buf(&mut prefix)).await {
                    Ok(Ok(0)) => {
                        if let Some(ref fb_target) = self.config.fallback_target
                            && !prefix.is_empty()
                        {
                            meta.is_fallback = true;
                            let rewound = PrefixedStream::boxed(prefix.freeze(), stream);
                            return Ok(InboundOutcome::Fallback {
                                stream: rewound,
                                meta,
                                fallback_target: fb_target.clone(),
                            });
                        }
                        return Ok(InboundOutcome::Drained);
                    }
                    Ok(Ok(_)) => {
                        // Early HTTP probe detection: if fallback is configured and the very first bytes
                        // clearly match an HTTP plaintext verb followed by space (e.g. "GET / HTTP/1.1\r\n" < 32B),
                        // check once `\r\n\r\n` arrives even if < 32 bytes!
                        if self.config.fallback_target.is_some()
                            && prefix.len() < 32
                            && prefix.windows(4).any(|w| w == b"\r\n\r\n")
                        {
                            break;
                        }
                    }
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_) => {
                        if let Some(ref fb_target) = self.config.fallback_target
                            && !prefix.is_empty()
                        {
                            meta.is_fallback = true;
                            let rewound = PrefixedStream::boxed(prefix.freeze(), stream);
                            return Ok(InboundOutcome::Fallback {
                                stream: rewound,
                                meta,
                                fallback_target: fb_target.clone(),
                            });
                        }
                        return Ok(InboundOutcome::Drained);
                    }
                }
            }

            let matched_user = if prefix.len() >= 32 {
                let mut auth_hash = [0u8; 32];
                auth_hash.copy_from_slice(&prefix[..32]);
                let guard = self.users_by_hash.load();
                guard.get(&auth_hash).cloned()
            } else {
                None
            };

            let Some(user) = matched_user else {
                if let Some(ref fb_target) = self.config.fallback_target {
                    meta.is_fallback = true;
                    let rewound = PrefixedStream::boxed(prefix.freeze(), stream);
                    return Ok(InboundOutcome::Fallback {
                        stream: rewound,
                        meta,
                        fallback_target: fb_target.clone(),
                    });
                }
                let _ = drain_until_eof(&mut stream).await;
                return Ok(InboundOutcome::Drained);
            };

            let Some(user_cancel) = self.users.user_cancel_token(user.id) else {
                return Ok(InboundOutcome::Drained);
            };
            if user_cancel.is_cancelled() {
                return Ok(InboundOutcome::Drained);
            }

            meta.user_id = Some(user.id);
            let _ = prefix.split_to(32);

            // Re-attach any bytes read past the 32-byte auth hash before reading `u16_be pad0_len` + `padding_0`
            let mut framed_stream = PrefixedStream::boxed(prefix.freeze(), stream);

            let pad0_len =
                tokio::time::timeout_at(auth_deadline, framed_stream.read_u16()).await?? as usize;
            if pad0_len > 0 {
                let mut pad0 = crate::buffer::PooledBuf::acquire_zeroed(pad0_len);
                tokio::time::timeout_at(auth_deadline, framed_stream.read_exact(&mut pad0[..pad0_len]))
                    .await??;
            }
            if user_cancel.is_cancelled() {
                return Ok(InboundOutcome::Drained);
            }

            let (sessions_tx, sessions_rx) = mpsc::channel::<InboundOutcome>(128);
            spawn_server_session_with_cancel(
                framed_stream,
                meta,
                Arc::clone(&self.padding),
                sessions_tx,
                Some(user_cancel),
            );

            Ok(InboundOutcome::MultiplexedSessions {
                sessions: sessions_rx,
            })
        })
    }
}
