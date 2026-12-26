use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use bytes::BytesMut;
use tokio::io::AsyncReadExt;

use super::datagram::TrojanDatagram;
use super::{
    TROJAN_AUTH_PREFIX_LEN, TROJAN_CMD_CONNECT, TROJAN_CMD_UDP_ASSOCIATE, TROJAN_HASH_LEN,
    is_lowercase_hex_ascii, trojan_password_hash,
};
use crate::drain::drain_until_eof;
use crate::prefixed::PrefixedStream;
use crate::{
    BoxFuture, BoxStream, ConnectionMeta, InboundOutcome, InboundProtocolHandler, ProxyUser,
    TargetAddr,
};

#[derive(Clone, Debug, Default)]
pub struct TrojanInboundConfig {
    pub fallback: Option<TargetAddr>,
}

type TrojanUserMap = HashMap<[u8; TROJAN_HASH_LEN], Arc<ProxyUser>>;

fn build_user_map(users: &[ProxyUser]) -> TrojanUserMap {
    let mut map = HashMap::with_capacity(users.len());
    for user in users {
        let hash = trojan_password_hash(user.credential.as_secret_str());
        map.insert(hash, Arc::new(user.clone()));
    }
    map
}

/// Multi-user Trojan inbound protocol handler with zero-delay streaming HTTP fallback.
pub struct TrojanInbound {
    config: TrojanInboundConfig,
    users: ArcSwap<TrojanUserMap>,
}

impl TrojanInbound {
    pub fn new(config: TrojanInboundConfig, initial_users: &[ProxyUser]) -> Self {
        Self {
            config,
            users: ArcSwap::from_pointee(build_user_map(initial_users)),
        }
    }

    async fn fallback_or_drain(
        &self,
        preread: BytesMut,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
    ) -> Result<InboundOutcome> {
        meta.vision_direct_control = None;
        if let Some(fallback_target) = &self.config.fallback {
            meta.is_fallback = true;
            let wrapped = PrefixedStream::boxed(preread.freeze(), stream);
            Ok(InboundOutcome::Fallback {
                stream: wrapped,
                meta,
                fallback_target: fallback_target.clone(),
            })
        } else {
            let _ = drain_until_eof(&mut stream).await;
            Ok(InboundOutcome::Drained)
        }
    }
}

impl InboundProtocolHandler for TrojanInbound {
    fn protocol_name(&self) -> &'static str {
        "trojan"
    }

    fn handle_stream<'a>(
        &'a self,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundOutcome>> {
        Box::pin(async move {
            meta.vision_direct_control = None;

            // Stream-inspect up to 58 bytes (`56 hex + \r\n`) without blocking short HTTP requests.
            let mut prefix = BytesMut::with_capacity(TROJAN_AUTH_PREFIX_LEN);
            while prefix.len() < TROJAN_AUTH_PREFIX_LEN {
                let prev_len = prefix.len();
                let mut tmp = [0u8; TROJAN_AUTH_PREFIX_LEN];
                let n = stream
                    .read(&mut tmp[..TROJAN_AUTH_PREFIX_LEN - prev_len])
                    .await?;
                if n == 0 {
                    if prefix.is_empty() {
                        return Ok(InboundOutcome::Drained);
                    }
                    return self.fallback_or_drain(prefix, stream, meta).await;
                }
                prefix.extend_from_slice(&tmp[..n]);

                for idx in prev_len..prefix.len() {
                    let b = prefix[idx];
                    let valid = match idx {
                        0..TROJAN_HASH_LEN => is_lowercase_hex_ascii(b),
                        56 => b == b'\r',
                        57 => b == b'\n',
                        _ => unreachable!(),
                    };
                    if !valid {
                        return self.fallback_or_drain(prefix, stream, meta).await;
                    }
                }
            }

            let mut hash_key = [0u8; TROJAN_HASH_LEN];
            hash_key.copy_from_slice(&prefix[..TROJAN_HASH_LEN]);

            let user = {
                let snap = self.users.load();
                snap.get(&hash_key).cloned()
            };
            let Some(user) = user else {
                return self.fallback_or_drain(prefix, stream, meta).await;
            };

            let cmd = stream.read_u8().await?;
            let target = TargetAddr::read_socks5(&mut stream).await?;
            let mut crlf = [0u8; 2];
            stream.read_exact(&mut crlf).await?;
            if &crlf != b"\r\n" {
                bail!("invalid trojan request");
            }

            meta.user_id = Some(user.id);
            meta.target = Some(target);

            match cmd {
                TROJAN_CMD_CONNECT => Ok(InboundOutcome::Stream { stream, meta }),
                TROJAN_CMD_UDP_ASSOCIATE => Ok(InboundOutcome::Datagram {
                    datagram: Box::new(TrojanDatagram::new(stream)),
                    meta,
                }),
                other => bail!("unknown trojan command {other}"),
            }
        })
    }

    fn update_users(&self, users: &[ProxyUser]) {
        self.users.store(Arc::new(build_user_map(users)));
    }
}
