use std::fmt;

use anyhow::{Result, bail};
use bytes::BytesMut;
use tokio::io::AsyncReadExt;

use super::encryption::{VlessEncryptionInbound, VlessServerDecryptionConfig};
use super::header::{
    VLESS_FLOW_VISION, VLESS_VERSION, VlessCommand, read_vless_request_after_uuid,
};
use super::stream::{VlessStream, VlessUdpDatagram};
use super::vision::VisionStream;
use crate::drain::drain_until_eof;
use crate::prefixed::PrefixedStream;
use crate::transport::tls::VisionDirectControl;
use crate::{
    BoxFuture, BoxStream, ConnectionMeta, InboundOutcome, InboundProtocolHandler, ProxyUser,
    TargetAddr, UserManager,
};

/// VLESS flow mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum VlessFlow {
    #[default]
    None,
    Vision,
}

impl VlessFlow {
    pub fn parse(flow: &str) -> Result<Self> {
        match flow {
            "" => Ok(Self::None),
            VLESS_FLOW_VISION => Ok(Self::Vision),
            other => bail!("unknown vless flow {other}"),
        }
    }

    #[inline]
    pub const fn as_display_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Vision => "vision",
        }
    }
}

impl fmt::Display for VlessFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_display_str())
    }
}

#[derive(Clone, Debug, Default)]
pub struct VlessInboundConfig {
    pub fallback: Option<TargetAddr>,
    pub decryption: Option<VlessServerDecryptionConfig>,
}

/// Multi-user VLESS v0 inbound handler supporting XTLS-RPRX-Vision and Post-Quantum Native Decryption.
pub struct VlessInbound {
    config: VlessInboundConfig,
    expected_flow: Option<VlessFlow>,
    users: UserManager,
    decryption: Option<VlessEncryptionInbound>,
}

impl VlessInbound {
    pub fn new(config: VlessInboundConfig, initial_users: &[ProxyUser]) -> Self {
        let decryption = config.decryption.clone().map(VlessEncryptionInbound::new);
        Self {
            config,
            expected_flow: None,
            users: UserManager::from_users(initial_users),
            decryption,
        }
    }

    pub fn from_decryption_str(
        fallback: Option<TargetAddr>,
        decryption_spec: &str,
        initial_users: &[ProxyUser],
    ) -> Result<Self> {
        let decryption = VlessServerDecryptionConfig::parse(decryption_spec)?;
        Ok(Self::new(
            VlessInboundConfig {
                fallback,
                decryption,
            },
            initial_users,
        ))
    }

    /// Configures and validates the node-level VLESS `flow` (`""` or `"xtls-rprx-vision"`).
    pub fn with_flow(mut self, flow: &str) -> Result<Self> {
        self.expected_flow = Some(VlessFlow::parse(flow)?);
        Ok(self)
    }

    pub fn with_expected_flow(mut self, expected_flow: Option<VlessFlow>) -> Self {
        self.expected_flow = expected_flow;
        self
    }

    #[inline]
    pub fn expected_flow(&self) -> Option<VlessFlow> {
        self.expected_flow
    }

    pub fn with_fallback(mut self, fallback: Option<TargetAddr>) -> Self {
        self.config.fallback = fallback;
        self
    }

    async fn fallback_or_drain(
        &self,
        preread: BytesMut,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
        has_native_decryption: bool,
    ) -> Result<InboundOutcome> {
        meta.vision_direct_control = None;
        if !has_native_decryption && let Some(fallback_target) = &self.config.fallback {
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

impl InboundProtocolHandler for VlessInbound {
    fn protocol_name(&self) -> &'static str {
        "vless"
    }

    fn handle_stream<'a>(
        &'a self,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundOutcome>> {
        Box::pin(async move {
            let has_native_decryption = self.decryption.is_some();
            // Always take any outer transport `VisionDirectControl` from `meta` so downstream
            // relays never mutate it. When inner `vless_encryption` is enabled, ignore the outer
            // TLS/REALITY controller (keeping outer TLS/REALITY encrypted end-to-end) and create
            // an isolated `VisionDirectControl` shared exclusively between `VlessEncryptedStream`
            // and `VisionStream`.
            let outer_direct_ctrl = meta.vision_direct_control.take();
            let vision_direct_ctrl = if has_native_decryption {
                Some(VisionDirectControl::new())
            } else {
                outer_direct_ctrl
            };
            if let Some(dec) = &self.decryption {
                stream = dec
                    .accept_with_direct_control(stream, vision_direct_ctrl.clone())
                    .await?;
            }

            // Read 1-byte VLESS version immediately so non-VLESS HTTP probes (`GET /...`)
            // fall back on the very first read without blocking for 17 bytes!
            let mut preread = BytesMut::with_capacity(32);
            let mut first_buf = [0u8; 17];
            let n0 = stream.read(&mut first_buf).await?;
            if n0 == 0 {
                return Ok(InboundOutcome::Drained);
            }
            preread.extend_from_slice(&first_buf[..n0]);
            if preread[0] != VLESS_VERSION {
                return self
                    .fallback_or_drain(preread, stream, meta, has_native_decryption)
                    .await;
            }

            while preread.len() < 17 {
                let rem = 17 - preread.len();
                let n = stream.read(&mut first_buf[..rem]).await?;
                if n == 0 {
                    return self
                        .fallback_or_drain(preread, stream, meta, has_native_decryption)
                        .await;
                }
                preread.extend_from_slice(&first_buf[..n]);
            }

            let mut uuid = [0u8; 16];
            uuid.copy_from_slice(&preread[1..17]);

            let user = {
                let snap = self.users.load();
                snap.by_uuid.get(&uuid).cloned()
            };
            let Some(user) = user else {
                return self
                    .fallback_or_drain(preread, stream, meta, has_native_decryption)
                    .await;
            };

            let req = read_vless_request_after_uuid(uuid, &mut stream).await?;
            let client_flow = VlessFlow::parse(&req.addons.flow)?;
            let is_vision = client_flow == VlessFlow::Vision;

            // Enforce flow rules (`"vless flow {} is not allowed"`).
            if is_vision && req.command == VlessCommand::Udp {
                bail!("vless flow {} is not allowed", client_flow);
            }
            if let Some(node_flow) = self.expected_flow {
                match (node_flow, client_flow) {
                    (VlessFlow::None, VlessFlow::Vision) => {
                        bail!("vless flow {} is not allowed", client_flow);
                    }
                    (VlessFlow::Vision, VlessFlow::None) if req.command == VlessCommand::Tcp => {
                        bail!("vless flow {} is not allowed", client_flow);
                    }
                    _ => {}
                }
            }

            if is_vision {
                let outer_secure = has_native_decryption
                    || meta.supports_vision_direct
                    || vision_direct_ctrl.is_some()
                    || meta.sni.is_some()
                    || meta.alpn.is_some();
                if !outer_secure {
                    bail!("vless vision needs tls 1.3 over tcp or encryption");
                }
            }

            meta.vision_direct_control = None;

            meta.user_id = Some(user.id);
            meta.target = match req.command {
                VlessCommand::Tcp | VlessCommand::Udp => req.target.clone(),
                VlessCommand::Mux => Some(TargetAddr::new("v1.mux.cool", 666)),
            };

            match req.command {
                VlessCommand::Tcp => {
                    let vless_stream = VlessStream::new_server(stream);
                    let boxed_stream: BoxStream = if is_vision {
                        Box::new(VisionStream::with_direct_control(
                            vless_stream,
                            uuid,
                            vision_direct_ctrl,
                        ))
                    } else {
                        Box::new(vless_stream)
                    };
                    Ok(InboundOutcome::Stream {
                        stream: boxed_stream,
                        meta,
                    })
                }
                VlessCommand::Mux => {
                    let vless_stream = VlessStream::new_server(stream);
                    let boxed_stream: BoxStream = if is_vision {
                        Box::new(VisionStream::with_direct_control(
                            vless_stream,
                            uuid,
                            vision_direct_ctrl,
                        ))
                    } else {
                        Box::new(vless_stream)
                    };
                    Ok(crate::mux::mux_cool::accept_mux_cool(boxed_stream, meta))
                }
                VlessCommand::Udp => {
                    let target = req
                        .target
                        .ok_or_else(|| anyhow::anyhow!("missing vless udp destination"))?;
                    let dgram = VlessUdpDatagram::new_server(stream, target);
                    Ok(InboundOutcome::Datagram {
                        datagram: Box::new(dgram),
                        meta,
                    })
                }
            }
        })
    }

    fn update_users(&self, users: &[ProxyUser]) {
        self.users.update(users);
    }
}
