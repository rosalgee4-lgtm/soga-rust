use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use super::encryption::{VlessClientEncryptionConfig, VlessEncryptionOutbound};
use super::header::{
    VLESS_FLOW_VISION, VLESS_VERSION, VlessAddons, VlessCommand, VlessRequestHeader,
    encode_vless_request_header,
};
use super::stream::{VlessStream, VlessUdpDatagram, VlessXudpDatagram};
use super::vision::VisionStream;
use crate::transport::tls::VisionDirectControl;
use crate::{
    BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, OutboundConnector, TargetAddr,
};

/// Default timeout protecting VLESS outbound protocol handshakes (including 1-RTT PQ key exchange).
pub const DEFAULT_VLESS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug)]
pub struct VlessOutboundConfig {
    pub server_addr: TargetAddr,
    pub uuid: [u8; 16],
    pub flow: Option<String>,
    pub encryption: Option<VlessClientEncryptionConfig>,
}

/// Complete VLESS v0 outbound client supporting XTLS-RPRX-Vision, XUDP, and Post-Quantum Native Encryption.
pub struct VlessOutbound {
    config: VlessOutboundConfig,
    encryption: Option<VlessEncryptionOutbound>,
    lower: Option<Arc<dyn OutboundConnector>>,
    xudp: bool,
    handshake_timeout: Duration,
}

impl VlessOutbound {
    pub fn new(config: VlessOutboundConfig) -> Result<Self> {
        Self::build(config, None)
    }

    pub fn with_lower(
        config: VlessOutboundConfig,
        lower: Arc<dyn OutboundConnector>,
    ) -> Result<Self> {
        Self::build(config, Some(lower))
    }

    fn build(
        config: VlessOutboundConfig,
        lower: Option<Arc<dyn OutboundConnector>>,
    ) -> Result<Self> {
        if let Some(flow) = &config.flow
            && !flow.is_empty()
            && flow != VLESS_FLOW_VISION
        {
            bail!("unknown vless flow {flow}");
        }
        let encryption = config.encryption.clone().map(VlessEncryptionOutbound::new);
        Ok(Self {
            config,
            encryption,
            lower,
            xudp: false,
            handshake_timeout: DEFAULT_VLESS_HANDSHAKE_TIMEOUT,
        })
    }

    pub fn with_xudp(mut self, xudp: bool) -> Self {
        self.xudp = xudp;
        self
    }

    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    #[inline]
    pub const fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    #[inline]
    pub const fn xudp(&self) -> bool {
        self.xudp
    }

    pub fn has_cached_0rtt_ticket(&self) -> bool {
        self.encryption
            .as_ref()
            .is_some_and(VlessEncryptionOutbound::has_valid_ticket)
    }

    async fn dial_transport(&self, meta: &ConnectionMeta) -> Result<BoxStream> {
        if let Some(lower) = &self.lower {
            lower.connect_stream(&self.config.server_addr, meta).await
        } else {
            let tcp = TcpStream::connect(self.config.server_addr.to_string()).await?;
            let _ = tcp.set_nodelay(true);
            Ok(Box::new(tcp))
        }
    }

    async fn dial_transport_with_vision(
        &self,
        meta: &ConnectionMeta,
    ) -> Result<(BoxStream, Option<Arc<VisionDirectControl>>)> {
        if let Some(lower) = &self.lower {
            lower
                .connect_stream_with_vision(&self.config.server_addr, meta)
                .await
        } else {
            let tcp = TcpStream::connect(self.config.server_addr.to_string()).await?;
            let _ = tcp.set_nodelay(true);
            Ok((Box::new(tcp), None))
        }
    }

    pub async fn handshake_stream(
        &self,
        transport: BoxStream,
        target: &TargetAddr,
    ) -> Result<BoxStream> {
        self.handshake_stream_with_direct_control(transport, target, None)
            .await
    }

    pub async fn handshake_stream_with_direct_control(
        &self,
        mut transport: BoxStream,
        target: &TargetAddr,
        direct_ctrl: Option<Arc<VisionDirectControl>>,
    ) -> Result<BoxStream> {
        let timeout_dur = self.handshake_timeout;
        tokio::time::timeout(timeout_dur, async {
            let is_vision = self
                .config
                .flow
                .as_deref()
                .is_some_and(|f| f == VLESS_FLOW_VISION);
            // When inner `vless_encryption` is enabled alongside `xtls-rprx-vision`, ignore any
            // outer TLS/REALITY `VisionDirectControl` so outer TLS/REALITY stays encrypted, and
            // create an isolated `VisionDirectControl` shared exclusively between
            // `VlessEncryptedStream` and `VisionStream`.
            let effective_direct_ctrl = if is_vision {
                if self.encryption.is_some() {
                    Some(VisionDirectControl::new())
                } else {
                    direct_ctrl
                }
            } else {
                None
            };
            if let Some(enc) = &self.encryption {
                transport = enc
                    .connect_with_direct_control(transport, effective_direct_ctrl.clone())
                    .await?;
            }

            let addons = VlessAddons {
                flow: if is_vision {
                    VLESS_FLOW_VISION.to_string()
                } else {
                    String::new()
                },
                seed: Vec::new(),
            };
            let req = VlessRequestHeader {
                version: VLESS_VERSION,
                uuid: self.config.uuid,
                addons,
                command: VlessCommand::Tcp,
                target: Some(target.clone()),
            };

            let wire_hdr = encode_vless_request_header(&req)?;
            transport.write_all(&wire_hdr).await?;
            transport.flush().await?;

            let vless_stream = VlessStream::new_client(transport);
            if is_vision {
                Ok(Box::new(VisionStream::with_direct_control(
                    vless_stream,
                    self.config.uuid,
                    effective_direct_ctrl,
                )) as BoxStream)
            } else {
                Ok(Box::new(vless_stream) as BoxStream)
            }
        })
        .await
        .map_err(|_| anyhow!("vless outbound stream handshake timed out after {timeout_dur:?}"))?
    }

    pub async fn handshake_xudp_datagram(
        &self,
        transport: BoxStream,
    ) -> Result<BoxDatagram> {
        self.handshake_xudp_datagram_with_direct_control(transport, None, None)
            .await
    }

    pub async fn handshake_xudp_datagram_with_direct_control(
        &self,
        mut transport: BoxStream,
        direct_ctrl: Option<Arc<VisionDirectControl>>,
        initial_target: Option<TargetAddr>,
    ) -> Result<BoxDatagram> {
        let timeout_dur = self.handshake_timeout;
        tokio::time::timeout(timeout_dur, async {
            let is_vision = self
                .config
                .flow
                .as_deref()
                .is_some_and(|f| f == VLESS_FLOW_VISION);
            let effective_direct_ctrl = if is_vision {
                if self.encryption.is_some() {
                    Some(VisionDirectControl::new())
                } else {
                    direct_ctrl
                }
            } else {
                None
            };
            if let Some(enc) = &self.encryption {
                transport = enc
                    .connect_with_direct_control(transport, effective_direct_ctrl.clone())
                    .await?;
            }

            let addons = VlessAddons {
                flow: if is_vision {
                    VLESS_FLOW_VISION.to_string()
                } else {
                    String::new()
                },
                seed: Vec::new(),
            };
            let req = VlessRequestHeader {
                version: VLESS_VERSION,
                uuid: self.config.uuid,
                addons,
                command: VlessCommand::Mux,
                target: Some(TargetAddr::new("v1.mux.cool", 666)),
            };

            let wire_hdr = encode_vless_request_header(&req)?;
            transport.write_all(&wire_hdr).await?;
            transport.flush().await?;

            let vless_stream = VlessStream::new_client(transport);
            let mux_stream: BoxStream = if is_vision {
                Box::new(VisionStream::with_direct_control(
                    vless_stream,
                    self.config.uuid,
                    effective_direct_ctrl,
                ))
            } else {
                Box::new(vless_stream)
            };

            Ok(Box::new(VlessXudpDatagram::new(mux_stream, initial_target)) as BoxDatagram)
        })
        .await
        .map_err(|_| anyhow!("vless outbound xudp handshake timed out after {timeout_dur:?}"))?
    }

    pub async fn handshake_datagram(
        &self,
        mut transport: BoxStream,
        target: &TargetAddr,
    ) -> Result<BoxDatagram> {
        let timeout_dur = self.handshake_timeout;
        tokio::time::timeout(timeout_dur, async {
            if let Some(enc) = &self.encryption {
                transport = enc.connect(transport).await?;
            }

            let req = VlessRequestHeader {
                version: VLESS_VERSION,
                uuid: self.config.uuid,
                addons: VlessAddons::default(),
                command: VlessCommand::Udp,
                target: Some(target.clone()),
            };
            let wire_hdr = encode_vless_request_header(&req)?;
            transport.write_all(&wire_hdr).await?;
            transport.flush().await?;

            Ok(Box::new(VlessUdpDatagram::new_client(
                transport,
                target.clone(),
            )) as BoxDatagram)
        })
        .await
        .map_err(|_| anyhow!("vless outbound datagram handshake timed out after {timeout_dur:?}"))?
    }
}

impl OutboundConnector for VlessOutbound {
    fn protocol_name(&self) -> &'static str {
        "vless"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let (transport, outbound_ctrl) = self.dial_transport_with_vision(meta).await?;
            self.handshake_stream_with_direct_control(transport, target, outbound_ctrl)
                .await
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            if self.xudp || self.config.flow.as_deref() == Some(VLESS_FLOW_VISION) {
                let (transport, outbound_ctrl) = self.dial_transport_with_vision(meta).await?;
                self.handshake_xudp_datagram_with_direct_control(
                    transport,
                    outbound_ctrl,
                    meta.target.clone(),
                )
                .await
            } else {
                let transport = self.dial_transport(meta).await?;
                let target = meta
                    .target
                    .clone()
                    .unwrap_or_else(|| TargetAddr::new("0.0.0.0", 0));
                self.handshake_datagram(transport, &target).await
            }
        })
    }
}
