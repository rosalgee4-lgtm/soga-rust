use std::sync::Arc;

use anyhow::Result;
use rand::RngCore;
use tokio::net::TcpStream;

use super::header::{VmessRequestHeader, encode_aead_request_header, unix_timestamp_secs};
use super::stream::{VmessStream, VmessUdpDatagram};
use super::{
    OPT_AUTHENTICATED_LENGTH, OPT_CHUNK_MASKING, OPT_CHUNK_STREAM, OPT_GLOBAL_PADDING,
    VMESS_VERSION, VmessCommand, VmessSecurity, cmd_key_from_uuid,
};
use crate::deferred::DeferredWriteStream;
use crate::{
    BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, OutboundConnector, TargetAddr,
};

#[derive(Clone, Debug)]
pub struct VmessOutboundConfig {
    pub server_addr: TargetAddr,
    pub uuid: [u8; 16],
    pub security: VmessSecurity,
    pub chunk_masking: bool,
    pub global_padding: bool,
    pub authenticated_length: bool,
}

impl VmessOutboundConfig {
    pub fn options_byte(&self) -> u8 {
        let sec = self.security.resolved();
        if sec == VmessSecurity::Zero {
            return 0;
        }
        let mut opts = OPT_CHUNK_STREAM;
        if self.chunk_masking {
            opts |= OPT_CHUNK_MASKING;
        }
        if self.global_padding
            && self.chunk_masking
            && !matches!(sec, VmessSecurity::None | VmessSecurity::Zero)
        {
            opts |= OPT_GLOBAL_PADDING;
        }
        if self.authenticated_length
            && matches!(
                sec,
                VmessSecurity::Aes128Gcm | VmessSecurity::ChaCha20Poly1305
            )
        {
            opts |= OPT_AUTHENTICATED_LENGTH;
        }
        opts
    }
}

/// Complete VMess AEAD outbound client (TCP / UDP / XUDP, `DeferredWriteStream`).
pub struct VmessOutbound {
    config: VmessOutboundConfig,
    cmd_key: [u8; 16],
    alter_id: u16,
    xudp: bool,
    lower: Option<Arc<dyn OutboundConnector>>,
}

impl VmessOutbound {
    pub fn new(config: VmessOutboundConfig) -> Self {
        let cmd_key = cmd_key_from_uuid(&config.uuid);
        Self {
            config,
            cmd_key,
            alter_id: 0,
            xudp: false,
            lower: None,
        }
    }

    pub fn with_lower(config: VmessOutboundConfig, lower: Arc<dyn OutboundConnector>) -> Self {
        let cmd_key = cmd_key_from_uuid(&config.uuid);
        Self {
            config,
            cmd_key,
            alter_id: 0,
            xudp: false,
            lower: Some(lower),
        }
    }

    pub fn with_alter_id(mut self, alter_id: u16) -> Self {
        self.alter_id = alter_id;
        self
    }

    #[inline]
    pub fn alter_id(&self) -> u16 {
        self.alter_id
    }

    pub fn with_xudp(mut self, xudp: bool) -> Self {
        self.xudp = xudp;
        self
    }

    #[inline]
    pub const fn xudp(&self) -> bool {
        self.xudp
    }

    fn build_request_header(
        &self,
        command: VmessCommand,
        target: &TargetAddr,
    ) -> VmessRequestHeader {
        let mut body_iv = [0u8; 16];
        let mut body_key = [0u8; 16];
        let mut auth_v = [0u8; 1];
        rand::thread_rng().fill_bytes(&mut body_iv);
        rand::thread_rng().fill_bytes(&mut body_key);
        rand::thread_rng().fill_bytes(&mut auth_v);

        VmessRequestHeader {
            version: VMESS_VERSION,
            body_iv,
            body_key,
            resp_auth_v: auth_v[0],
            options: self.config.options_byte(),
            security: self.config.security.resolved(),
            command,
            target: target.clone(),
            is_aead: true,
        }
    }

    async fn dial_transport(&self, meta: &ConnectionMeta) -> Result<BoxStream> {
        if let Some(lower) = &self.lower {
            lower.connect_stream(&self.config.server_addr, meta).await
        } else {
            let addr_str = self.config.server_addr.to_string();
            let tcp = TcpStream::connect(addr_str).await?;
            let _ = tcp.set_nodelay(true);
            Ok(Box::new(tcp))
        }
    }

    /// Performs a VMess AEAD TCP stream handshake over an already-connected transport `BoxStream`,
    /// wrapping `transport` in a 100ms [`DeferredWriteStream`] so the AEAD request header
    /// coalesces with the first encrypted body chunk into a single `write` syscall.
    pub async fn handshake_stream(
        &self,
        transport: BoxStream,
        target: &TargetAddr,
    ) -> Result<BoxStream> {
        let req = self.build_request_header(VmessCommand::Tcp, target);
        let wire_hdr = encode_aead_request_header(&self.cmd_key, &req, unix_timestamp_secs())?;
        let deferred_transport = DeferredWriteStream::new(transport, wire_hdr.freeze());
        let stream = VmessStream::new_client_from_parts(deferred_transport, &req)?;
        Ok(Box::new(stream))
    }

    /// Performs a VMess AEAD UDP datagram handshake over an already-connected transport `BoxStream`,
    /// coalescing the AEAD request header with the first outbound encrypted UDP chunk via [`DeferredWriteStream`].
    pub async fn handshake_datagram(
        &self,
        transport: BoxStream,
        initial_target: &TargetAddr,
    ) -> Result<BoxDatagram> {
        let req = self.build_request_header(VmessCommand::Udp, initial_target);
        let wire_hdr = encode_aead_request_header(&self.cmd_key, &req, unix_timestamp_secs())?;
        let deferred_transport = DeferredWriteStream::new(transport, wire_hdr.freeze());
        let dgram = VmessUdpDatagram::new_client(deferred_transport, &req)?;
        Ok(Box::new(dgram))
    }

    /// Performs a VMess AEAD Mux.Cool / XUDP (`Cmd = 0x03`, `v1.mux.cool:666`) multi-target UDP handshake,
    /// coalescing the AEAD request header with the first outbound XUDP frame via [`DeferredWriteStream`].
    pub async fn handshake_xudp_datagram(
        &self,
        transport: BoxStream,
        initial_target: Option<TargetAddr>,
    ) -> Result<BoxDatagram> {
        let mux_target = TargetAddr::new("v1.mux.cool", 666);
        let req = self.build_request_header(VmessCommand::Mux, &mux_target);
        let wire_hdr = encode_aead_request_header(&self.cmd_key, &req, unix_timestamp_secs())?;
        let deferred_transport = DeferredWriteStream::new(transport, wire_hdr.freeze());
        let stream = VmessStream::new_client_from_parts(deferred_transport, &req)?;
        Ok(Box::new(crate::protocol::vless::VlessXudpDatagram::new(
            stream,
            initial_target,
        )))
    }
}

impl OutboundConnector for VmessOutbound {
    fn protocol_name(&self) -> &'static str {
        "vmess"
    }

    fn connect_stream<'a>(
        &'a self,
        target: &'a TargetAddr,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let transport = self.dial_transport(meta).await?;
            self.handshake_stream(transport, target).await
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxDatagram>> {
        Box::pin(async move {
            let transport = self.dial_transport(meta).await?;
            if self.xudp {
                self.handshake_xudp_datagram(transport, meta.target.clone())
                    .await
            } else {
                let target = meta
                    .target
                    .clone()
                    .unwrap_or_else(|| TargetAddr::new("0.0.0.0", 0));
                self.handshake_datagram(transport, &target).await
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vmess_outbound_none_and_zero_security_omit_global_padding_for_v2ray_interop() {
        let base = VmessOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 10086),
            uuid: [0x11u8; 16],
            security: VmessSecurity::None,
            chunk_masking: true,
            global_padding: true,
            authenticated_length: true,
        };
        let none_opts = base.options_byte();
        assert_eq!(
            none_opts & OPT_GLOBAL_PADDING,
            0,
            "VMess Security::None must never set OPT_GLOBAL_PADDING (rejected by V2Ray/Xray)"
        );
        assert_eq!(none_opts, OPT_CHUNK_STREAM | OPT_CHUNK_MASKING);

        let mut zero_cfg = base.clone();
        zero_cfg.security = VmessSecurity::Zero;
        assert_eq!(zero_cfg.options_byte(), 0);

        let mut gcm_cfg = base;
        gcm_cfg.security = VmessSecurity::Aes128Gcm;
        assert_eq!(
            gcm_cfg.options_byte(),
            OPT_CHUNK_STREAM | OPT_CHUNK_MASKING | OPT_GLOBAL_PADDING | OPT_AUTHENTICATED_LENGTH
        );
    }

    #[tokio::test]
    async fn test_vmess_outbound_zero_security_emits_wire_code_5_and_roundtrips_with_inbound() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use uuid::Uuid;
        use crate::protocol::vmess::{VmessAuthMode, VmessInbound, VmessInboundConfig};
        use crate::{InboundOutcome, InboundProtocolHandler, PanelCredential, ProxyUser};

        assert_eq!(
            VmessSecurity::Zero.as_byte(),
            VmessSecurity::None as u8,
            "VMess cipher='zero' must serialize as wire security byte 5 (None)"
        );
        assert!(
            VmessSecurity::from_byte(6).is_err(),
            "wire security byte 6 is invalid in standard VMess and soga_orig"
        );

        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let uuid = *Uuid::parse_str(uuid_str).unwrap().as_bytes();
        let inbound = VmessInbound::new(
            VmessInboundConfig {
                auth_mode: VmessAuthMode::Aead,
                ..Default::default()
            },
            &[ProxyUser {
                id: 7,
                speed_limit_bps: 0,
                tcp_limit: 0,
                device_limit: 0,
                credential: PanelCredential::Uuid(uuid_str.to_owned()),
            }],
        );

        let outbound = VmessOutbound::new(VmessOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 10086),
            uuid,
            security: VmessSecurity::Zero,
            chunk_masking: true,
            global_padding: true,
            authenticated_length: true,
        });

        let (c_io, s_io) = tokio::io::duplex(16 * 1024);
        let srv_task = tokio::spawn(async move {
            let meta = ConnectionMeta::new("127.0.0.1:51234".parse().unwrap(), "tcp");
            inbound.handle_stream(Box::new(s_io), meta).await.unwrap()
        });

        let mut cli = outbound
            .handshake_stream(Box::new(c_io), &TargetAddr::new("zero.vmess.test", 80))
            .await
            .unwrap();
        cli.write_all(b"raw-zero-uplink").await.unwrap();
        cli.flush().await.unwrap();

        let InboundOutcome::Stream {
            mut stream, meta, ..
        } = srv_task.await.unwrap()
        else {
            panic!("expected VMess stream outcome");
        };
        assert_eq!(meta.target, Some(TargetAddr::new("zero.vmess.test", 80)));

        let mut up = [0u8; 15];
        stream.read_exact(&mut up).await.unwrap();
        assert_eq!(&up, b"raw-zero-uplink");

        stream.write_all(b"raw-zero-downlink").await.unwrap();
        stream.shutdown().await.unwrap();
        drop(stream);

        let mut down = Vec::new();
        cli.read_to_end(&mut down).await.unwrap();
        assert_eq!(down, b"raw-zero-downlink");
    }
}
