use std::sync::Arc;

use anyhow::Result;
use bytes::{BufMut, BytesMut};
use tokio::net::TcpStream;

use super::datagram::TrojanDatagram;
use super::{
    TROJAN_CMD_CONNECT, TROJAN_CMD_UDP_ASSOCIATE, TROJAN_HASH_LEN, trojan_password_hash,
};
use crate::deferred::DeferredWriteStream;
use crate::{
    BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, OutboundConnector, TargetAddr,
};

#[derive(Clone, Debug)]
pub struct TrojanOutboundConfig {
    pub server_addr: TargetAddr,
    pub password: String,
}

/// Trojan outbound client ( TCP / UDP, `DeferredWriteStream`).
pub struct TrojanOutbound {
    config: TrojanOutboundConfig,
    password_hash: [u8; TROJAN_HASH_LEN],
    lower: Option<Arc<dyn OutboundConnector>>,
}

impl TrojanOutbound {
    pub fn new(config: TrojanOutboundConfig) -> Self {
        let password_hash = trojan_password_hash(&config.password);
        Self {
            config,
            password_hash,
            lower: None,
        }
    }

    pub fn with_lower(config: TrojanOutboundConfig, lower: Arc<dyn OutboundConnector>) -> Self {
        let password_hash = trojan_password_hash(&config.password);
        Self {
            config,
            password_hash,
            lower: Some(lower),
        }
    }

    fn encode_header(&self, cmd: u8, target: &TargetAddr) -> Result<BytesMut> {
        let mut buf = BytesMut::with_capacity(96);
        buf.put_slice(&self.password_hash);
        buf.put_slice(b"\r\n");
        buf.put_u8(cmd);
        target.encode_socks5(&mut buf)?;
        buf.put_slice(b"\r\n");
        Ok(buf)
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

    /// Wraps `transport` in a 100ms [`DeferredWriteStream`] so the fixed-size
    /// Trojan handshake header coalesces with the first application payload into a single `write` syscall.
    pub async fn handshake_stream(
        &self,
        transport: BoxStream,
        target: &TargetAddr,
    ) -> Result<BoxStream> {
        let hdr = self.encode_header(TROJAN_CMD_CONNECT, target)?;
        Ok(DeferredWriteStream::boxed(transport, hdr.freeze()))
    }

    /// Wraps `transport` in a 100ms [`DeferredWriteStream`] so the Trojan
    /// `UDP_ASSOCIATE` handshake header coalesces with the first outbound UDP datagram frame.
    pub async fn handshake_datagram(&self, transport: BoxStream) -> Result<BoxDatagram> {
        let dummy = TargetAddr::new("0.0.0.0", 0);
        let hdr = self.encode_header(TROJAN_CMD_UDP_ASSOCIATE, &dummy)?;
        let deferred = DeferredWriteStream::new(transport, hdr.freeze());
        Ok(Box::new(TrojanDatagram::new(deferred)))
    }
}

impl OutboundConnector for TrojanOutbound {
    fn protocol_name(&self) -> &'static str {
        "trojan"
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
            self.handshake_datagram(transport).await
        })
    }
}
