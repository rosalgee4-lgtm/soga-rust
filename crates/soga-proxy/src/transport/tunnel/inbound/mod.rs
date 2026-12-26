pub mod datagram;
pub mod smux;
pub mod yamux;

use anyhow::{Result, bail};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

use self::datagram::TunnelDatagram;
use self::smux::accept_smux;
use self::yamux::accept_yamux;
use super::stream::{TunnelCipherMethod, TunnelCipherStream};
use super::{
    TUNNEL_NET_TCP, TUNNEL_NET_UDP, TunnelMuxKind, constant_time_eq_16, derive_tunnel_key_digest,
};
use crate::{
    BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, InboundTransportLayer,
};

/// Configuration for [`TunnelInbound`].
#[derive(Clone, Debug)]
pub struct TunnelInboundConfig {
    pub password: String,
    pub key_digest: [u8; 16],
    pub method: TunnelCipherMethod,
    pub mux: TunnelMuxKind,
    pub udp_enabled: bool,
}

impl TunnelInboundConfig {
    pub fn new(
        password: impl Into<String>,
        method: TunnelCipherMethod,
        mux: TunnelMuxKind,
        udp_enabled: bool,
    ) -> Result<Self> {
        let password = password.into();
        let key_digest = derive_tunnel_key_digest(&password)?;
        Ok(Self {
            password,
            key_digest,
            method,
            mux,
            udp_enabled,
        })
    }
}

/// Result of accepting and authenticating a 17-byte outer tunnel connection.
pub enum TunnelAccepted {
    SingleStream(BoxStream),
    MultiplexedStreams(mpsc::Receiver<BoxStream>),
    Datagram(BoxDatagram),
}

/// Encrypted relay tunnel inbound layer supporting 17-byte constant-time token auth,
/// AEAD/stream cipher wrapping, Smux v1/v2 & Yamux multiplexing, and UDP datagram framing.
#[derive(Clone, Debug)]
pub struct TunnelInbound {
    config: TunnelInboundConfig,
}

impl TunnelInbound {
    pub fn new(config: TunnelInboundConfig) -> Self {
        Self { config }
    }

    /// Authenticates the 17-byte `[KeyDigest: 16B][NetworkType: 1B]` header and returns
    /// either a single stream, a multiplexed Smux/Yamux stream receiver, or a UDP [`BoxDatagram`].
    pub async fn accept_tunnel(&self, mut stream: BoxStream) -> Result<TunnelAccepted> {
        let mut hdr = [0u8; 17];
        stream.read_exact(&mut hdr).await?;

        let mut wire_digest = [0u8; 16];
        wire_digest.copy_from_slice(&hdr[..16]);
        if !constant_time_eq_16(&wire_digest, &self.config.key_digest) {
            bail!("tunnel verify failed");
        }

        let net_type = hdr[16];
        let decrypted: BoxStream = Box::new(TunnelCipherStream::new(
            stream,
            self.config.method,
            &self.config.password,
        ));

        match net_type {
            TUNNEL_NET_TCP => match self.config.mux {
                TunnelMuxKind::None => Ok(TunnelAccepted::SingleStream(decrypted)),
                TunnelMuxKind::SmuxV1 => Ok(TunnelAccepted::MultiplexedStreams(accept_smux(
                    decrypted, 1,
                ))),
                TunnelMuxKind::SmuxV2 => Ok(TunnelAccepted::MultiplexedStreams(accept_smux(
                    decrypted, 2,
                ))),
                TunnelMuxKind::Yamux => Ok(TunnelAccepted::MultiplexedStreams(accept_yamux(
                    decrypted,
                ))),
            },
            TUNNEL_NET_UDP => {
                if !self.config.udp_enabled {
                    bail!("tunnel udp is not supported by this protocol");
                }
                Ok(TunnelAccepted::Datagram(Box::new(TunnelDatagram::new(
                    decrypted,
                ))))
            }
            other => bail!("tunnel wrong cmd: {other}"),
        }
    }
}

impl InboundTransportLayer for TunnelInbound {
    fn name(&self) -> &'static str {
        "tunnel"
    }

    fn upgrade<'a>(
        &'a self,
        stream: BoxStream,
        mut meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<(BoxStream, ConnectionMeta)>> {
        Box::pin(async move {
            meta.clear_vision_direct();
            if self.config.mux != TunnelMuxKind::None {
                bail!(
                    "multiplexed tunnel ({:?}) requires TunnelInbound::accept_tunnel instead of 1:1 upgrade",
                    self.config.mux
                );
            }
            match self.accept_tunnel(stream).await? {
                TunnelAccepted::SingleStream(s) => Ok((s, meta)),
                TunnelAccepted::MultiplexedStreams(_) => {
                    bail!("multiplexed tunnel requires TunnelInbound::accept_tunnel")
                }
                TunnelAccepted::Datagram(_) => {
                    bail!("tunnel UDP connection cannot be upgraded as a single TCP stream")
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use soga_crypto::AeadCipherKind;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::transport::tunnel::{
        SmuxClient, YamuxClient, client_handshake_tunnel,
    };
    use crate::{AsyncDatagram, TargetAddr};

    #[tokio::test]
    async fn test_encrypted_tunnel_smux_v2_yamux_and_datagram() {
        let password = "tunnel-super-secret";
        let method = TunnelCipherMethod::Aead(AeadCipherKind::Aes128Gcm);

        // 1. Encrypted AEAD + Smux v2 concurrent substreams
        {
            let (c_raw, s_raw) = tokio::io::duplex(64 * 1024);
            let cfg = TunnelInboundConfig::new(password, method, TunnelMuxKind::SmuxV2, true)
                .unwrap();
            let inbound = TunnelInbound::new(cfg);

            let srv_task = tokio::spawn(async move {
                let TunnelAccepted::MultiplexedStreams(mut rx) =
                    inbound.accept_tunnel(Box::new(s_raw)).await.unwrap()
                else {
                    panic!("expected SmuxV2 MultiplexedStreams");
                };
                for _ in 0..2 {
                    let mut sub = rx.recv().await.unwrap();
                    tokio::spawn(async move {
                        let mut b = [0u8; 9];
                        sub.read_exact(&mut b).await.unwrap();
                        sub.write_all(&b).await.unwrap();
                    });
                }
            });

            let c_enc = client_handshake_tunnel(Box::new(c_raw), password, TUNNEL_NET_TCP, method)
                .await
                .unwrap();
            let smux = SmuxClient::new(c_enc, 2);
            let mut s1 = smux.open_stream().await.unwrap();
            let mut s2 = smux.open_stream().await.unwrap();

            s1.write_all(b"smux-one!").await.unwrap();
            s2.write_all(b"smux-two!").await.unwrap();

            let mut r1 = [0u8; 9];
            let mut r2 = [0u8; 9];
            s1.read_exact(&mut r1).await.unwrap();
            s2.read_exact(&mut r2).await.unwrap();
            assert_eq!(&r1, b"smux-one!");
            assert_eq!(&r2, b"smux-two!");
            srv_task.await.unwrap();
        }

        // 2. Encrypted AEAD + Yamux concurrent substreams
        {
            let (c_raw, s_raw) = tokio::io::duplex(64 * 1024);
            let cfg = TunnelInboundConfig::new(password, method, TunnelMuxKind::Yamux, true)
                .unwrap();
            let inbound = TunnelInbound::new(cfg);

            let srv_task = tokio::spawn(async move {
                let TunnelAccepted::MultiplexedStreams(mut rx) =
                    inbound.accept_tunnel(Box::new(s_raw)).await.unwrap()
                else {
                    panic!("expected Yamux MultiplexedStreams");
                };
                let mut sub = rx.recv().await.unwrap();
                let mut b = [0u8; 11];
                sub.read_exact(&mut b).await.unwrap();
                assert_eq!(&b, b"hello-yamux");
                sub.write_all(b"reply-yamux").await.unwrap();
            });

            let c_enc = client_handshake_tunnel(Box::new(c_raw), password, TUNNEL_NET_TCP, method)
                .await
                .unwrap();
            let yamux = YamuxClient::new(c_enc);
            let mut sub = yamux.open_stream().await.unwrap();
            sub.write_all(b"hello-yamux").await.unwrap();
            let mut r = [0u8; 11];
            sub.read_exact(&mut r).await.unwrap();
            assert_eq!(&r, b"reply-yamux");
            srv_task.await.unwrap();
        }

        // 3. Encrypted AEAD + Tunnel UDP Datagram
        {
            let (c_raw, s_raw) = tokio::io::duplex(64 * 1024);
            let cfg = TunnelInboundConfig::new(password, method, TunnelMuxKind::None, true)
                .unwrap();
            let inbound = TunnelInbound::new(cfg);

            let srv_fut = inbound.accept_tunnel(Box::new(s_raw));
            let cli_fut =
                client_handshake_tunnel(Box::new(c_raw), password, TUNNEL_NET_UDP, method);
            let (srv_acc, cli_enc) = tokio::join!(srv_fut, cli_fut);

            let TunnelAccepted::Datagram(srv_dgram) = srv_acc.unwrap() else {
                panic!("expected TunnelAccepted::Datagram");
            };
            let cli_dgram = TunnelDatagram::new(cli_enc.unwrap());
            let dest = TargetAddr::new("9.9.9.9", 53);

            cli_dgram.send_to(b"udp-over-tunnel", &dest).await.unwrap();
            let (pkt, got_dest) = srv_dgram.recv_from().await.unwrap();
            assert_eq!(pkt.as_ref(), b"udp-over-tunnel");
            assert_eq!(got_dest, dest);
        }
    }
}
