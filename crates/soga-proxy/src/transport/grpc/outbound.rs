use anyhow::{Result, anyhow};
use bytes::Bytes;
use http::{Method, Request};

use super::{DEFAULT_GRPC_SERVICE_NAME, GrpcStream};
use crate::chain::OutboundTransportLayer;
use crate::transport::h2::H2Stream;
use crate::{BoxFuture, BoxStream, ConnectionMeta, TargetAddr};

/// Configuration for [`GrpcOutbound`].
#[derive(Clone, Debug)]
pub struct GrpcOutboundConfig {
    pub service_name: String,
    pub authority: String,
    pub user_agent: String,
}

impl Default for GrpcOutboundConfig {
    fn default() -> Self {
        Self {
            service_name: DEFAULT_GRPC_SERVICE_NAME.to_string(),
            authority: String::new(),
            user_agent: "grpc-go/1.66.0".to_string(),
        }
    }
}

impl GrpcOutboundConfig {
    pub fn tun_path(&self) -> String {
        let svc = self.service_name.trim_matches('/');
        let svc = if svc.is_empty() {
            DEFAULT_GRPC_SERVICE_NAME
        } else {
            svc
        };
        if svc.ends_with("/Tun") || svc.ends_with("/TunMulti") {
            format!("/{svc}")
        } else {
            format!("/{svc}/Tun")
        }
    }
}

/// Outbound gRPC (`application/grpc` over HTTP/2) transport layer (, dispatch table).
///
/// Supports opening new `POST /{service_name}/Tun` RPC streams either by handshaking a fresh
/// underlying transport stream or by multiplexing onto an existing `h2::client::SendRequest<Bytes>`.
#[derive(Clone, Debug, Default)]
pub struct GrpcOutbound {
    config: GrpcOutboundConfig,
}

impl GrpcOutbound {
    pub fn new(config: GrpcOutboundConfig) -> Self {
        Self { config }
    }

    /// Opens a multiplexed gRPC `Tun` stream over an already-established HTTP/2 `SendRequest` handle.
    pub async fn open_with_h2_sender(
        &self,
        send_req: h2::client::SendRequest<Bytes>,
        target: &TargetAddr,
    ) -> Result<BoxStream> {
        let mut ready = send_req
            .ready()
            .await
            .map_err(|e| anyhow!("gRPC HTTP/2 connection not ready: {e}"))?;

        let authority = if !self.config.authority.is_empty() {
            self.config.authority.clone()
        } else {
            target.host.host_str()
        };
        let uri = format!("https://{authority}{}", self.config.tun_path());

        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .header("te", "trailers")
            .header(http::header::USER_AGENT, self.config.user_agent.as_str())
            .body(())
            .map_err(|e| anyhow!("failed to build gRPC Tun request: {e}"))?;

        let (resp_fut, send_stream) = ready
            .send_request(req, false)
            .map_err(|e| anyhow!("gRPC H2 send_request failed: {e}"))?;

        let h2_stream = H2Stream::new_client_pending(resp_fut, send_stream);
        Ok(Box::new(GrpcStream::new(h2_stream)))
    }
}

impl OutboundTransportLayer for GrpcOutbound {
    fn name(&self) -> &'static str {
        "grpc"
    }

    fn wrap_stream<'a>(
        &'a self,
        stream: BoxStream,
        target: &'a TargetAddr,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let (send_req, conn) = h2::client::Builder::new()
                .initial_window_size(1_048_576)
                .initial_connection_window_size(2_097_152)
                .handshake::<BoxStream, Bytes>(stream)
                .await
                .map_err(|e| anyhow!("gRPC HTTP/2 client handshake failed: {e}"))?;

            tokio::spawn(async move {
                let _ = conn.await;
            });

            self.open_with_h2_sender(send_req, target).await
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::BytesMut;
    use http::{Response, StatusCode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::transport::grpc::{decode_grpc_hunk, encode_grpc_hunk};

    #[tokio::test]
    async fn test_grpc_outbound_sends_first_frame_before_server_200_headers_no_deadlock() {
        let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);

        // Simulate Xray / sing-box gRPC GunService server that waits to read the first gRPC Hunk
        // from request DATA before emitting HTTP/2 200 OK response headers!
        let srv_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(srv_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let conn_driver = tokio::spawn(async move {
                while let Some(Ok(_)) = conn.accept().await {}
            });
            assert_eq!(req.uri().path(), "/GunService/Tun");

            let mut body = req.into_body();
            let chunk = body.data().await.unwrap().unwrap();
            assert_eq!(chunk[0], 0x00);
            let msg_len = u32::from_be_bytes([chunk[1], chunk[2], chunk[3], chunk[4]]) as usize;
            let plain = decode_grpc_hunk(&chunk[5..5 + msg_len]).unwrap();
            assert_eq!(plain.as_ref(), b"trojan-handshake");

            let resp = Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/grpc")
                .body(())
                .unwrap();
            let mut send = respond.send_response(resp, false).unwrap();
            let mut out = BytesMut::new();
            encode_grpc_hunk(b"grpc-reply-ok", &mut out);
            send.send_data(out.freeze(), true).unwrap();
            drop(body);
            let _ = conn_driver.await;
        });

        let outbound = GrpcOutbound::default();
        let target = TargetAddr::new("grpc.xray.test", 443);
        let meta = ConnectionMeta::new("127.0.0.1:50020".parse().unwrap(), "tcp");

        let mut cli = tokio::time::timeout(
            Duration::from_secs(3),
            outbound.wrap_stream(Box::new(cli_io), &target, &meta),
        )
        .await
        .expect("GrpcOutbound::wrap_stream must return immediately without awaiting 200 OK")
        .unwrap();

        cli.write_all(b"trojan-handshake").await.unwrap();
        cli.flush().await.unwrap();

        let mut reply = [0u8; 13];
        cli.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"grpc-reply-ok");
        drop(cli);
        srv_task.await.unwrap();
    }
}
