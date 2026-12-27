pub mod encryption;
pub mod header;
pub mod inbound;
pub mod outbound;
pub mod stream;
pub mod vision;

pub use self::encryption::{
    PaddingPolicy, VlessClientEncryptionConfig, VlessEncryptedStream, VlessEncryptionInbound,
    VlessEncryptionOutbound, VlessRttMode, VlessServerDecryptionConfig, VlessXorMode,
};
pub use self::header::{
    VLESS_FLOW_VISION, VLESS_VERSION, VlessAddons, VlessCommand, VlessRequestHeader,
    encode_vless_request_header, encode_vless_response_header,
};
pub use self::inbound::{VlessFlow, VlessInbound, VlessInboundConfig};
pub use self::outbound::{VlessOutbound, VlessOutboundConfig};
pub use self::stream::{VlessStream, VlessUdpDatagram, VlessXudpDatagram};
pub use self::vision::{
    InnerTlsSniffer, VISION_CMD_CONTINUE, VISION_CMD_DIRECT, VISION_CMD_END,
    VISION_MAX_CHUNK_CONTENT, VisionStream, compute_vision_padding_len,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use soga_crypto::kex::HybridKeyPair;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use uuid::Uuid;

    use super::*;
    use crate::{
        ConnectionMeta, InboundOutcome, InboundProtocolHandler, PanelCredential, ProxyUser,
        TargetAddr,
    };

    fn vless_user(id: u32, uuid_str: &str) -> ProxyUser {
        ProxyUser {
            id,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::Uuid(uuid_str.to_string()),
        }
    }

    /// Synthesizes a valid minimal TLS 1.3 ClientHello record (`0x16 0x03 0x01...` with `supported_versions = 0x0304`)
    /// < 900 bytes to test Vision padding (`[900, 1400)`) and TLS 1.3 detection!
    fn build_synthetic_tls13_client_hello() -> Vec<u8> {
        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        hs.extend_from_slice(&[0x00, 0x00, 0x00]); // length placeholder
        hs.extend_from_slice(&[0x03, 0x03]); // legacy_version
        hs.extend_from_slice(&[0xAA; 32]); // random
        hs.push(32); // session_id len
        hs.extend_from_slice(&[0xBB; 32]); // session_id
        hs.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suite TLS_AES_128_GCM_SHA256
        hs.extend_from_slice(&[0x01, 0x00]); // compression methods
        // Extensions: supported_versions (0x002B), len=3, list_len=2, 0x0304
        let ext = [0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04];
        hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hs.extend_from_slice(&ext);

        let hs_body_len = (hs.len() - 4) as u32;
        hs[1..4].copy_from_slice(&hs_body_len.to_be_bytes()[1..4]);

        let mut record = Vec::with_capacity(5 + hs.len());
        record.extend_from_slice(&[0x16, 0x03, 0x01]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    fn build_synthetic_tls13_server_hello() -> Vec<u8> {
        let mut hs = Vec::new();
        hs.push(0x02); // ServerHello
        hs.extend_from_slice(&[0x00, 0x00, 0x00]);
        hs.extend_from_slice(&[0x03, 0x03]);
        hs.extend_from_slice(&[0xCC; 32]);
        hs.push(32);
        hs.extend_from_slice(&[0xBB; 32]);
        hs.extend_from_slice(&[0x13, 0x01]); // cipher suite
        hs.push(0x00); // compression
        // Extensions: supported_versions (0x002B), len=2, 0x0304
        let ext = [0x00, 0x2B, 0x00, 0x02, 0x03, 0x04];
        hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hs.extend_from_slice(&ext);

        let hs_body_len = (hs.len() - 4) as u32;
        hs[1..4].copy_from_slice(&hs_body_len.to_be_bytes()[1..4]);

        let mut record = Vec::with_capacity(5 + hs.len());
        record.extend_from_slice(&[0x16, 0x03, 0x03]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    fn wrap_tls13_app_data(payload: &[u8]) -> Vec<u8> {
        let mut rec = Vec::with_capacity(5 + payload.len());
        rec.extend_from_slice(&[0x17, 0x03, 0x03]);
        rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        rec.extend_from_slice(payload);
        rec
    }

    #[tokio::test]
    async fn test_vless_plain_tcp_udp_and_fallback() {
        let uuid_str = "d342d11e-d424-4583-b36e-524ab1f0afa4";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();
        let fb_target = TargetAddr::new("127.0.0.1", 8080);

        let inbound = VlessInbound::new(
            VlessInboundConfig {
                fallback: Some(fb_target.clone()),
                decryption: None,
            },
            &[vless_user(77, uuid_str)],
        );
        let outbound = VlessOutbound::new(VlessOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 443),
            uuid: uuid_bytes,
            flow: None,
            encryption: None,
        })
        .unwrap();

        // 1. TCP Stream round-trip
        {
            let (client_io, server_io) = tokio::io::duplex(32 * 1024);
            let target = TargetAddr::new("rust-lang.org", 443);

            let srv = async {
                let meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30000),
                    "tcp",
                );
                match inbound.handle_stream(Box::new(server_io), meta).await.unwrap() {
                    InboundOutcome::Stream { mut stream, meta } => {
                        assert_eq!(meta.user_id, Some(77));
                        assert_eq!(meta.target.as_ref(), Some(&target));
                        let mut b = [0u8; 15];
                        stream.read_exact(&mut b).await.unwrap();
                        assert_eq!(&b, b"vless-tcp-hello");
                        stream.write_all(b"vless-tcp-reply").await.unwrap();
                        stream.shutdown().await.unwrap();
                    }
                    _ => panic!("expected VLESS Stream"),
                }
            };

            let cli = async {
                let mut s = outbound
                    .handshake_stream(Box::new(client_io), &target)
                    .await
                    .unwrap();
                s.write_all(b"vless-tcp-hello").await.unwrap();
                s.flush().await.unwrap();
                let mut r = Vec::new();
                s.read_to_end(&mut r).await.unwrap();
                assert_eq!(&r, b"vless-tcp-reply");
            };

            tokio::join!(srv, cli);
        }

        // 2. UDP Datagram round-trip
        {
            let (client_io, server_io) = tokio::io::duplex(32 * 1024);
            let dns = TargetAddr::new("1.1.1.1", 53);

            let srv = async {
                let meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30001),
                    "tcp",
                );
                match inbound.handle_stream(Box::new(server_io), meta).await.unwrap() {
                    InboundOutcome::Datagram { datagram, meta } => {
                        assert_eq!(meta.user_id, Some(77));
                        let (pkt, dst) = datagram.recv_from().await.unwrap();
                        assert_eq!(dst, dns);
                        assert_eq!(&pkt[..], b"vless-udp-req");
                        datagram.send_to(b"vless-udp-ack", &dst).await.unwrap();
                    }
                    _ => panic!("expected VLESS Datagram"),
                }
            };

            let cli = async {
                let dgram = outbound
                    .handshake_datagram(Box::new(client_io), &dns)
                    .await
                    .unwrap();
                dgram.send_to(b"vless-udp-req", &dns).await.unwrap();
                let (resp, addr) = dgram.recv_from().await.unwrap();
                assert_eq!(addr, dns);
                assert_eq!(&resp[..], b"vless-udp-ack");
            };

            tokio::join!(srv, cli);
        }

        // 3. Fallback on invalid version (`'G'` from HTTP GET) preserves 100% of bytes immediately
        {
            let (mut client_io, server_io) = tokio::io::duplex(4096);
            let http = b"GET / HTTP/1.1\r\n\r\n";
            client_io.write_all(http).await.unwrap();
            let meta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30002),
                "tcp",
            );
            let outcome = inbound
                .handle_stream(Box::new(server_io), meta)
                .await
                .unwrap();
            drop(client_io);

            match outcome {
                InboundOutcome::Fallback {
                    mut stream,
                    fallback_target,
                    ..
                } => {
                    assert_eq!(fallback_target, fb_target);
                    let mut out = Vec::new();
                    stream.read_to_end(&mut out).await.unwrap();
                    assert_eq!(&out, http);
                }
                _ => panic!("expected VLESS Fallback"),
            }
        }
    }

    #[tokio::test]
    async fn test_xtls_rprx_vision_padding_and_direct_splice_transition() {
        let uuid = [0x55u8; 16];
        let ch = build_synthetic_tls13_client_hello();
        let sh = build_synthetic_tls13_server_hello();
        assert!(ch.len() < 900);
        assert!(sh.len() < 900);

        // Verify short handshake padding invariant: `<900B` padded to `[900, 1400)`!
        for _ in 0..50 {
            let pad = compute_vision_padding_len(ch.len(), true, VISION_CMD_CONTINUE);
            let total = ch.len() + usize::from(pad);
            assert!(
                (900..1400).contains(&total),
                "short handshake padded length {total} must be in [900, 1400)"
            );
        }

        let (c_raw, s_raw) = tokio::io::duplex(64 * 1024);
        let mut client_vision = VisionStream::new(c_raw, uuid);
        let mut server_vision = VisionStream::new(s_raw, uuid);

        let app_c2s_1 = wrap_tls13_app_data(b"encrypted-tls13-client-finished-and-http-req");
        let app_c2s_2 = wrap_tls13_app_data(b"second-direct-spliced-tls13-record-zero-overhead");
        let app_s2c_1 = wrap_tls13_app_data(b"encrypted-tls13-server-finished");
        let app_s2c_2 = wrap_tls13_app_data(b"second-direct-spliced-server-record");

        let ch_clone = ch.clone();
        let sh_clone = sh.clone();
        let app_c2s_1_c = app_c2s_1.clone();
        let app_c2s_2_c = app_c2s_2.clone();
        let app_s2c_1_c = app_s2c_1.clone();
        let app_s2c_2_c = app_s2c_2.clone();

        let client_fut = async move {
            client_vision.write_all(&ch_clone).await.unwrap();
            client_vision.flush().await.unwrap();
            assert!(!client_vision.is_write_direct_splice());

            let mut got_sh = vec![0u8; sh_clone.len()];
            client_vision.read_exact(&mut got_sh).await.unwrap();
            assert_eq!(got_sh, sh_clone);

            let mut got_s1 = vec![0u8; app_s2c_1_c.len()];
            client_vision.read_exact(&mut got_s1).await.unwrap();
            assert_eq!(got_s1, app_s2c_1_c);
            assert!(client_vision.is_read_direct_splice());

            // Writing `0x17 0x03 0x03` triggers `VISION_CMD_DIRECT (2)` -> direct splice!
            client_vision.write_all(&app_c2s_1_c).await.unwrap();
            client_vision.flush().await.unwrap();
            assert!(client_vision.is_full_direct_splice());

            // Now in raw direct splice mode!
            client_vision.write_all(&app_c2s_2_c).await.unwrap();
            client_vision.flush().await.unwrap();

            let mut got_s2 = vec![0u8; app_s2c_2_c.len()];
            client_vision.read_exact(&mut got_s2).await.unwrap();
            assert_eq!(got_s2, app_s2c_2_c);
        };

        let server_fut = async move {
            let mut got_ch = vec![0u8; ch.len()];
            server_vision.read_exact(&mut got_ch).await.unwrap();
            assert_eq!(got_ch, ch);

            server_vision.write_all(&sh).await.unwrap();
            server_vision.flush().await.unwrap();
            server_vision.write_all(&app_s2c_1).await.unwrap();
            server_vision.flush().await.unwrap();
            assert!(server_vision.is_write_direct_splice());

            let mut got_c1 = vec![0u8; app_c2s_1.len()];
            server_vision.read_exact(&mut got_c1).await.unwrap();
            assert_eq!(got_c1, app_c2s_1);
            assert!(server_vision.is_full_direct_splice());

            let mut got_c2 = vec![0u8; app_c2s_2.len()];
            server_vision.read_exact(&mut got_c2).await.unwrap();
            assert_eq!(got_c2, app_c2s_2);

            server_vision.write_all(&app_s2c_2).await.unwrap();
            server_vision.flush().await.unwrap();
        };

        tokio::join!(client_fut, server_fut);
    }

    #[tokio::test]
    async fn test_vless_pq_hybrid_encryption_1rtt_0rtt_xor_and_vision() {
        let seed = [0x9Cu8; 64];
        let kp = HybridKeyPair::from_seed_64(&seed);
        let seed_b64 = URL_SAFE_NO_PAD.encode(seed);
        let ek_b64 = URL_SAFE_NO_PAD.encode(kp.mlkem_public_key_bytes());

        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();

        for (xor_mode, srv_ttl, rtt_mode) in [
            ("native", "0s", "1rtt"),
            ("xorpub", "0s", "1rtt"),
            ("random", "600s", "0rtt"),
        ] {
            // wire format ():
            // separate ML-KEM-768 seed/ek (not concatenated 1216B blob), `<ttl>s` server ticket TTL,
            // and strict `prob-min-max` padding triplets.
            let dec_str = format!(
                "mlkem768x25519plus.{xor_mode}.{srv_ttl}.100-111-222.75-0-2.{seed_b64}"
            );
            let enc_str = format!(
                "mlkem768x25519plus.{xor_mode}.{rtt_mode}.100-111-222.75-0-2.{ek_b64}"
            );

            let inbound =
                VlessInbound::from_decryption_str(None, &dec_str, &[vless_user(88, uuid_str)])
                    .unwrap();
            let enc_cfg = VlessClientEncryptionConfig::parse(&enc_str)
                .unwrap()
                .unwrap();
            let outbound = VlessOutbound::new(VlessOutboundConfig {
                server_addr: TargetAddr::new("127.0.0.1", 8443),
                uuid: uuid_bytes,
                flow: Some(VLESS_FLOW_VISION.to_string()),
                encryption: Some(enc_cfg),
            })
            .unwrap();

            // Run two consecutive connections on the same `outbound`:
            // - Connection 1 performs full 1-RTT ML-KEM-768 + X25519 handshake & caches 16B ticket (when `0rtt`)
            // - Connection 2 uses the cached 16B ticket in 0-RTT mode!
            for attempt in 0..2 {
                if rtt_mode == "0rtt" && attempt == 1 {
                    assert!(
                        outbound.has_cached_0rtt_ticket(),
                        "1-RTT handshake must issue & cache 16B 0-RTT session ticket"
                    );
                }

                let (client_io, server_io) = tokio::io::duplex(128 * 1024);
                let target = TargetAddr::new("pq.cloudflare.com", 443);
                let ch = build_synthetic_tls13_client_hello();
                let app_req = wrap_tls13_app_data(b"post-quantum-vless-vision-request");
                let app_resp = wrap_tls13_app_data(b"post-quantum-vless-vision-response");

                let ch_srv = ch.clone();
                let req_srv = app_req.clone();
                let resp_srv = app_resp.clone();

                let srv = async {
                    let meta = ConnectionMeta::new(
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1)), 42000 + attempt),
                        "tcp",
                    );
                    match inbound.handle_stream(Box::new(server_io), meta).await.unwrap() {
                        InboundOutcome::Stream { mut stream, meta } => {
                            assert_eq!(meta.user_id, Some(88));
                            assert_eq!(meta.target.as_ref(), Some(&target));
                            let mut got_ch = vec![0u8; ch_srv.len()];
                            stream.read_exact(&mut got_ch).await.unwrap();
                            assert_eq!(got_ch, ch_srv);

                            let mut got_req = vec![0u8; req_srv.len()];
                            stream.read_exact(&mut got_req).await.unwrap();
                            assert_eq!(got_req, req_srv);

                            stream.write_all(&resp_srv).await.unwrap();
                            stream.shutdown().await.unwrap();
                        }
                        _ => panic!("expected PQ VLESS+Vision Stream"),
                    }
                };

                let cli = async {
                    let mut s = outbound
                        .handshake_stream(Box::new(client_io), &target)
                        .await
                        .unwrap();
                    s.write_all(&ch).await.unwrap();
                    s.write_all(&app_req).await.unwrap();
                    s.flush().await.unwrap();
                    let mut resp = Vec::new();
                    s.read_to_end(&mut resp).await.unwrap();
                    assert_eq!(resp, app_resp);
                };

                tokio::join!(srv, cli);
            }
        }
    }

    #[tokio::test]
    async fn test_vless_cmd_mux_demuxes_mux_cool_directly() {
        use bytes::Bytes;
        use crate::mux::MuxFrame;

        let uuid_str = "d342d11e-d424-4583-b36e-524ab1f0afa4";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();
        let inbound = VlessInbound::new(VlessInboundConfig::default(), &[vless_user(91, uuid_str)]);

        let (mut client_raw, server_raw) = tokio::io::duplex(64 * 1024);
        let sub_target = TargetAddr::new("mux.vless.example", 8443);

        let srv = async {
            let meta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31000),
                "tcp",
            );
            match inbound
                .handle_stream(Box::new(server_raw), meta)
                .await
                .unwrap()
            {
                InboundOutcome::MultiplexedSessions { mut sessions } => {
                    match sessions.recv().await.expect("expected mux sub-session") {
                        InboundOutcome::Stream { mut stream, meta } => {
                            assert_eq!(meta.user_id, Some(91));
                            assert_eq!(meta.target.as_ref(), Some(&sub_target));
                            let mut req = [0u8; 13];
                            stream.read_exact(&mut req).await.unwrap();
                            assert_eq!(&req, b"vless-mux-req");
                            stream.write_all(b"vless-mux-rsp").await.unwrap();
                            stream.shutdown().await.unwrap();
                        }
                        _ => panic!("expected child Stream from VLESS Mux.Cool"),
                    }
                }
                _ => panic!("expected InboundOutcome::MultiplexedSessions for VlessCommand::Mux"),
            }
        };

        let cli = async {
            let hdr = VlessRequestHeader {
                version: VLESS_VERSION,
                uuid: uuid_bytes,
                addons: VlessAddons::default(),
                command: VlessCommand::Mux,
                target: None,
            };
            let mut wire = encode_vless_request_header(&hdr).unwrap();
            MuxFrame::new_tcp(1, sub_target.clone(), Bytes::from_static(b"vless-mux-req"))
                .encode(&mut wire)
                .unwrap();
            client_raw.write_all(&wire).await.unwrap();
            client_raw.flush().await.unwrap();

            // VLESS v0 response header: [0x00, 0x00]
            let mut resp_hdr = [0u8; 2];
            client_raw.read_exact(&mut resp_hdr).await.unwrap();
            assert_eq!(resp_hdr, [0x00, 0x00]);

            let frame = MuxFrame::read_from(&mut client_raw)
                .await
                .unwrap()
                .expect("expected Mux.Cool response frame");
            assert_eq!(frame.session_id, 1);
            assert_eq!(&frame.payload[..], b"vless-mux-rsp");
        };

        tokio::join!(srv, cli);
    }

    #[tokio::test]
    async fn test_vless_vision_direct_tls_e2e_zero_copy_raw_tcp_splice_128kib() {
        use std::sync::Arc;
        use rustls::pki_types::ServerName;
        use rustls::{ClientConnection, RootCertStore, ServerConnection};
        use crate::transport::tls::{
            DirectTlsStream, build_server_tls_config, ensure_rustls_crypto_provider,
            generate_self_signed_cert, ring_crypto_provider,
        };

        assert_eq!(VISION_MAX_CHUNK_CONTENT, 0x1FEB);

        ensure_rustls_crypto_provider();
        let (certs, key) =
            generate_self_signed_cert(&["vision-direct.soga.test".to_string()]).unwrap();
        let srv_tls_cfg =
            build_server_tls_config(certs.clone(), key, &["h2".to_string()]).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(certs[0].clone()).unwrap();
        let mut cli_tls_cfg =
            rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        cli_tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let cli_tls_cfg = Arc::new(cli_tls_cfg);

        let uuid_str = "d342d11e-d424-4583-b36e-524ab1f0afa4";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();
        let inbound = VlessInbound::new(
            VlessInboundConfig::default(),
            &[vless_user(108, uuid_str)],
        );
        let outbound = VlessOutbound::new(VlessOutboundConfig {
            server_addr: TargetAddr::new("vision-direct.soga.test", 443),
            uuid: uuid_bytes,
            flow: Some(VLESS_FLOW_VISION.to_string()),
            encryption: None,
        })
        .unwrap();

        let (c_tcp, s_tcp) = tokio::io::duplex(256 * 1024);
        let s_conn = ServerConnection::new(srv_tls_cfg).unwrap();
        let c_conn = ClientConnection::new(
            cli_tls_cfg,
            ServerName::try_from("vision-direct.soga.test").unwrap(),
        )
        .unwrap();

        let mut srv_tls = DirectTlsStream::new_server(Box::new(s_tcp) as crate::BoxStream, s_conn);
        let mut cli_tls = DirectTlsStream::new_client(Box::new(c_tcp) as crate::BoxStream, c_conn);

        tokio::try_join!(srv_tls.complete_handshake(), cli_tls.complete_handshake()).unwrap();
        assert!(srv_tls.is_tls13());
        assert!(cli_tls.is_tls13());

        let srv_ctrl = srv_tls.direct_control();
        let cli_ctrl = cli_tls.direct_control();
        assert!(!srv_ctrl.is_read_direct() && !srv_ctrl.is_write_direct());
        assert!(!cli_ctrl.is_read_direct() && !cli_ctrl.is_write_direct());

        // Inner TLS 1.3 handshake + >8171B multi-chunk Server Encrypted Flight triggering CMD_DIRECT!
        let inner_ch = build_synthetic_tls13_client_hello();
        let inner_sh = build_synthetic_tls13_server_hello();
        let inner_ccs: Vec<u8> = vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
        let large_cert_flight = wrap_tls13_app_data(&vec![0xE1u8; 10_240]); // > 0x1FEB (8171)!
        let mut server_flight =
            Vec::with_capacity(inner_sh.len() + inner_ccs.len() + large_cert_flight.len());
        server_flight.extend_from_slice(&inner_sh);
        server_flight.extend_from_slice(&inner_ccs);
        server_flight.extend_from_slice(&large_cert_flight);

        let mut client_fin_flight = inner_ccs.clone();
        client_fin_flight.extend_from_slice(&wrap_tls13_app_data(b"inner-tls13-client-finished"));

        // 128 KiB raw ciphertext transferred bidirectionally after both outer DirectTlsStreams enter direct mode!
        let raw_c2s_128k: Vec<u8> = (0..(128 * 1024))
            .map(|i| ((i * 37 + 19) & 0xFF) as u8)
            .collect();
        let raw_s2c_128k: Vec<u8> = (0..(128 * 1024))
            .map(|i| ((i * 73 + 211) & 0xFF) as u8)
            .collect();

        let target = TargetAddr::new("target.vision.example", 443);
        let ch_for_srv = inner_ch.clone();
        let sf_for_cli = server_flight.clone();
        let cf_for_srv = client_fin_flight.clone();
        let c2s_for_srv = raw_c2s_128k.clone();
        let s2c_for_cli = raw_s2c_128k.clone();
        let srv_ctrl_check = Arc::clone(&srv_ctrl);
        let cli_ctrl_check = Arc::clone(&cli_ctrl);

        let server_task = async {
            let mut meta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12)), 44000),
                "tcp",
            );
            meta.sni = srv_tls.server_name();
            meta.alpn = srv_tls.negotiated_alpn();
            meta.set_vision_direct(Arc::clone(&srv_ctrl));

            match inbound
                .handle_stream(Box::new(srv_tls), meta)
                .await
                .unwrap()
            {
                InboundOutcome::Stream { mut stream, meta } => {
                    assert_eq!(meta.user_id, Some(108));
                    assert!(
                        meta.vision_direct_control.is_none(),
                        "inbound must consume vision_direct_control so outbound relays cannot touch it"
                    );

                    // 1. Read inner ClientHello (Vision CMD_CONTINUE)
                    let mut got_ch = vec![0u8; ch_for_srv.len()];
                    stream.read_exact(&mut got_ch).await.unwrap();
                    assert_eq!(got_ch, ch_for_srv);
                    assert!(!srv_ctrl_check.is_read_direct());

                    // 2. Write inner ServerHello + CCS + >8171B 0x17 0x03 0x03 flight -> chunks 0x1FEB + CMD_DIRECT!
                    stream.write_all(&server_flight).await.unwrap();
                    stream.flush().await.unwrap();
                    assert!(
                        srv_ctrl_check.is_write_direct(),
                        "server outer DirectTlsStream must switch to write_direct after flushing CMD_DIRECT"
                    );

                    // 3. Read inner Client CCS + 0x17 0x03 0x03 Finished (Vision CMD_DIRECT)
                    let mut got_cf = vec![0u8; cf_for_srv.len()];
                    stream.read_exact(&mut got_cf).await.unwrap();
                    assert_eq!(got_cf, cf_for_srv);
                    assert!(
                        srv_ctrl_check.is_read_direct(),
                        "server outer DirectTlsStream must switch to read_direct upon consuming CMD_DIRECT"
                    );

                    // 4. Bidirectional 128 KiB zero-copy raw TCP direct splice transfer!
                    let (mut srv_r, mut srv_w) = tokio::io::split(stream);
                    let mut got_128k = vec![0u8; c2s_for_srv.len()];
                    let (_, ()) = tokio::join!(
                        async { srv_r.read_exact(&mut got_128k).await.unwrap() },
                        async {
                            srv_w.write_all(&raw_s2c_128k).await.unwrap();
                            srv_w.flush().await.unwrap();
                        }
                    );
                    assert_eq!(got_128k, c2s_for_srv);
                }
                _ => panic!("expected VLESS Vision Stream"),
            }
        };

        let client_task = async {
            let mut client_stream = outbound
                .handshake_stream_with_direct_control(
                    Box::new(cli_tls),
                    &target,
                    Some(Arc::clone(&cli_ctrl)),
                )
                .await
                .unwrap();

            // 1. Send inner ClientHello (Vision CMD_CONTINUE)
            client_stream.write_all(&inner_ch).await.unwrap();
            client_stream.flush().await.unwrap();
            assert!(!cli_ctrl_check.is_write_direct());

            // 2. Read ServerHello + CCS + >8171B 0x17 0x03 0x03 flight (CMD_CONTINUE + CMD_DIRECT)
            let mut got_sf = vec![0u8; sf_for_cli.len()];
            client_stream.read_exact(&mut got_sf).await.unwrap();
            assert_eq!(got_sf, sf_for_cli);
            assert!(
                cli_ctrl_check.is_read_direct(),
                "client outer DirectTlsStream must switch to read_direct upon consuming CMD_DIRECT"
            );

            // 3. Send Client CCS + 0x17 0x03 0x03 Finished -> CMD_DIRECT!
            client_stream.write_all(&client_fin_flight).await.unwrap();
            client_stream.flush().await.unwrap();
            assert!(
                cli_ctrl_check.is_write_direct(),
                "client outer DirectTlsStream must switch to write_direct after flushing CMD_DIRECT"
            );

            // 4. Bidirectional 128 KiB raw ciphertext transfer (zero outer TLS encryption/decryption, zero bad_record_mac!)
            let (mut cli_r, mut cli_w) = tokio::io::split(client_stream);
            let mut got_s2c = vec![0u8; s2c_for_cli.len()];
            let ((), _) = tokio::join!(
                async {
                    cli_w.write_all(&raw_c2s_128k).await.unwrap();
                    cli_w.flush().await.unwrap();
                },
                async { cli_r.read_exact(&mut got_s2c).await.unwrap() }
            );
            assert_eq!(got_s2c, s2c_for_cli);
        };

        tokio::join!(server_task, client_task);
    }

    #[test]
    fn test_inner_tls_sniffer_16406b_record_across_16384b_chunks_never_splices_mid_record() {
        let ch = build_synthetic_tls13_client_hello();
        let mut sniffer = InnerTlsSniffer::new();
        let (take_ch, cmd_ch) = sniffer.plan_outbound(&ch);
        assert_eq!(take_ch, ch.len());
        assert_eq!(cmd_ch, VISION_CMD_CONTINUE);
        assert!(sniffer.is_tls && sniffer.is_tls13);

        // Build a standard 16,406-byte TLS 1.3 ApplicationData record (5B header + 16,401B payload)
        // followed immediately by a second 100-byte TLS 1.3 ApplicationData record.
        let rec1 = wrap_tls13_app_data(&vec![0xA5u8; 16_401]);
        assert_eq!(rec1.len(), 16_406);
        let rec2 = wrap_tls13_app_data(&vec![0x5Au8; 95]);
        assert_eq!(rec2.len(), 100);

        let mut combined = Vec::with_capacity(rec1.len() + rec2.len());
        combined.extend_from_slice(&rec1);
        combined.extend_from_slice(&rec2);

        // Chunk 1: 16,384 bytes (< 16,406 rec_end) -> MUST emit CONTINUE, never DIRECT!
        let (take1, cmd1) = sniffer.plan_outbound(&combined[..16_384]);
        assert_eq!(take1, 16_384);
        assert_eq!(
            cmd1, VISION_CMD_CONTINUE,
            "partial 16,406B TLS 1.3 record read in 16,384B chunk must not enter direct mode mid-record"
        );

        // Chunk 2: remaining 22 bytes of rec1 + 100 bytes of rec2 -> MUST emit DIRECT at exact 22B boundary!
        let (take2, cmd2) = sniffer.plan_outbound(&combined[16_384..]);
        assert_eq!(take2, 22);
        assert_eq!(cmd2, VISION_CMD_DIRECT);

        // Also verify TLS 1.2 multi-chunk 16,406B ApplicationData emits CMD_END only on final slice
        let mut tls12 = InnerTlsSniffer::new();
        tls12.is_tls = true;
        tls12.is_tls13 = false;
        assert_eq!(
            tls12.plan_outbound(&rec1[..8_000]),
            (8_000, VISION_CMD_CONTINUE)
        );
        assert_eq!(
            tls12.plan_outbound(&rec1[8_000..16_000]),
            (8_000, VISION_CMD_CONTINUE)
        );
        assert_eq!(
            tls12.plan_outbound(&rec1[16_000..]),
            (406, VISION_CMD_END)
        );
    }

    #[tokio::test]
    async fn test_vless_outbound_vision_uses_outbound_direct_control_and_ignores_inbound_meta() {
        use std::sync::Arc;
        use parking_lot::Mutex;
        use crate::transport::tls::VisionDirectControl;
        use crate::{BoxDatagram, BoxFuture, BoxStream, OutboundConnector};

        struct MockVisionLower {
            stream_slot: Mutex<Option<BoxStream>>,
            outbound_ctrl: Arc<VisionDirectControl>,
        }

        impl OutboundConnector for MockVisionLower {
            fn protocol_name(&self) -> &'static str {
                "mock-tls"
            }

            fn connect_stream<'a>(
                &'a self,
                _target: &'a TargetAddr,
                _meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, anyhow::Result<BoxStream>> {
                Box::pin(async { anyhow::bail!("connect_stream_with_vision must be used") })
            }

            fn connect_stream_with_vision<'a>(
                &'a self,
                _target: &'a TargetAddr,
                _meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, anyhow::Result<(BoxStream, Option<Arc<VisionDirectControl>>)>>
            {
                let s = self.stream_slot.lock().take().expect("single stream");
                let c = Arc::clone(&self.outbound_ctrl);
                Box::pin(async move { Ok((s, Some(c))) })
            }

            fn connect_datagram<'a>(
                &'a self,
                _meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, anyhow::Result<BoxDatagram>> {
                Box::pin(async { anyhow::bail!("not used") })
            }
        }

        let uuid_str = "d342d11e-d424-4583-b36e-524ab1f0afa4";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();
        let inbound = VlessInbound::new(
            VlessInboundConfig::default(),
            &[vless_user(111, uuid_str)],
        );

        let (c_io, s_io) = tokio::io::duplex(128 * 1024);
        let outbound_ctrl = VisionDirectControl::new();
        let poisoned_inbound_ctrl = VisionDirectControl::new();
        let srv_ctrl = VisionDirectControl::new();

        let lower = Arc::new(MockVisionLower {
            stream_slot: Mutex::new(Some(Box::new(c_io))),
            outbound_ctrl: Arc::clone(&outbound_ctrl),
        });
        let outbound = VlessOutbound::with_lower(
            VlessOutboundConfig {
                server_addr: TargetAddr::new("127.0.0.1", 443),
                uuid: uuid_bytes,
                flow: Some(VLESS_FLOW_VISION.to_string()),
                encryption: None,
            },
            lower,
        )
        .unwrap();

        let ch = build_synthetic_tls13_client_hello();
        let sh = build_synthetic_tls13_server_hello();
        // 16,406-byte inner TLS 1.3 record written in 16,384 + 22 chunks to test P2-3 + P0-3 together!
        let app_c2s_16406 = wrap_tls13_app_data(&vec![0x33u8; 16_401]);
        let app_s2c = wrap_tls13_app_data(b"server-encrypted-finished");
        let target = TargetAddr::new("vision-outbound.example", 443);

        let srv_fut = async {
            let mut srv_meta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 46000),
                "tcp",
            );
            srv_meta.set_vision_direct(Arc::clone(&srv_ctrl));
            match inbound
                .handle_stream(Box::new(s_io), srv_meta)
                .await
                .unwrap()
            {
                InboundOutcome::Stream { mut stream, .. } => {
                    let mut got_ch = vec![0u8; ch.len()];
                    stream.read_exact(&mut got_ch).await.unwrap();
                    assert_eq!(got_ch, ch);

                    stream.write_all(&sh).await.unwrap();
                    stream.write_all(&app_s2c).await.unwrap();
                    stream.flush().await.unwrap();

                    let mut got_16406 = vec![0u8; app_c2s_16406.len()];
                    stream.read_exact(&mut got_16406).await.unwrap();
                    assert_eq!(got_16406, app_c2s_16406);
                    assert!(srv_ctrl.is_read_direct() && srv_ctrl.is_write_direct());
                }
                _ => panic!("expected VLESS Vision Stream"),
            }
        };

        let cli_fut = async {
            let mut cli_meta = ConnectionMeta::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 46001),
                "tcp",
            );
            cli_meta.set_vision_direct(Arc::clone(&poisoned_inbound_ctrl));

            let mut s = outbound.connect_stream(&target, &cli_meta).await.unwrap();
            s.write_all(&ch).await.unwrap();
            s.flush().await.unwrap();

            let mut got_sh = vec![0u8; sh.len() + app_s2c.len()];
            s.read_exact(&mut got_sh).await.unwrap();
            assert!(outbound_ctrl.is_read_direct());

            // Write first 16,384 bytes of 16,406-byte record -> outbound_ctrl.is_write_direct() MUST still be false!
            s.write_all(&app_c2s_16406[..16_384]).await.unwrap();
            s.flush().await.unwrap();
            assert!(
                !outbound_ctrl.is_write_direct(),
                "must not switch to write_direct before finishing 16,406B record"
            );

            // Write remaining 22 bytes -> finishes record and switches outbound_ctrl to write_direct!
            s.write_all(&app_c2s_16406[16_384..]).await.unwrap();
            s.flush().await.unwrap();
            assert!(outbound_ctrl.is_write_direct());

            // Inbound meta.vision_direct_control must remain completely untouched!
            assert!(
                !poisoned_inbound_ctrl.is_read_direct() && !poisoned_inbound_ctrl.is_write_direct(),
                "VlessOutbound must NEVER read or mutate inbound meta.vision_direct_control"
            );
        };

        tokio::join!(srv_fut, cli_fut);
    }

    #[tokio::test]
    async fn test_vless_outbound_xudp_multi_target_and_vision_udp_and_server_speaks_first() {
        use std::sync::Arc;
        use parking_lot::Mutex;
        use crate::transport::tls::VisionDirectControl;
        use crate::{BoxDatagram, BoxFuture, BoxStream, OutboundConnector};

        struct DuplexLower {
            slot: Mutex<Option<BoxStream>>,
            ctrl: Option<Arc<VisionDirectControl>>,
        }

        impl OutboundConnector for DuplexLower {
            fn protocol_name(&self) -> &'static str {
                "duplex"
            }

            fn connect_stream<'a>(
                &'a self,
                _target: &'a TargetAddr,
                _meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, anyhow::Result<BoxStream>> {
                let s = self.slot.lock().take().unwrap();
                Box::pin(async move { Ok(s) })
            }

            fn connect_stream_with_vision<'a>(
                &'a self,
                _target: &'a TargetAddr,
                _meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, anyhow::Result<(BoxStream, Option<Arc<VisionDirectControl>>)>>
            {
                let s = self.slot.lock().take().unwrap();
                let c = self.ctrl.clone();
                Box::pin(async move { Ok((s, c)) })
            }

            fn connect_datagram<'a>(
                &'a self,
                _meta: &'a ConnectionMeta,
            ) -> BoxFuture<'a, anyhow::Result<BoxDatagram>> {
                Box::pin(async { anyhow::bail!("unused") })
            }
        }

        let uuid_str = "d342d11e-d424-4583-b36e-524ab1f0afa4";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();
        let inbound = VlessInbound::new(
            VlessInboundConfig::default(),
            &[vless_user(121, uuid_str)],
        );

        // 1. Plain VLESS with `.with_xudp(true)` AND VLESS+Vision (implicit XUDP) multi-target UDP!
        for is_vision in [false, true] {
            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
            let cli_ctrl = is_vision.then(VisionDirectControl::new);
            let lower = Arc::new(DuplexLower {
                slot: Mutex::new(Some(Box::new(c_io))),
                ctrl: cli_ctrl,
            });
            let mut outbound = VlessOutbound::with_lower(
                VlessOutboundConfig {
                    server_addr: TargetAddr::new("127.0.0.1", 443),
                    uuid: uuid_bytes,
                    flow: is_vision.then(|| VLESS_FLOW_VISION.to_string()),
                    encryption: None,
                },
                lower,
            )
            .unwrap();
            if !is_vision {
                assert!(!outbound.xudp());
                outbound = outbound.with_xudp(true);
                assert!(outbound.xudp());
            }

            let dst1 = TargetAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
            let dst2 = TargetAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 5353);
            let dst1_srv = dst1.clone();
            let dst2_srv = dst2.clone();

            let srv_fut = async {
                let mut meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 47000),
                    "tcp",
                );
                if is_vision {
                    meta.set_vision_direct(VisionDirectControl::new());
                }
                match inbound.handle_stream(Box::new(s_io), meta).await.unwrap() {
                    InboundOutcome::MultiplexedSessions { mut sessions } => {
                        match sessions.recv().await.expect("expected XUDP datagram session") {
                            InboundOutcome::Datagram { datagram, meta } => {
                                assert_eq!(meta.user_id, Some(121));
                                let (p1, a1) = datagram.recv_from().await.unwrap();
                                assert_eq!(a1, dst1_srv);
                                assert_eq!(&p1[..], b"xudp-pkt-1");

                                let (p2, a2) = datagram.recv_from().await.unwrap();
                                assert_eq!(a2, dst2_srv);
                                assert_eq!(&p2[..], b"xudp-pkt-2");

                                // Reply in reverse order to verify per-packet source address decoding!
                                datagram.send_to(b"xudp-ack-2", &dst2_srv).await.unwrap();
                                datagram.send_to(b"xudp-ack-1", &dst1_srv).await.unwrap();
                            }
                            _ => panic!("expected Datagram from XUDP Mux"),
                        }
                    }
                    _ => panic!("expected MultiplexedSessions for XUDP"),
                }
            };

            let cli_fut = async {
                let meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 47001),
                    "udp",
                );
                let dgram = outbound.connect_datagram(&meta).await.unwrap();
                dgram.send_to(b"xudp-pkt-1", &dst1).await.unwrap();
                dgram.send_to(b"xudp-pkt-2", &dst2).await.unwrap();

                let (r2, from2) = dgram.recv_from().await.unwrap();
                assert_eq!(from2, dst2);
                assert_eq!(&r2[..], b"xudp-ack-2");

                let (r1, from1) = dgram.recv_from().await.unwrap();
                assert_eq!(from1, dst1);
                assert_eq!(&r1[..], b"xudp-ack-1");
            };

            tokio::join!(srv_fut, cli_fut);
        }

        // 2. Server-speaks-first over PQ-encrypted VLESS: client reads immediately after handshake without writing!
        {
            let seed = [0x44u8; 64];
            let kp = HybridKeyPair::from_seed_64(&seed);
            let dec_str = format!(
                "mlkem768x25519plus.native.600s.100-111-222.75-0-2.{}",
                URL_SAFE_NO_PAD.encode(seed)
            );
            let enc_str = format!(
                "mlkem768x25519plus.native.0rtt.100-111-222.75-0-2.{}",
                URL_SAFE_NO_PAD.encode(kp.mlkem_public_key_bytes())
            );
            let enc_in =
                VlessInbound::from_decryption_str(None, &dec_str, &[vless_user(122, uuid_str)])
                    .unwrap();
            let enc_out = VlessOutbound::new(VlessOutboundConfig {
                server_addr: TargetAddr::new("127.0.0.1", 8443),
                uuid: uuid_bytes,
                flow: None,
                encryption: VlessClientEncryptionConfig::parse(&enc_str).unwrap(),
            })
            .unwrap();

            for attempt in 0..2 {
                let (c_io, s_io) = tokio::io::duplex(64 * 1024);
                let target = TargetAddr::new("ssh.example.com", 22);
                let srv = async {
                    let meta = ConnectionMeta::new(
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 47100 + attempt),
                        "tcp",
                    );
                    match enc_in.handle_stream(Box::new(s_io), meta).await.unwrap() {
                        InboundOutcome::Stream { mut stream, .. } => {
                            stream.write_all(b"SSH-2.0-Soga\r\n").await.unwrap();
                            stream.flush().await.unwrap();
                            let mut cli_reply = [0u8; 6];
                            stream.read_exact(&mut cli_reply).await.unwrap();
                            assert_eq!(&cli_reply, b"CLIENT");
                        }
                        _ => panic!("expected VLESS Stream"),
                    }
                };
                let cli = async {
                    let mut s = enc_out
                        .handshake_stream(Box::new(c_io), &target)
                        .await
                        .unwrap();
                    // Client reads server banner FIRST without any prior write/flush!
                    let mut banner = [0u8; 14];
                    s.read_exact(&mut banner).await.unwrap();
                    assert_eq!(&banner, b"SSH-2.0-Soga\r\n");
                    s.write_all(b"CLIENT").await.unwrap();
                    s.flush().await.unwrap();
                };
                tokio::join!(srv, cli);
            }
        }
    }

    #[tokio::test]
    async fn test_vless_expected_flow_enforcement_and_short_probe_fallback() {
        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();
        let fb_target = TargetAddr::new("127.0.0.1", 8080);

        // 1. Unknown node-level flow rejected ( `"unknown vless flow..."`).
        let bad_node_flow = VlessInbound::new(
            VlessInboundConfig::default(),
            &[vless_user(1, uuid_str)],
        )
        .with_flow("xtls-rprx-direct");
        let Err(bad_flow_err) = bad_node_flow else {
            panic!("unknown node flow must error");
        };
        assert_eq!(
            bad_flow_err.to_string(),
            "unknown vless flow xtls-rprx-direct"
        );

        // 2. Client sending unknown flow in protobuf Addons rejected.
        let open_inbound = VlessInbound::new(
            VlessInboundConfig::default(),
            &[vless_user(1, uuid_str)],
        );
        {
            let (mut cli, srv) = tokio::io::duplex(4096);
            let hdr = VlessRequestHeader {
                version: VLESS_VERSION,
                uuid: uuid_bytes,
                addons: VlessAddons {
                    flow: "xtls-rprx-splice".to_string(),
                    seed: Vec::new(),
                },
                command: VlessCommand::Tcp,
                target: Some(TargetAddr::new("example.com", 443)),
            };
            cli.write_all(&encode_vless_request_header(&hdr).unwrap())
                .await
                .unwrap();
            let Err(err) = open_inbound
                .handle_stream(
                    Box::new(srv),
                    ConnectionMeta::new("127.0.0.1:48001".parse().unwrap(), "tcp"),
                )
                .await
            else {
                panic!("unknown client flow must fail");
            };
            assert_eq!(err.to_string(), "unknown vless flow xtls-rprx-splice");
        }

        // 3. Node requiring `xtls-rprx-vision` (`..`):
        let vision_inbound = VlessInbound::new(
            VlessInboundConfig::default(),
            &[vless_user(1, uuid_str)],
        )
        .with_flow(VLESS_FLOW_VISION)
        .unwrap();

        // 3a. Client sending `flow = ""` on `CMD_TCP` -> `"vless flow none is not allowed"`!
        {
            let (mut cli, srv) = tokio::io::duplex(4096);
            let hdr = VlessRequestHeader {
                version: VLESS_VERSION,
                uuid: uuid_bytes,
                addons: VlessAddons::default(),
                command: VlessCommand::Tcp,
                target: Some(TargetAddr::new("example.com", 443)),
            };
            cli.write_all(&encode_vless_request_header(&hdr).unwrap())
                .await
                .unwrap();
            let Err(err) = vision_inbound
                .handle_stream(
                    Box::new(srv),
                    ConnectionMeta::new("127.0.0.1:48002".parse().unwrap(), "tcp"),
                )
                .await
            else {
                panic!("empty flow on TCP against vision node must fail");
            };
            assert_eq!(err.to_string(), "vless flow none is not allowed");
        }

        // 3b. Client sending `flow = "xtls-rprx-vision"` on `CMD_UDP` -> `"vless flow vision is not allowed"`!
        {
            let (mut cli, srv) = tokio::io::duplex(4096);
            let hdr = VlessRequestHeader {
                version: VLESS_VERSION,
                uuid: uuid_bytes,
                addons: VlessAddons {
                    flow: VLESS_FLOW_VISION.to_string(),
                    seed: Vec::new(),
                },
                command: VlessCommand::Udp,
                target: Some(TargetAddr::new("8.8.8.8", 53)),
            };
            cli.write_all(&encode_vless_request_header(&hdr).unwrap())
                .await
                .unwrap();
            let Err(err) = vision_inbound
                .handle_stream(
                    Box::new(srv),
                    ConnectionMeta::new("127.0.0.1:48003".parse().unwrap(), "tcp"),
                )
                .await
            else {
                panic!("vision flow on CMD_UDP must fail");
            };
            assert_eq!(err.to_string(), "vless flow vision is not allowed");
        }

        // 3c. Client sending `flow = ""` on `CMD_UDP` against vision node -> ALLOWED!
        {
            let (mut cli, srv) = tokio::io::duplex(4096);
            let hdr = VlessRequestHeader {
                version: VLESS_VERSION,
                uuid: uuid_bytes,
                addons: VlessAddons::default(),
                command: VlessCommand::Udp,
                target: Some(TargetAddr::new("8.8.8.8", 53)),
            };
            cli.write_all(&encode_vless_request_header(&hdr).unwrap())
                .await
                .unwrap();
            let outcome = vision_inbound
                .handle_stream(
                    Box::new(srv),
                    ConnectionMeta::new("127.0.0.1:48004".parse().unwrap(), "tcp"),
                )
                .await
                .unwrap();
            assert!(matches!(outcome, InboundOutcome::Datagram { .. }));
        }

        // 4. Node requiring `flow = ""` (`VlessFlow::None`): rejects `xtls-rprx-vision`!
        let none_inbound = VlessInbound::new(
            VlessInboundConfig::default(),
            &[vless_user(1, uuid_str)],
        )
        .with_flow("")
        .unwrap()
        .with_fallback(Some(fb_target.clone()));

        {
            let (mut cli, srv) = tokio::io::duplex(4096);
            let hdr = VlessRequestHeader {
                version: VLESS_VERSION,
                uuid: uuid_bytes,
                addons: VlessAddons {
                    flow: VLESS_FLOW_VISION.to_string(),
                    seed: Vec::new(),
                },
                command: VlessCommand::Tcp,
                target: Some(TargetAddr::new("example.com", 443)),
            };
            cli.write_all(&encode_vless_request_header(&hdr).unwrap())
                .await
                .unwrap();
            let Err(err) = none_inbound
                .handle_stream(
                    Box::new(srv),
                    ConnectionMeta::new("127.0.0.1:48005".parse().unwrap(), "tcp"),
                )
                .await
            else {
                panic!("vision flow against non-vision node must fail");
            };
            assert_eq!(err.to_string(), "vless flow vision is not allowed");
        }

        // 5. Fallback preservation for both `< 17`-byte version-0 short probes and HTTP probes!
        for probe in [&b"\x00\x01\x02short"[..], &b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"[..]] {
            let (mut cli, srv) = tokio::io::duplex(4096);
            cli.write_all(probe).await.unwrap();
            drop(cli);
            let outcome = none_inbound
                .handle_stream(
                    Box::new(srv),
                    ConnectionMeta::new("127.0.0.1:48006".parse().unwrap(), "tcp"),
                )
                .await
                .unwrap();
            match outcome {
                InboundOutcome::Fallback {
                    mut stream,
                    fallback_target,
                    meta,
                } => {
                    assert!(meta.is_fallback);
                    assert_eq!(fallback_target, fb_target);
                    let mut all = Vec::new();
                    stream.read_to_end(&mut all).await.unwrap();
                    assert_eq!(all, probe);
                }
                _ => panic!("expected Fallback outcome"),
            }
        }
    }

    #[tokio::test]
    async fn test_vless_encryption_plus_vision_tls13_direct_splice_bidirectional_128kib() {
        use std::io;
        use std::pin::Pin;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::task::{Context, Poll};
        use parking_lot::Mutex;
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        struct WireTapStream<S> {
            inner: S,
            written_bytes: Arc<AtomicUsize>,
            capture_active: Arc<AtomicBool>,
            captured_prefix: Arc<Mutex<Vec<u8>>>,
        }

        impl<S: AsyncRead + Unpin> AsyncRead for WireTapStream<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl<S: AsyncWrite + Unpin> AsyncWrite for WireTapStream<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                match Pin::new(&mut self.inner).poll_write(cx, buf) {
                    Poll::Ready(Ok(n)) => {
                        self.written_bytes.fetch_add(n, Ordering::SeqCst);
                        if self.capture_active.load(Ordering::SeqCst) {
                            let mut cap = self.captured_prefix.lock();
                            if cap.len() < 16 {
                                let take = (16 - cap.len()).min(n);
                                cap.extend_from_slice(&buf[..take]);
                            }
                        }
                        Poll::Ready(Ok(n))
                    }
                    other => other,
                }
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let seed = [0x6Bu8; 64];
        let kp = HybridKeyPair::from_seed_64(&seed);
        let seed_b64 = URL_SAFE_NO_PAD.encode(seed);
        let ek_b64 = URL_SAFE_NO_PAD.encode(kp.mlkem_public_key_bytes());
        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();

        for (xor_mode, srv_ttl, rtt_mode) in [
            ("native", "600s", "0rtt"),
            ("xorpub", "0s", "1rtt"),
            ("random", "600s", "0rtt"),
        ] {
            let dec_str =
                format!("mlkem768x25519plus.{xor_mode}.{srv_ttl}.100-111-222.75-0-0.{seed_b64}");
            let enc_str =
                format!("mlkem768x25519plus.{xor_mode}.{rtt_mode}.100-111-222.75-0-0.{ek_b64}");

            let inbound = Arc::new(
                VlessInbound::from_decryption_str(None, &dec_str, &[vless_user(199, uuid_str)])
                    .unwrap()
                    .with_flow(VLESS_FLOW_VISION)
                    .unwrap(),
            );
            let enc_cfg = VlessClientEncryptionConfig::parse(&enc_str)
                .unwrap()
                .unwrap();
            let outbound = Arc::new(
                VlessOutbound::new(VlessOutboundConfig {
                    server_addr: TargetAddr::new("127.0.0.1", 8443),
                    uuid: uuid_bytes,
                    flow: Some(VLESS_FLOW_VISION.to_string()),
                    encryption: Some(enc_cfg),
                })
                .unwrap(),
            );

            let attempts = if rtt_mode == "0rtt" { 2 } else { 1 };
            for attempt in 0..attempts {
                if rtt_mode == "0rtt" && attempt == 1 {
                    assert!(outbound.has_cached_0rtt_ticket());
                }

                let (c_raw, s_raw) = tokio::io::duplex(256 * 1024);
                let c2s_wire_bytes = Arc::new(AtomicUsize::new(0));
                let s2c_wire_bytes = Arc::new(AtomicUsize::new(0));
                let c2s_cap_on = Arc::new(AtomicBool::new(false));
                let s2c_cap_on = Arc::new(AtomicBool::new(false));
                let c2s_cap_buf = Arc::new(Mutex::new(Vec::new()));
                let s2c_cap_buf = Arc::new(Mutex::new(Vec::new()));

                let c_tap = WireTapStream {
                    inner: c_raw,
                    written_bytes: Arc::clone(&c2s_wire_bytes),
                    capture_active: Arc::clone(&c2s_cap_on),
                    captured_prefix: Arc::clone(&c2s_cap_buf),
                };
                let s_tap = WireTapStream {
                    inner: s_raw,
                    written_bytes: Arc::clone(&s2c_wire_bytes),
                    capture_active: Arc::clone(&s2c_cap_on),
                    captured_prefix: Arc::clone(&s2c_cap_buf),
                };

                let ch = build_synthetic_tls13_client_hello();
                let sh = build_synthetic_tls13_server_hello();
                let ccs = vec![0x14u8, 0x03, 0x03, 0x00, 0x01, 0x01];
                let mut srv_hs_flight = sh.clone();
                srv_hs_flight.extend_from_slice(&ccs);
                srv_hs_flight.extend_from_slice(&wrap_tls13_app_data(&vec![0xD1u8; 9_000]));

                let mut cli_fin_flight = ccs.clone();
                cli_fin_flight.extend_from_slice(&wrap_tls13_app_data(b"client-tls13-finished"));

                // Build 16 TLS 1.3 ApplicationData records (16 * (5 + 8192) = 131,152 bytes) in each direction!
                let mut direct_c2s = Vec::with_capacity(16 * (5 + 8192));
                let mut direct_s2c = Vec::with_capacity(16 * (5 + 8192));
                for idx in 0..16u8 {
                    let p_c: Vec<u8> = (0..8192)
                        .map(|i| ((i * 31 + usize::from(idx)) & 0xFF) as u8)
                        .collect();
                    let p_s: Vec<u8> = (0..8192)
                        .map(|i| ((i * 59 + usize::from(idx) + 7) & 0xFF) as u8)
                        .collect();
                    direct_c2s.extend_from_slice(&wrap_tls13_app_data(&p_c));
                    direct_s2c.extend_from_slice(&wrap_tls13_app_data(&p_s));
                }
                let expected_direct_len = direct_c2s.len();
                assert_eq!(expected_direct_len, 131_152);

                let target = TargetAddr::new("tls13.vlessenc.example", 443);
                let ch_srv = ch.clone();
                let sf_cli = srv_hs_flight.clone();
                let cf_srv = cli_fin_flight.clone();
                let c2s_expected = direct_c2s.clone();
                let s2c_expected = direct_s2c.clone();
                let s2c_wire_c = Arc::clone(&s2c_wire_bytes);
                let s2c_cap_on_c = Arc::clone(&s2c_cap_on);
                let c2s_wire_c = Arc::clone(&c2s_wire_bytes);
                let c2s_cap_on_c = Arc::clone(&c2s_cap_on);
                let inbound_srv = Arc::clone(&inbound);
                let outbound_cli = Arc::clone(&outbound);

                let srv_fut = async move {
                    let meta = ConnectionMeta::new(
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 19, 0, 1)), 45000 + attempt),
                        "tcp",
                    );
                    let InboundOutcome::Stream { mut stream, meta } = inbound_srv
                        .handle_stream(Box::new(s_tap), meta)
                        .await
                        .unwrap()
                    else {
                        panic!("expected VLESS Encryption + Vision Stream");
                    };
                    assert_eq!(meta.user_id, Some(199));

                    let mut got_ch = vec![0u8; ch_srv.len()];
                    stream.read_exact(&mut got_ch).await.unwrap();
                    assert_eq!(got_ch, ch_srv);

                    // Emits VISION_CMD_DIRECT (0x02) on server downlink -> switches VlessEncryptedStream to direct_write!
                    stream.write_all(&srv_hs_flight).await.unwrap();
                    stream.flush().await.unwrap();
                    let s2c_before = s2c_wire_c.load(Ordering::SeqCst);
                    s2c_cap_on_c.store(true, Ordering::SeqCst);

                    // Reads client VISION_CMD_DIRECT (0x02) -> switches VlessEncryptedStream to direct_read!
                    let mut got_cf = vec![0u8; cf_srv.len()];
                    stream.read_exact(&mut got_cf).await.unwrap();
                    assert_eq!(got_cf, cf_srv);

                    // Bidirectional 128+ KiB transfer in direct mode (also exercise split 3-byte TLS header write!)
                    let (mut sr, mut sw) = tokio::io::split(stream);
                    let mut got_direct_c2s = vec![0u8; c2s_expected.len()];
                    let (_, ()) = tokio::join!(
                        async { sr.read_exact(&mut got_direct_c2s).await.unwrap() },
                        async {
                            sw.write_all(&direct_s2c[..3]).await.unwrap();
                            sw.flush().await.unwrap();
                            sw.write_all(&direct_s2c[3..4099]).await.unwrap();
                            sw.write_all(&direct_s2c[4099..]).await.unwrap();
                            sw.flush().await.unwrap();
                        }
                    );
                    assert_eq!(got_direct_c2s, c2s_expected);
                    let s2c_after = s2c_wire_c.load(Ordering::SeqCst);
                    assert_eq!(
                        s2c_after - s2c_before,
                        expected_direct_len,
                        "downlink direct mode ({xor_mode}, attempt {attempt}) must emit zero AEAD framing/tag overhead"
                    );
                };

                let cli_fut = async move {
                    let mut stream = outbound_cli
                        .handshake_stream(Box::new(c_tap), &target)
                        .await
                        .unwrap();

                    stream.write_all(&ch).await.unwrap();
                    stream.flush().await.unwrap();

                    let mut got_sf = vec![0u8; sf_cli.len()];
                    stream.read_exact(&mut got_sf).await.unwrap();
                    assert_eq!(got_sf, sf_cli);

                    // Emits VISION_CMD_DIRECT (0x02) on client uplink -> switches VlessEncryptedStream to direct_write!
                    stream.write_all(&cli_fin_flight).await.unwrap();
                    stream.flush().await.unwrap();
                    let c2s_before = c2s_wire_c.load(Ordering::SeqCst);
                    c2s_cap_on_c.store(true, Ordering::SeqCst);

                    let (mut cr, mut cw) = tokio::io::split(stream);
                    let mut got_direct_s2c = vec![0u8; s2c_expected.len()];
                    let ((), _) = tokio::join!(
                        async {
                            cw.write_all(&direct_c2s[..2]).await.unwrap();
                            cw.write_all(&direct_c2s[2..8197]).await.unwrap();
                            cw.write_all(&direct_c2s[8197..]).await.unwrap();
                            cw.flush().await.unwrap();
                        },
                        async { cr.read_exact(&mut got_direct_s2c).await.unwrap() }
                    );
                    assert_eq!(got_direct_s2c, s2c_expected);
                    let c2s_after = c2s_wire_c.load(Ordering::SeqCst);
                    assert_eq!(
                        c2s_after - c2s_before,
                        expected_direct_len,
                        "uplink direct mode ({xor_mode}, attempt {attempt}) must emit zero AEAD framing/tag overhead"
                    );
                };

                tokio::join!(srv_fut, cli_fut);

                let c2s_sample = c2s_cap_buf.lock().clone();
                let s2c_sample = s2c_cap_buf.lock().clone();
                if xor_mode == "random" {
                    assert_ne!(
                        &c2s_sample[..3],
                        &[0x17, 0x03, 0x03],
                        "random xor_mode must mask 5B inner TLS record header on wire"
                    );
                    assert_ne!(
                        &s2c_sample[..3],
                        &[0x17, 0x03, 0x03],
                        "random xor_mode must mask downlink 5B inner TLS record header on wire"
                    );
                } else {
                    assert_eq!(&c2s_sample[..3], &[0x17, 0x03, 0x03]);
                    assert_eq!(&s2c_sample[..3], &[0x17, 0x03, 0x03]);
                }
            }
        }
    }

    #[tokio::test]
    async fn test_vless_udp_and_xudp_datagram_select_cancel_safety() {
        use crate::AsyncDatagram;

        // 1. `VlessUdpDatagram` 1-byte drip with repeated `tokio::select!` cancellation
        {
            let target = TargetAddr::new("1.1.1.1", 53);
            let (enc_client, mut enc_tap) = tokio::io::duplex(4096);
            let sender = VlessUdpDatagram::new_server(enc_client, target.clone());
            sender.send_to(b"first-vless-udp", &target).await.unwrap();
            sender
                .send_to(b"second-vless-udp-packet", &target)
                .await
                .unwrap();
            drop(sender);
            let mut raw_wire = Vec::new();
            enc_tap.read_to_end(&mut raw_wire).await.unwrap();

            let (mut drip_w, drip_r) = tokio::io::duplex(4096);
            let receiver = VlessUdpDatagram::new_client(drip_r, target.clone());

            let mut received = Vec::new();
            for &byte in &raw_wire {
                // Cancel `recv_from()` before feeding next byte whenever no full frame is buffered yet
                tokio::select! {
                    biased;
                    res = receiver.recv_from() => {
                        let (pkt, addr) = res.unwrap();
                        assert_eq!(addr, target);
                        received.push(pkt);
                    }
                    _ = tokio::task::yield_now() => {}
                }
                drip_w.write_all(&[byte]).await.unwrap();
            }
            while received.len() < 2 {
                let (pkt, addr) = receiver.recv_from().await.unwrap();
                assert_eq!(addr, target);
                received.push(pkt);
            }
            assert_eq!(&received[0][..], b"first-vless-udp");
            assert_eq!(&received[1][..], b"second-vless-udp-packet");
        }

        // 2. `VlessXudpDatagram` 1-byte drip with repeated `tokio::select!` cancellation across multi-target frames
        {
            let dst1 = TargetAddr::new("8.8.8.8", 53);
            let dst2 = TargetAddr::new("dns.quad9.net", 853);
            let (enc_io, mut enc_tap) = tokio::io::duplex(4096);
            let xudp_sender = VlessXudpDatagram::new(enc_io, None);
            xudp_sender.send_to(b"xudp-alpha", &dst1).await.unwrap();
            xudp_sender
                .send_to(b"xudp-bravo-payload", &dst2)
                .await
                .unwrap();
            drop(xudp_sender);
            let mut raw_wire = Vec::new();
            enc_tap.read_to_end(&mut raw_wire).await.unwrap();

            let (mut drip_w, drip_r) = tokio::io::duplex(4096);
            let xudp_receiver = VlessXudpDatagram::new(drip_r, None);
            let mut received = Vec::new();
            for &byte in &raw_wire {
                tokio::select! {
                    biased;
                    res = xudp_receiver.recv_from() => {
                        received.push(res.unwrap());
                    }
                    _ = tokio::task::yield_now() => {}
                }
                drip_w.write_all(&[byte]).await.unwrap();
            }
            while received.len() < 2 {
                received.push(xudp_receiver.recv_from().await.unwrap());
            }
            assert_eq!(received[0].1, dst1);
            assert_eq!(&received[0].0[..], b"xudp-alpha");
            assert_eq!(received[1].1, dst2);
            assert_eq!(&received[1].0[..], b"xudp-bravo-payload");
        }
    }

    #[tokio::test]
    async fn test_vless_outer_direct_tls_plus_vless_encryption_plus_vision_three_layer_isolation() {
        use std::sync::Arc;
        use rustls::pki_types::ServerName;
        use rustls::{ClientConnection, RootCertStore, ServerConnection};
        use crate::transport::tls::{
            DirectTlsStream, build_server_tls_config, ensure_rustls_crypto_provider,
            generate_self_signed_cert, ring_crypto_provider,
        };

        ensure_rustls_crypto_provider();
        let (certs, key) =
            generate_self_signed_cert(&["three-layer.soga.test".to_string()]).unwrap();
        let srv_tls_cfg =
            build_server_tls_config(certs.clone(), key, &["h2".to_string()]).unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(certs[0].clone()).unwrap();
        let mut cli_tls_cfg =
            rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        cli_tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let cli_tls_cfg = Arc::new(cli_tls_cfg);

        let seed = [0x5Du8; 64];
        let kp = HybridKeyPair::from_seed_64(&seed);
        let seed_b64 = URL_SAFE_NO_PAD.encode(seed);
        let ek_b64 = URL_SAFE_NO_PAD.encode(kp.mlkem_public_key_bytes());
        let uuid_str = "d342d11e-d424-4583-b36e-524ab1f0afa4";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();

        let dec_str = format!("mlkem768x25519plus.random.600s.100-111-222.75-0-0.{seed_b64}");
        let enc_str = format!("mlkem768x25519plus.random.0rtt.100-111-222.75-0-0.{ek_b64}");

        let inbound = Arc::new(
            VlessInbound::from_decryption_str(None, &dec_str, &[vless_user(301, uuid_str)])
                .unwrap()
                .with_flow(VLESS_FLOW_VISION)
                .unwrap(),
        );
        let enc_cfg = VlessClientEncryptionConfig::parse(&enc_str)
            .unwrap()
            .unwrap();
        let outbound = Arc::new(
            VlessOutbound::new(VlessOutboundConfig {
                server_addr: TargetAddr::new("three-layer.soga.test", 443),
                uuid: uuid_bytes,
                flow: Some(VLESS_FLOW_VISION.to_string()),
                encryption: Some(enc_cfg),
            })
            .unwrap(),
        );

        // Exercise both 1-RTT (attempt 0) and 0-RTT (attempt 1) across 3 layers:
        // DirectTlsStream -> VlessEncryptedStream -> VisionStream!
        for attempt in 0..2u16 {
            if attempt == 1 {
                assert!(outbound.has_cached_0rtt_ticket());
            }

            let (c_tcp, s_tcp) = tokio::io::duplex(256 * 1024);
            let s_conn = ServerConnection::new(Arc::clone(&srv_tls_cfg)).unwrap();
            let c_conn = ClientConnection::new(
                Arc::clone(&cli_tls_cfg),
                ServerName::try_from("three-layer.soga.test").unwrap(),
            )
            .unwrap();

            let mut srv_tls =
                DirectTlsStream::new_server(Box::new(s_tcp) as crate::BoxStream, s_conn);
            let mut cli_tls =
                DirectTlsStream::new_client(Box::new(c_tcp) as crate::BoxStream, c_conn);
            tokio::try_join!(srv_tls.complete_handshake(), cli_tls.complete_handshake()).unwrap();

            let srv_outer_ctrl = srv_tls.direct_control();
            let cli_outer_ctrl = cli_tls.direct_control();

            let inner_ch = build_synthetic_tls13_client_hello();
            let inner_sh = build_synthetic_tls13_server_hello();
            let inner_ccs = vec![0x14u8, 0x03, 0x03, 0x00, 0x01, 0x01];
            let mut srv_flight = inner_sh.clone();
            srv_flight.extend_from_slice(&inner_ccs);
            srv_flight.extend_from_slice(&wrap_tls13_app_data(&vec![0xC2u8; 9_000]));

            let mut cli_fin = inner_ccs.clone();
            cli_fin.extend_from_slice(&wrap_tls13_app_data(b"three-layer-client-finished"));

            let mut direct_c2s = Vec::with_capacity(8 * (5 + 8192));
            let mut direct_s2c = Vec::with_capacity(8 * (5 + 8192));
            for idx in 0..8u8 {
                let pc: Vec<u8> = (0..8192)
                    .map(|i| ((i * 23 + usize::from(idx)) & 0xFF) as u8)
                    .collect();
                let ps: Vec<u8> = (0..8192)
                    .map(|i| ((i * 41 + usize::from(idx) + 5) & 0xFF) as u8)
                    .collect();
                direct_c2s.extend_from_slice(&wrap_tls13_app_data(&pc));
                direct_s2c.extend_from_slice(&wrap_tls13_app_data(&ps));
            }

            let target = TargetAddr::new("inner.three-layer.example", 443);
            let ch_srv = inner_ch.clone();
            let sf_cli = srv_flight.clone();
            let cf_srv = cli_fin.clone();
            let c2s_exp = direct_c2s.clone();
            let s2c_exp = direct_s2c.clone();
            let in_c = Arc::clone(&inbound);
            let out_c = Arc::clone(&outbound);
            let srv_outer_check = Arc::clone(&srv_outer_ctrl);
            let cli_outer_check = Arc::clone(&cli_outer_ctrl);

            let srv_task = async move {
                let mut meta = ConnectionMeta::new(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 31, 0, 1)), 48000 + attempt),
                    "tcp",
                );
                meta.sni = srv_tls.server_name();
                meta.alpn = srv_tls.negotiated_alpn();
                meta.set_vision_direct(Arc::clone(&srv_outer_ctrl));

                let InboundOutcome::Stream { mut stream, meta } =
                    in_c.handle_stream(Box::new(srv_tls), meta).await.unwrap()
                else {
                    panic!("expected 3-layer VLESS Stream");
                };
                assert_eq!(meta.user_id, Some(301));
                assert!(meta.vision_direct_control.is_none());

                let mut got_ch = vec![0u8; ch_srv.len()];
                stream.read_exact(&mut got_ch).await.unwrap();
                assert_eq!(got_ch, ch_srv);

                stream.write_all(&srv_flight).await.unwrap();
                stream.flush().await.unwrap();

                let mut got_cf = vec![0u8; cf_srv.len()];
                stream.read_exact(&mut got_cf).await.unwrap();
                assert_eq!(got_cf, cf_srv);

                // Outer TLS controller MUST remain completely untouched (encrypted)!
                assert!(
                    !srv_outer_check.is_read_direct() && !srv_outer_check.is_write_direct(),
                    "outer server DirectTlsStream must stay encrypted when vless_encryption is enabled"
                );

                let (mut sr, mut sw) = tokio::io::split(stream);
                let mut got_c2s = vec![0u8; c2s_exp.len()];
                let (_, ()) = tokio::join!(
                    async { sr.read_exact(&mut got_c2s).await.unwrap() },
                    async {
                        sw.write_all(&direct_s2c).await.unwrap();
                        sw.flush().await.unwrap();
                    }
                );
                assert_eq!(got_c2s, c2s_exp);
                assert!(!srv_outer_check.is_read_direct() && !srv_outer_check.is_write_direct());
            };

            let cli_task = async move {
                let mut cli_stream = out_c
                    .handshake_stream_with_direct_control(
                        Box::new(cli_tls),
                        &target,
                        Some(Arc::clone(&cli_outer_ctrl)),
                    )
                    .await
                    .unwrap();

                cli_stream.write_all(&inner_ch).await.unwrap();
                cli_stream.flush().await.unwrap();

                let mut got_sf = vec![0u8; sf_cli.len()];
                cli_stream.read_exact(&mut got_sf).await.unwrap();
                assert_eq!(got_sf, sf_cli);

                cli_stream.write_all(&cli_fin).await.unwrap();
                cli_stream.flush().await.unwrap();

                // Outer TLS controller MUST remain completely untouched (encrypted)!
                assert!(
                    !cli_outer_check.is_read_direct() && !cli_outer_check.is_write_direct(),
                    "outer client DirectTlsStream must stay encrypted when vless_encryption is enabled"
                );

                let (mut cr, mut cw) = tokio::io::split(cli_stream);
                let mut got_s2c = vec![0u8; s2c_exp.len()];
                let ((), _) = tokio::join!(
                    async {
                        cw.write_all(&direct_c2s).await.unwrap();
                        cw.flush().await.unwrap();
                    },
                    async { cr.read_exact(&mut got_s2c).await.unwrap() }
                );
                assert_eq!(got_s2c, s2c_exp);
                assert!(!cli_outer_check.is_read_direct() && !cli_outer_check.is_write_direct());
            };

            tokio::join!(srv_task, cli_task);
        }
    }

    #[tokio::test]
    async fn test_vless_outbound_handshake_1rtt_timeout_protection() {
        use std::time::Duration;
        use crate::protocol::vless::outbound::DEFAULT_VLESS_HANDSHAKE_TIMEOUT;

        assert_eq!(DEFAULT_VLESS_HANDSHAKE_TIMEOUT, Duration::from_secs(15));

        let seed = [0x3Au8; 64];
        let kp = HybridKeyPair::from_seed_64(&seed);
        let ek_b64 = URL_SAFE_NO_PAD.encode(kp.mlkem_public_key_bytes());
        let enc_str = format!("mlkem768x25519plus.native.1rtt.100-111-222.0-0-0.{ek_b64}");
        let enc_cfg = VlessClientEncryptionConfig::parse(&enc_str)
            .unwrap()
            .unwrap();
        let outbound = VlessOutbound::new(VlessOutboundConfig {
            server_addr: TargetAddr::new("127.0.0.1", 8443),
            uuid: [0x11u8; 16],
            flow: None,
            encryption: Some(enc_cfg),
        })
        .unwrap();
        assert_eq!(outbound.handshake_timeout(), Duration::from_secs(15));

        let fast_outbound = outbound.with_handshake_timeout(Duration::from_millis(40));
        let target = TargetAddr::new("stalled.vless.example", 443);

        // Stalled server peer accepts client 1-RTT flight but never replies with `server_eph_ct`!
        {
            let (c_io, _stalled_srv) = tokio::io::duplex(32 * 1024);
            let err = match fast_outbound.handshake_stream(Box::new(c_io), &target).await {
                Ok(_) => panic!("stalled 1-RTT stream handshake must time out"),
                Err(e) => e,
            };
            assert!(
                err.to_string().contains("timed out"),
                "unexpected stream timeout error: {err}"
            );
        }
        {
            let (c_io, _stalled_srv) = tokio::io::duplex(32 * 1024);
            let err = match fast_outbound.handshake_datagram(Box::new(c_io), &target).await {
                Ok(_) => panic!("stalled 1-RTT datagram handshake must time out"),
                Err(e) => e,
            };
            assert!(
                err.to_string().contains("timed out"),
                "unexpected datagram timeout error: {err}"
            );
        }
        {
            let (c_io, _stalled_srv) = tokio::io::duplex(32 * 1024);
            let err = match fast_outbound.handshake_xudp_datagram(Box::new(c_io)).await {
                Ok(_) => panic!("stalled 1-RTT xudp handshake must time out"),
                Err(e) => e,
            };
            assert!(
                err.to_string().contains("timed out"),
                "unexpected xudp timeout error: {err}"
            );
        }
    }
}
