use anyhow::{Result, anyhow, bail};
use bytes::{BufMut, BytesMut};
use soga_crypto::kex::HYBRID_CIPHERTEXT_LEN;
use tokio::io::AsyncWriteExt;

use super::auth::verify_reality_hmac_ed25519_cert;
use super::fingerprint::{BrowserFingerprint, build_reality_client_hello};
use super::hello::parse_reality_server_hello;
use super::stream::RealityStream;
use super::tls13::{
    Tls13HandshakeSchedule, Tls13RecordCipher, build_finished_hs, tls13_transcript_hash,
    verify_server_certificate_verify_hs,
};
use super::{
    TLS_GROUP_X25519, TLS_GROUP_X25519_MLKEM768, parse_reality_key_base64, parse_short_id_hex,
};
use crate::buffer::SlidingReadBuf;
use crate::chain::OutboundTransportLayer;
use crate::{BoxFuture, BoxStream, ConnectionMeta, RealityConfig, TargetAddr};

/// Configuration for v3 [`RealityOutbound`].
#[derive(Clone, Debug)]
pub struct RealityOutboundConfig {
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub server_name: String,
    pub fingerprint: BrowserFingerprint,
    pub alpn: Vec<String>,
}

impl RealityOutboundConfig {
    pub fn from_reality_config(raw: &RealityConfig) -> Result<Self> {
        let public_key = parse_reality_key_base64(&raw.public_key)?;
        let short_id = match raw.short_ids.first() {
            Some(s) => parse_short_id_hex(s)?,
            None => [0u8; 8],
        };
        let server_name = raw
            .server_names
            .first()
            .cloned()
            .unwrap_or_else(|| raw.dest.split(':').next().unwrap_or("").to_string());
        let fingerprint = BrowserFingerprint::from_name(&raw.fingerprint);

        Ok(Self {
            public_key,
            short_id,
            server_name,
            fingerprint,
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
        })
    }
}

/// v3 Outbound REALITY uTLS client transport layer (, dispatch table).
///
/// Emits a browser-fingerprinted TLS 1.3 `ClientHello` (`X25519MLKEM7680x11EC` + `X255190x001D`),
/// verifies that the server responded with an authentic `HMAC-SHA512(AuthKey, TempEd25519Pub)` temporary
/// certificate (aborting immediately without leaking proxy bytes if the server fell back to a real target site!),
/// validates `CertificateVerify` & `Finished`, and returns a [`RealityStream`].
#[derive(Clone, Debug)]
pub struct RealityOutbound {
    config: RealityOutboundConfig,
}

impl RealityOutbound {
    pub fn new(config: RealityOutboundConfig) -> Self {
        Self { config }
    }

    /// Performs the outbound REALITY uTLS handshake and returns the concrete [`RealityStream`]
    /// so callers (such as outbound VLESS Vision) can obtain `direct_control()`.
    pub async fn connect_reality(
        &self,
        mut stream: BoxStream,
        target: &TargetAddr,
    ) -> Result<RealityStream<BoxStream>> {
        let sni = if !self.config.server_name.is_empty() {
            self.config.server_name.as_str()
        } else {
            target.host.as_domain().unwrap_or("localhost")
        };

        let built = build_reality_client_hello(
            self.config.fingerprint,
            &self.config.public_key,
            self.config.short_id,
            sni,
            &self.config.alpn,
        )?;

        stream.write_all(&built.record_bytes).await?;
        stream.flush().await?;

        let mut rbuf = SlidingReadBuf::with_capacity(4096);

        // 1. Read ServerHello (0x16 0x03 0x03)
        let sh_rec_hdr = rbuf.fill_exact(&mut stream, 5).await?;
        if sh_rec_hdr[0] != 0x16 || sh_rec_hdr[1] != 0x03 {
            bail!("tls handshake rejected: invalid ServerHello record header");
        }
        let sh_rec_len = u16::from_be_bytes([sh_rec_hdr[3], sh_rec_hdr[4]]) as usize;
        let sh_full = rbuf.fill_exact(&mut stream, 5 + sh_rec_len).await?;
        let parsed_sh = parse_reality_server_hello(&sh_full[5..5 + sh_rec_len])?;
        rbuf.consume(5 + sh_rec_len);

        // 2. Compute TLS 1.3 shared secret (`0x11EC` X25519MLKEM768 64B or `0x001D` X25519 32B)
        let shared_secret: Vec<u8> = match parsed_sh.selected_group {
            TLS_GROUP_X25519_MLKEM768 => {
                let hyb = built.hybrid_ephemeral.as_ref().ok_or_else(|| {
                    anyhow!("server selected X25519MLKEM768 without client hybrid keyshare")
                })?;
                if parsed_sh.server_keyshare.len() != HYBRID_CIPHERTEXT_LEN {
                    bail!(
                        "invalid X25519MLKEM768 ServerHello keyshare length {}",
                        parsed_sh.server_keyshare.len()
                    );
                }
                hyb.decapsulate_slice(&parsed_sh.server_keyshare)?.to_vec()
            }
            TLS_GROUP_X25519 => {
                let peer_pk: [u8; 32] = parsed_sh
                    .server_keyshare
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("invalid X25519 ServerHello keyshare length"))?;
                built.x25519_ephemeral.diffie_hellman(&peer_pk)?.to_vec()
            }
            other => bail!("unsupported ServerHello key_share group 0x{other:04x}"),
        };

        let mut transcript =
            Vec::with_capacity(built.handshake_msg.len() + parsed_sh.handshake_msg.len() + 512);
        transcript.extend_from_slice(&built.handshake_msg);
        transcript.extend_from_slice(&parsed_sh.handshake_msg);

        let schedule =
            Tls13HandshakeSchedule::new(parsed_sh.cipher_suite, &shared_secret, &transcript)?;
        let mut srv_hs_cipher = Tls13RecordCipher::from_traffic_secret(
            parsed_sh.cipher_suite,
            &schedule.server_hs_traffic,
        )?;
        let mut cli_hs_cipher = Tls13RecordCipher::from_traffic_secret(
            parsed_sh.cipher_suite,
            &schedule.client_hs_traffic,
        )?;

        // 3. Decrypt & process Server Encrypted Handshake Flight (`EncryptedExtensions`, `Certificate`, `CertificateVerify`, `Finished`)
        let mut handshake_buf = BytesMut::with_capacity(1024);
        let mut verified_temp_ed25519_pub: Option<[u8; 32]> = None;
        let mut cert_verified = false;
        let mut server_finished_ok = false;

        while !server_finished_ok {
            let hdr_slice = rbuf.fill_exact(&mut stream, 5).await?;
            let rec_hdr: [u8; 5] = hdr_slice.try_into().unwrap();
            let rlen = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
            rbuf.fill_exact(&mut stream, 5 + rlen).await?;

            if rec_hdr[0] == 0x14 {
                rbuf.consume(5 + rlen);
                continue;
            }
            if rec_hdr[0] != 0x17 {
                bail!(
                    "tls handshake rejected: expected encrypted TLS 1.3 handshake record, got 0x{:02x}",
                    rec_hdr[0]
                );
            }

            let (inner_type, plain_len) = {
                let ct = &mut rbuf.as_mut_slice()[5..5 + rlen];
                srv_hs_cipher.decrypt_record_in_place(&rec_hdr, ct)?
            };
            if inner_type == 0x15 {
                rbuf.consume(5 + rlen);
                bail!("tls handshake rejected: server sent TLS alert");
            }
            if inner_type != 0x16 {
                rbuf.consume(5 + rlen);
                bail!("unexpected TLS 1.3 inner record type 0x{inner_type:02x} during handshake");
            }
            handshake_buf.extend_from_slice(&rbuf.as_slice()[5..5 + plain_len]);
            rbuf.consume(5 + rlen);

            // Parse one or more TLS 1.3 Handshake messages inside `handshake_buf`
            while handshake_buf.len() >= 4 {
                let msg_type = handshake_buf[0];
                let msg_len = ((handshake_buf[1] as usize) << 16)
                    | ((handshake_buf[2] as usize) << 8)
                    | (handshake_buf[3] as usize);
                if handshake_buf.len() < 4 + msg_len {
                    break;
                }
                let msg_bytes = handshake_buf.split_to(4 + msg_len);
                let body = &msg_bytes[4..];

                match msg_type {
                    // EncryptedExtensions (0x08)
                    0x08 => {
                        transcript.extend_from_slice(&msg_bytes);
                    }
                    // Certificate (0x0B): verify temporary Ed25519 HMAC-SHA512 signature!
                    0x0B => {
                        let leaf_der = extract_first_tls13_cert_der(body)?;
                        let ed_pub =
                            verify_reality_hmac_ed25519_cert(&built.auth_key, leaf_der)?;
                        verified_temp_ed25519_pub = Some(ed_pub);
                        transcript.extend_from_slice(&msg_bytes);
                    }
                    // CertificateVerify (0x0F): verify Ed25519 signature over transcript up through Certificate!
                    0x0F => {
                        let ed_pub = verified_temp_ed25519_pub.ok_or_else(|| {
                            anyhow!("tls handshake is not verified: CertificateVerify arrived before Certificate")
                        })?;
                        let thash = tls13_transcript_hash(parsed_sh.cipher_suite, &transcript)?;
                        verify_server_certificate_verify_hs(body, &ed_pub, &thash)?;
                        cert_verified = true;
                        transcript.extend_from_slice(&msg_bytes);
                    }
                    // Finished (0x14)
                    0x14 => {
                        if !cert_verified {
                            bail!("tls handshake is not verified: missing server CertificateVerify");
                        }
                        let pre_fin_hash =
                            tls13_transcript_hash(parsed_sh.cipher_suite, &transcript)?;
                        let expected_fin =
                            Tls13HandshakeSchedule::compute_finished_verify_data_for_suite(
                                parsed_sh.cipher_suite,
                                &schedule.server_hs_traffic,
                                &pre_fin_hash,
                            )?;
                        if body.len() != expected_fin.len() {
                            bail!("invalid TLS 1.3 Server Finished length");
                        }
                        let mut diff = 0u8;
                        for i in 0..expected_fin.len() {
                            diff |= body[i] ^ expected_fin[i];
                        }
                        if diff != 0 {
                            bail!("TLS 1.3 Server Finished verify_data mismatch");
                        }
                        transcript.extend_from_slice(&msg_bytes);
                        server_finished_ok = true;
                    }
                    _ => {
                        transcript.extend_from_slice(&msg_bytes);
                    }
                }
            }
        }

        // 4. Send Client ChangeCipherSpec + Encrypted Client Finished
        let through_srv_fin_hash = tls13_transcript_hash(parsed_sh.cipher_suite, &transcript)?;
        let cli_fin_verify = Tls13HandshakeSchedule::compute_finished_verify_data_for_suite(
            parsed_sh.cipher_suite,
            &schedule.client_hs_traffic,
            &through_srv_fin_hash,
        )?;
        let cli_fin_hs = build_finished_hs(&cli_fin_verify);

        let mut cli_flight = BytesMut::with_capacity(96);
        cli_flight.put_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        cli_hs_cipher.encrypt_record(0x16, &cli_fin_hs, 0, &mut cli_flight)?;

        stream.write_all(&cli_flight).await?;
        stream.flush().await?;

        let (cli_app_cipher, srv_app_cipher) =
            schedule.derive_application_ciphers(&through_srv_fin_hash)?;
        let trailing = rbuf.take_remaining();

        Ok(RealityStream::new(
            stream,
            srv_app_cipher,
            cli_app_cipher,
            trailing,
        ))
    }
}

impl OutboundTransportLayer for RealityOutbound {
    fn name(&self) -> &'static str {
        "reality"
    }

    fn wrap_stream<'a>(
        &'a self,
        stream: BoxStream,
        target: &'a TargetAddr,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<'a, Result<BoxStream>> {
        Box::pin(async move {
            let reality_stream = self.connect_reality(stream, target).await?;
            Ok(Box::new(reality_stream) as BoxStream)
        })
    }

    fn wrap_stream_with_vision<'a>(
        &'a self,
        stream: BoxStream,
        target: &'a TargetAddr,
        _meta: &'a ConnectionMeta,
    ) -> BoxFuture<
        'a,
        Result<(
            BoxStream,
            Option< std::sync::Arc<crate::transport::tls::VisionDirectControl> >,
        )>,
    > {
        Box::pin(async move {
            let reality_stream = self.connect_reality(stream, target).await?;
            let ctrl = reality_stream.direct_control();
            Ok((Box::new(reality_stream) as BoxStream, Some(ctrl)))
        })
    }
}

fn extract_first_tls13_cert_der(cert_msg_body: &[u8]) -> Result<&[u8]> {
    if cert_msg_body.len() < 8 {
        bail!("truncated TLS 1.3 Certificate message");
    }
    let ctx_len = cert_msg_body[0] as usize;
    let mut c = 1 + ctx_len;
    if cert_msg_body.len() < c + 6 {
        bail!("truncated TLS 1.3 Certificate list");
    }
    let _list_len = ((cert_msg_body[c] as usize) << 16)
        | ((cert_msg_body[c + 1] as usize) << 8)
        | (cert_msg_body[c + 2] as usize);
    c += 3;
    let cert_len = ((cert_msg_body[c] as usize) << 16)
        | ((cert_msg_body[c + 1] as usize) << 8)
        | (cert_msg_body[c + 2] as usize);
    c += 3;
    if cert_len == 0 || cert_msg_body.len() < c + cert_len {
        bail!("empty or truncated leaf certificate in TLS 1.3 Certificate message");
    }
    Ok(&cert_msg_body[c..c + cert_len])
}

#[cfg(test)]
mod tests {
    use soga_crypto::kex::X25519KeyPair;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::transport::reality::inbound::{
        RealityAcceptOutcome, RealityInbound, RealityInboundConfig,
    };

    #[tokio::test]
    async fn test_reality_pq_mlkem768_authenticated_roundtrip_and_live_mirror_fallback() {
        // Spin up a local dummy "real target website" TCP server to verify live mirror passthrough!
        let mirror_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirror_addr = mirror_listener.local_addr().unwrap();

        let mirror_server = tokio::spawn(async move {
            let (mut sock, _) = mirror_listener.accept().await.unwrap();
            let mut got = [0u8; 22];
            sock.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"GET / HTTP/1.1\r\n\r\nprob");
            sock.write_all(b"HTTP/1.1 200 OK (REAL MICROSOFT MIRROR)").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let server_kp = X25519KeyPair::generate();
        let short_id = parse_short_id_hex("0123456789abcdef").unwrap();

        let inbound = RealityInbound::new(RealityInboundConfig {
            dest: TargetAddr::from(mirror_addr),
            server_names: vec!["www.microsoft.com".to_string()],
            private_key: *server_kp.secret_bytes(),
            short_ids: vec![short_id],
            max_time_diff_secs: 120,
        });

        // 1. Authenticated Chrome 140 Post-Quantum (`X25519MLKEM768` 0x11EC) REALITY handshake + Vision stream!
        {
            let outbound = RealityOutbound::new(RealityOutboundConfig {
                public_key: server_kp.public_bytes(),
                short_id,
                server_name: "www.microsoft.com".to_string(),
                fingerprint: BrowserFingerprint::Chrome,
                alpn: vec!["h2".to_string()],
            });

            let (c_raw, s_raw) = tokio::io::duplex(64 * 1024);
            let target = TargetAddr::new("www.microsoft.com", 443);
            let meta_c = ConnectionMeta::new("198.51.100.8:55555".parse().unwrap(), "tcp");
            let meta_s = meta_c.clone();

            let (cli_res, srv_res) = tokio::join!(
                outbound.wrap_stream_with_vision(Box::new(c_raw), &target, &meta_c),
                inbound.accept(Box::new(s_raw), meta_s),
            );

            let (mut cli_stream, cli_ctrl_opt) = cli_res.unwrap();
            let cli_ctrl =
                cli_ctrl_opt.expect("REALITY wrap_stream_with_vision must return VisionDirectControl");
            let RealityAcceptOutcome::Authenticated {
                stream: mut srv_stream,
                meta: authed_meta,
            } = srv_res.unwrap()
            else {
                panic!("expected authenticated REALITY outcome");
            };
            assert_eq!(authed_meta.sni.as_deref(), Some("www.microsoft.com"));
            assert_eq!(authed_meta.alpn.as_deref(), Some("h2"));
            assert!(authed_meta.supports_vision_direct);
            let srv_ctrl = authed_meta
                .vision_direct_control
                .expect("REALITY inbound must populate VisionDirectControl");

            cli_stream.write_all(b"vless-over-reality-pq").await.unwrap();
            cli_stream.flush().await.unwrap();

            let mut rbuf = [0u8; 21];
            srv_stream.read_exact(&mut rbuf).await.unwrap();
            assert_eq!(&rbuf, b"vless-over-reality-pq");

            srv_stream.write_all(b"reality-server-ack").await.unwrap();
            srv_stream.flush().await.unwrap();

            let mut cbuf = [0u8; 18];
            cli_stream.read_exact(&mut cbuf).await.unwrap();
            assert_eq!(&cbuf, b"reality-server-ack");

            // Verify Vision Direct raw splice transition on REALITY!
            cli_ctrl.enable_both_direct();
            srv_ctrl.enable_both_direct();
            cli_stream
                .write_all(b"\x17\x03\x03\x00\x07rawreal")
                .await
                .unwrap();
            let mut raw_got = [0u8; 12];
            srv_stream.read_exact(&mut raw_got).await.unwrap();
            assert_eq!(&raw_got, b"\x17\x03\x03\x00\x07rawreal");
        }

        // 2. Unauthenticated active probe -> transparently mirrored byte-for-byte to live `dest`!
        {
            let (mut probe_cli, probe_srv) = tokio::io::duplex(16 * 1024);
            let meta_p = ConnectionMeta::new("203.0.113.99:43210".parse().unwrap(), "tcp");

            let accept_fut = tokio::spawn(async move {
                inbound.accept(Box::new(probe_srv), meta_p).await.unwrap()
            });

            probe_cli
                .write_all(b"GET / HTTP/1.1\r\n\r\nprob")
                .await
                .unwrap();
            let mut mirror_resp = Vec::new();
            probe_cli.read_to_end(&mut mirror_resp).await.unwrap();
            assert_eq!(mirror_resp, b"HTTP/1.1 200 OK (REAL MICROSOFT MIRROR)");
            probe_cli.shutdown().await.unwrap();

            let outcome = accept_fut.await.unwrap();
            assert!(matches!(outcome, RealityAcceptOutcome::MirroredToDest));
        }

        mirror_server.await.unwrap();
    }

    #[tokio::test]
    async fn test_reality_outbound_tls_aes_256_gcm_sha384_0x1302_roundtrip() {
        use rand::RngCore;
        use crate::transport::reality::auth::generate_reality_hmac_ed25519_cert;
        use crate::transport::reality::hello::parse_reality_client_hello;
        use crate::transport::reality::inbound::target::verify_five_fold_reality_auth;
        use crate::transport::reality::tls13::{
            TLS13_AES_256_GCM_SHA384, build_certificate_hs, build_encrypted_extensions_hs,
            build_server_certificate_verify_hs, build_tls13_server_hello_hs,
        };

        let server_kp = X25519KeyPair::generate();
        let short_id = parse_short_id_hex("deadbeefcafebabe").unwrap();
        let cfg = RealityInboundConfig {
            dest: TargetAddr::new("127.0.0.1", 443),
            server_names: vec!["sha384.reality.example".to_string()],
            private_key: *server_kp.secret_bytes(),
            short_ids: vec![short_id],
            max_time_diff_secs: 120,
        };

        let outbound = RealityOutbound::new(RealityOutboundConfig {
            public_key: server_kp.public_bytes(),
            short_id,
            server_name: "sha384.reality.example".to_string(),
            fingerprint: BrowserFingerprint::Safari,
            alpn: vec!["h2".to_string()],
        });

        let (c_raw, mut s_raw) = tokio::io::duplex(64 * 1024);

        // Mock server that specifically negotiates `0x1302` (`TLS_AES_256_GCM_SHA384`)!
        let srv_task = tokio::spawn(async move {
            let replay = soga_crypto::TimedExactReplayFilter::new(120);
            let mut rbuf = SlidingReadBuf::with_capacity(4096);
            let hdr = rbuf.fill_exact(&mut s_raw, 5).await.unwrap();
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            let full = rbuf.fill_exact(&mut s_raw, 5 + rlen).await.unwrap();
            let ch = parse_reality_client_hello(&full[..5 + rlen]).unwrap();
            assert!(ch.cipher_suites.contains(&TLS13_AES_256_GCM_SHA384));
            let (auth_key, sni) = verify_five_fold_reality_auth(&ch, &cfg, &replay).unwrap();
            rbuf.consume(5 + rlen);

            let srv_eph = X25519KeyPair::generate();
            let ss = srv_eph.diffie_hellman(&ch.x25519_keyshare.unwrap()).unwrap();
            let mut srv_rand = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut srv_rand);
            let sh_hs = build_tls13_server_hello_hs(
                &srv_rand,
                ch.session_id.as_ref().unwrap(),
                TLS13_AES_256_GCM_SHA384,
                TLS_GROUP_X25519,
                &srv_eph.public_bytes(),
            );

            let mut transcript = Vec::new();
            transcript.extend_from_slice(&ch.handshake_msg);
            transcript.extend_from_slice(&sh_hs);

            let schedule =
                Tls13HandshakeSchedule::new(TLS13_AES_256_GCM_SHA384, &ss, &transcript).unwrap();
            let mut srv_hs = Tls13RecordCipher::from_traffic_secret(
                TLS13_AES_256_GCM_SHA384,
                &schedule.server_hs_traffic,
            )
            .unwrap();
            let mut cli_hs = Tls13RecordCipher::from_traffic_secret(
                TLS13_AES_256_GCM_SHA384,
                &schedule.client_hs_traffic,
            )
            .unwrap();

            let ee = build_encrypted_extensions_hs(Some("h2"));
            transcript.extend_from_slice(&ee);
            let (ed_seed, cert_der) = generate_reality_hmac_ed25519_cert(&auth_key, &sni);
            let cert = build_certificate_hs(&cert_der);
            transcript.extend_from_slice(&cert);
            let cert_th = tls13_transcript_hash(TLS13_AES_256_GCM_SHA384, &transcript).unwrap();
            let cv = build_server_certificate_verify_hs(&ed_seed, &cert_th);
            transcript.extend_from_slice(&cv);
            let pre_fin_th = tls13_transcript_hash(TLS13_AES_256_GCM_SHA384, &transcript).unwrap();
            let fin_vd = Tls13HandshakeSchedule::compute_finished_verify_data_for_suite(
                TLS13_AES_256_GCM_SHA384,
                &schedule.server_hs_traffic,
                &pre_fin_th,
            )
            .unwrap();
            assert_eq!(fin_vd.len(), 48);
            let fin = build_finished_hs(&fin_vd);
            transcript.extend_from_slice(&fin);
            let through_fin_th =
                tls13_transcript_hash(TLS13_AES_256_GCM_SHA384, &transcript).unwrap();

            let mut flight = BytesMut::new();
            flight.put_u8(0x16);
            flight.put_u16(0x0303);
            flight.put_u16(sh_hs.len() as u16);
            flight.put_slice(&sh_hs);
            flight.put_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
            srv_hs.encrypt_record(0x16, &ee, 0, &mut flight).unwrap();
            srv_hs.encrypt_record(0x16, &cert, 0, &mut flight).unwrap();
            srv_hs.encrypt_record(0x16, &cv, 0, &mut flight).unwrap();
            srv_hs.encrypt_record(0x16, &fin, 0, &mut flight).unwrap();
            s_raw.write_all(&flight).await.unwrap();
            s_raw.flush().await.unwrap();

            // Read client CCS + 48-byte SHA-384 Finished
            loop {
                let rh: [u8; 5] = rbuf.fill_exact(&mut s_raw, 5).await.unwrap().try_into().unwrap();
                let rl = u16::from_be_bytes([rh[3], rh[4]]) as usize;
                rbuf.fill_exact(&mut s_raw, 5 + rl).await.unwrap();
                if rh[0] == 0x14 {
                    rbuf.consume(5 + rl);
                    continue;
                }
                let mut ct = rbuf.as_slice()[5..5 + rl].to_vec();
                rbuf.consume(5 + rl);
                let (it, pt) = cli_hs.decrypt_record(&rh, &mut ct).unwrap();
                assert_eq!(it, 0x16);
                assert_eq!(pt.len(), 52); // 4B header + 48B SHA-384 verify_data
                break;
            }

            let (c_app, s_app) = schedule.derive_application_ciphers(&through_fin_th).unwrap();
            let mut srv_stream = RealityStream::new(Box::new(s_raw), c_app, s_app, rbuf.take_remaining());
            let mut msg = [0u8; 16];
            srv_stream.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"aes256-sha384-ok");
            srv_stream.write_all(b"sha384-reply-ack").await.unwrap();
            srv_stream.flush().await.unwrap();
        });

        let target = TargetAddr::new("sha384.reality.example", 443);
        let mut cli = outbound.connect_reality(Box::new(c_raw), &target).await.unwrap();
        cli.write_all(b"aes256-sha384-ok").await.unwrap();
        cli.flush().await.unwrap();
        let mut reply = [0u8; 16];
        cli.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"sha384-reply-ack");
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_reality_inbound_accepts_fragmented_client_hello_and_detaches_mirror_beyond_handshake_timeout() {
        use std::sync::Arc;
        use std::time::Duration;
        use crate::chain::InboundChain;
        use crate::{BoxFuture, InboundOutcome, InboundProtocolHandler, ProxyUser};

        let mirror_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirror_addr = mirror_listener.local_addr().unwrap();

        let server_kp = X25519KeyPair::generate();
        let short_id = parse_short_id_hex("11223344").unwrap();
        let inbound = RealityInbound::new(RealityInboundConfig {
            dest: TargetAddr::from(mirror_addr),
            server_names: vec!["frag.example.com".to_string()],
            private_key: *server_kp.secret_bytes(),
            short_ids: vec![short_id],
            max_time_diff_secs: 120,
        });

        // 1. Authenticated ClientHello fragmented across 4 `0x16` TLS records (including 2-byte first record splitting the 4B handshake header!)
        let built = build_reality_client_hello(
            BrowserFingerprint::Safari,
            &server_kp.public_bytes(),
            short_id,
            "frag.example.com",
            &["h2".to_string()],
        )
        .unwrap();

        let hs = &built.handshake_msg;
        let cuts = [0usize, 2, 19, 85, hs.len()];
        let mut fragmented_wire = BytesMut::new();
        for w in cuts.windows(2) {
            let part = &hs[w[0]..w[1]];
            fragmented_wire.put_u8(0x16);
            fragmented_wire.put_u16(0x0301);
            fragmented_wire.put_u16(part.len() as u16);
            fragmented_wire.put_slice(part);
        }

        let (mut frag_cli, frag_srv) = tokio::io::duplex(32 * 1024);
        let in_frag = inbound.clone();
        let srv_auth_task = tokio::spawn(async move {
            let meta = ConnectionMeta::new("198.51.100.12:40000".parse().unwrap(), "tcp");
            in_frag.accept(Box::new(frag_srv), meta).await.unwrap()
        });

        frag_cli.write_all(&fragmented_wire).await.unwrap();
        frag_cli.flush().await.unwrap();

        // Read ServerHello (0x16) proving fragmented ClientHello authenticated as REALITY (not mirrored)!
        let mut sh_hdr = [0u8; 5];
        frag_cli.read_exact(&mut sh_hdr).await.unwrap();
        assert_eq!(sh_hdr[0], 0x16);
        let sh_len = u16::from_be_bytes([sh_hdr[3], sh_hdr[4]]) as usize;
        let mut sh_body = vec![0u8; sh_len];
        frag_cli.read_exact(&mut sh_body).await.unwrap();
        let parsed_sh = parse_reality_server_hello(&sh_body).unwrap();
        let peer_pk: [u8; 32] = parsed_sh.server_keyshare.as_slice().try_into().unwrap();
        let ss = built.x25519_ephemeral.diffie_hellman(&peer_pk).unwrap();
        let mut tr = Vec::new();
        tr.extend_from_slice(&built.handshake_msg);
        tr.extend_from_slice(&parsed_sh.handshake_msg);
        let sched = Tls13HandshakeSchedule::new(parsed_sh.cipher_suite, &ss, &tr).unwrap();
        let mut s_hs_c = Tls13RecordCipher::from_traffic_secret(
            parsed_sh.cipher_suite,
            &sched.server_hs_traffic,
        )
        .unwrap();
        let mut c_hs_c = Tls13RecordCipher::from_traffic_secret(
            parsed_sh.cipher_suite,
            &sched.client_hs_traffic,
        )
        .unwrap();

        // Drain server encrypted flight up to Finished
        let mut hs_acc = BytesMut::new();
        let mut fin_done = false;
        while !fin_done {
            let mut rh = [0u8; 5];
            frag_cli.read_exact(&mut rh).await.unwrap();
            let rl = u16::from_be_bytes([rh[3], rh[4]]) as usize;
            let mut rb = vec![0u8; rl];
            frag_cli.read_exact(&mut rb).await.unwrap();
            if rh[0] == 0x14 {
                continue;
            }
            let (_, pt) = s_hs_c.decrypt_record(&rh, &mut rb).unwrap();
            hs_acc.extend_from_slice(&pt);
            while hs_acc.len() >= 4 {
                let mt = hs_acc[0];
                let ml = ((hs_acc[1] as usize) << 16) | ((hs_acc[2] as usize) << 8) | (hs_acc[3] as usize);
                if hs_acc.len() < 4 + ml {
                    break;
                }
                let m = hs_acc.split_to(4 + ml);
                tr.extend_from_slice(&m);
                if mt == 0x14 {
                    fin_done = true;
                }
            }
        }
        let th_fin = tls13_transcript_hash(parsed_sh.cipher_suite, &tr).unwrap();
        let c_vd = Tls13HandshakeSchedule::compute_finished_verify_data_for_suite(
            parsed_sh.cipher_suite,
            &sched.client_hs_traffic,
            &th_fin,
        )
        .unwrap();
        let mut c_fl = BytesMut::new();
        c_hs_c
            .encrypt_record(0x16, &build_finished_hs(&c_vd), 0, &mut c_fl)
            .unwrap();
        frag_cli.write_all(&c_fl).await.unwrap();

        let outcome = srv_auth_task.await.unwrap();
        assert!(matches!(outcome, RealityAcceptOutcome::Authenticated { .. }));

        // 2. Unauthenticated fallback under InboundChain with 80ms handshake_timeout:
        // InboundChain::accept MUST return `Ok(InboundOutcome::Drained)` immediately and the detached
        // mirror task MUST survive well beyond 80ms (e.g. 200ms)!
        struct DummyProto;
        impl InboundProtocolHandler for DummyProto {
            fn protocol_name(&self) -> &'static str {
                "dummy"
            }
            fn handle_stream<'a>(
                &'a self,
                _s: BoxStream,
                _m: ConnectionMeta,
            ) -> BoxFuture<'a, Result<InboundOutcome>> {
                Box::pin(async { unreachable!("unauthenticated probe must not reach protocol") })
            }
            fn update_users(&self, _: &[ProxyUser]) {}
        }

        let mirror_srv = tokio::spawn(async move {
            let (mut sock, _) = mirror_listener.accept().await.unwrap();
            let mut req = [0u8; 10];
            sock.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"PROBE-HEAD");
            // Hold connection open for 200ms (> 2x InboundChain's 80ms handshake_timeout!)
            tokio::time::sleep(Duration::from_millis(200)).await;
            sock.write_all(b"STILL-ALIVE-AFTER-TIMEOUT").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let chain = InboundChain::new(vec![Arc::new(inbound)], Arc::new(DummyProto))
            .with_handshake_timeout(Duration::from_millis(80));
        let (mut p_cli, p_srv) = tokio::io::duplex(4096);
        p_cli.write_all(b"PROBE-HEAD").await.unwrap();

        let chain_outcome = chain
            .accept(
                Box::new(p_srv),
                ConnectionMeta::new("203.0.113.5:55000".parse().unwrap(), "tcp"),
            )
            .await
            .expect("detached REALITY mirror must return Ok(InboundOutcome::Drained), not timeout");
        assert!(matches!(chain_outcome, InboundOutcome::Drained));

        let mut survived = Vec::new();
        p_cli.read_to_end(&mut survived).await.unwrap();
        assert_eq!(survived, b"STILL-ALIVE-AFTER-TIMEOUT");
        mirror_srv.await.unwrap();
    }
}
