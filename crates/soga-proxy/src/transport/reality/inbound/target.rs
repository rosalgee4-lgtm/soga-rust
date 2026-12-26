use std::fmt;
use std::time::Duration;

use anyhow::{Result, bail};
use bytes::{BufMut, BytesMut};
use rand::RngCore;
use soga_crypto::TimedExactReplayFilter;
use soga_crypto::kex::{MlKem768X25519, X25519KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::RealityInboundConfig;
use crate::buffer::SlidingReadBuf;
use crate::outbound::Dialer;
use crate::transport::reality::auth::{
    decrypt_reality_session_id, derive_reality_auth_key, generate_reality_hmac_ed25519_cert,
};
use crate::transport::reality::hello::{
    ParsedRealityClientHello, parse_reality_client_hello_handshake,
};
use crate::transport::reality::stream::RealityStream;
use crate::transport::reality::tls13::{
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
    Tls13HandshakeSchedule, Tls13RecordCipher, build_certificate_hs,
    build_encrypted_extensions_hs, build_finished_hs, build_server_certificate_verify_hs,
    build_tls13_server_hello_hs, tls13_transcript_hash,
};
use crate::transport::reality::{TLS_GROUP_X25519, TLS_GROUP_X25519_MLKEM768};
use crate::{BoxStream, ConnectionMeta, TargetAddr};

/// Maximum total wire bytes buffered while reassembling fragmented `0x16` `ClientHello` records (`17,408 B`).
pub const MAX_REALITY_CLIENT_HELLO_WIRE_LEN: usize = 0x4400;

/// Default bidirectional idle timeout (`300s`) for detached background REALITY fallback mirror connections.
pub const DEFAULT_MIRROR_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Marker error indicating an unauthenticated REALITY connection was transparently mirrored
/// to the configured live `dest` site.
#[derive(Debug)]
pub struct RealityMirroredError;

impl fmt::Display for RealityMirroredError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("REALITY unauthenticated connection mirrored transparently to live target")
    }
}

impl std::error::Error for RealityMirroredError {}

/// Outcome of REALITY inbound negotiation (, dispatch table).
pub enum RealityAcceptOutcome {
    Authenticated {
        stream: BoxStream,
        meta: ConnectionMeta,
    },
    MirroredToDest,
}

/// Dials the live steal target `dest` (e.g. `www.microsoft.com:443`), forwards all pre-read
/// client handshake bytes verbatim, and bridges TCP traffic bidirectionally until EOF or idle timeout.
///
/// Active probes and casual browsers receive the real target's authentic CA-signed certificate chain,
/// session tickets, ALPN negotiation, and HTTP/2 web content with zero synthetic artifacts.
pub async fn mirror_to_live_target(
    client_stream: BoxStream,
    pre_read_bytes: &[u8],
    dest: &TargetAddr,
    dialer: &Dialer,
) -> Result<()> {
    mirror_to_live_target_with_idle_timeout(
        client_stream,
        pre_read_bytes,
        dest,
        dialer,
        DEFAULT_MIRROR_IDLE_TIMEOUT,
    )
    .await
}

pub async fn mirror_to_live_target_with_idle_timeout(
    client_stream: BoxStream,
    pre_read_bytes: &[u8],
    dest: &TargetAddr,
    dialer: &Dialer,
    idle_timeout: Duration,
) -> Result<()> {
    let mut target_stream = dialer.dial_tcp(dest, None).await?;
    if !pre_read_bytes.is_empty() {
        target_stream.write_all(pre_read_bytes).await?;
        target_stream.flush().await?;
    }

    let (mut cr, mut cw) = tokio::io::split(client_stream);
    let (mut tr, mut tw) = tokio::io::split(target_stream);
    let (act_tx, mut act_rx) = tokio::sync::watch::channel(tokio::time::Instant::now());
    let act_tx2 = act_tx.clone();

    let c2t = async move {
        let mut buf = [0u8; 8192];
        loop {
            match cr.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = tw.shutdown().await;
                    break;
                }
                Ok(n) => {
                    let _ = act_tx.send(tokio::time::Instant::now());
                    if tw.write_all(&buf[..n]).await.is_err() || tw.flush().await.is_err() {
                        break;
                    }
                }
            }
        }
    };

    let t2c = async move {
        let mut buf = [0u8; 8192];
        loop {
            match tr.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = cw.shutdown().await;
                    break;
                }
                Ok(n) => {
                    let _ = act_tx2.send(tokio::time::Instant::now());
                    if cw.write_all(&buf[..n]).await.is_err() || cw.flush().await.is_err() {
                        break;
                    }
                }
            }
        }
    };

    let watchdog = async move {
        loop {
            let last = *act_rx.borrow_and_update();
            let elapsed = last.elapsed();
            if elapsed >= idle_timeout {
                break;
            }
            tokio::select! {
                _ = tokio::time::sleep(idle_timeout - elapsed) => {}
                res = act_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                }
            }
        }
    };

    tokio::select! {
        _ = async { tokio::join!(c2t, t2c) } => {}
        _ = watchdog => {}
    }
    Ok(())
}

/// Detaches transparent fallback mirroring into a background task with `DEFAULT_MIRROR_IDLE_TIMEOUT`
/// so `InboundChain::accept`'s 60-second handshake deadline never severs long-lived mirrored probes.
fn spawn_mirror_to_live_target(
    client_stream: BoxStream,
    pre_read_bytes: Vec<u8>,
    dest: TargetAddr,
    dialer: Dialer,
) {
    tokio::spawn(async move {
        let _ = mirror_to_live_target_with_idle_timeout(
            client_stream,
            &pre_read_bytes,
            &dest,
            &dialer,
            DEFAULT_MIRROR_IDLE_TIMEOUT,
        )
        .await;
    });
}

/// Validates all 5 REALITY server checks (`SNI`, `AuthKey + SessionID AEAD`, `ShortID`, `Timestamp`, `Replay`).
/// Returns `Some((auth_key, matched_sni))` only when every check succeeds.
pub fn verify_five_fold_reality_auth(
    ch: &ParsedRealityClientHello,
    cfg: &RealityInboundConfig,
    replay_filter: &TimedExactReplayFilter,
) -> Option<([u8; 32], String)> {
    // Check 1: SNI must match `cfg.server_names` when `server_names` is non-empty.
    let sni = ch.sni.clone().unwrap_or_default();
    if !cfg.server_names.is_empty()
        && !cfg
            .server_names
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&sni))
    {
        return None;
    }

    // Check 2: Extract client ephemeral X25519 key & 32B SessionID, derive AuthKey, and verify AES-256-GCM tag + AAD!
    let encrypted_sid = ch.session_id?;
    let peer_x25519 = ch.auth_x25519_public()?;
    let auth_key =
        derive_reality_auth_key(&cfg.private_key, &peer_x25519, &ch.client_random).ok()?;
    let aad = ch.zeroed_session_id_aad();
    let payload =
        decrypt_reality_session_id(&auth_key, &ch.client_random, &aad, &encrypted_sid).ok()?;

    // Check 3: ShortID must match one of `cfg.short_ids` (empty list allows default `[0; 8]`).
    if !cfg.short_ids.is_empty() && !cfg.short_ids.contains(&payload.short_id) {
        return None;
    }

    // Check 4: Timestamp skew within `cfg.max_time_diff_secs`.
    let now_secs = soga_common::ntp::now_secs();
    if now_secs.abs_diff(u64::from(payload.timestamp)) > cfg.max_time_diff_secs {
        return None;
    }

    // Check 5: Anti-replay check over the 32-byte encrypted SessionID.
    if !replay_filter.check_and_insert(&encrypted_sid, now_secs) {
        return None;
    }

    Some((auth_key, sni))
}

/// Executes the full REALITY inbound state machine.
pub async fn accept_reality_inbound(
    mut stream: BoxStream,
    mut meta: ConnectionMeta,
    cfg: &RealityInboundConfig,
    replay_filter: &TimedExactReplayFilter,
    dialer: &Dialer,
) -> Result<RealityAcceptOutcome> {
    let mut rbuf = SlidingReadBuf::with_capacity(4096);
    let mut assembled_hs = Vec::with_capacity(2048);
    let mut wire_cursor = 0usize;

    // Reassemble one or more consecutive `0x16 0x03` TLS Handshake records (up to `0x4400` = 17,408 B)
    // so clients using Xray `fragment` / sing-box `record_fragment` authenticate seamlessly while
    // keeping all original outer bytes untouched in `rbuf` for lossless transparent fallback!
    let needed_hs_len = loop {
        if assembled_hs.len() >= 4 {
            if assembled_hs[0] != 0x01 {
                spawn_mirror_to_live_target(
                    stream,
                    rbuf.as_slice().to_vec(),
                    cfg.dest.clone(),
                    dialer.clone(),
                );
                return Ok(RealityAcceptOutcome::MirroredToDest);
            }
            let hs_body_len = ((assembled_hs[1] as usize) << 16)
                | ((assembled_hs[2] as usize) << 8)
                | (assembled_hs[3] as usize);
            let total_hs = 4 + hs_body_len;
            if total_hs > MAX_REALITY_CLIENT_HELLO_WIRE_LEN {
                spawn_mirror_to_live_target(
                    stream,
                    rbuf.as_slice().to_vec(),
                    cfg.dest.clone(),
                    dialer.clone(),
                );
                return Ok(RealityAcceptOutcome::MirroredToDest);
            }
            if assembled_hs.len() >= total_hs {
                break total_hs;
            }
        }

        if wire_cursor + 5 > MAX_REALITY_CLIENT_HELLO_WIRE_LEN
            || rbuf.fill_exact(&mut stream, wire_cursor + 5).await.is_err()
        {
            spawn_mirror_to_live_target(
                stream,
                rbuf.as_slice().to_vec(),
                cfg.dest.clone(),
                dialer.clone(),
            );
            return Ok(RealityAcceptOutcome::MirroredToDest);
        }

        let (rtype, rver_major, rec_len) = {
            let s = &rbuf.as_slice()[wire_cursor..wire_cursor + 5];
            (s[0], s[1], u16::from_be_bytes([s[3], s[4]]) as usize)
        };
        if rtype != 0x16
            || rver_major != 0x03
            || rec_len == 0
            || wire_cursor + 5 + rec_len > MAX_REALITY_CLIENT_HELLO_WIRE_LEN
        {
            spawn_mirror_to_live_target(
                stream,
                rbuf.as_slice().to_vec(),
                cfg.dest.clone(),
                dialer.clone(),
            );
            return Ok(RealityAcceptOutcome::MirroredToDest);
        }

        if rbuf
            .fill_exact(&mut stream, wire_cursor + 5 + rec_len)
            .await
            .is_err()
        {
            spawn_mirror_to_live_target(
                stream,
                rbuf.as_slice().to_vec(),
                cfg.dest.clone(),
                dialer.clone(),
            );
            return Ok(RealityAcceptOutcome::MirroredToDest);
        }

        assembled_hs.extend_from_slice(&rbuf.as_slice()[wire_cursor + 5..wire_cursor + 5 + rec_len]);
        wire_cursor += 5 + rec_len;
    };

    if assembled_hs.len() != needed_hs_len {
        // Extra post-ClientHello handshake bytes inside the initial record flight -> mirror intact
        spawn_mirror_to_live_target(
            stream,
            rbuf.as_slice().to_vec(),
            cfg.dest.clone(),
            dialer.clone(),
        );
        return Ok(RealityAcceptOutcome::MirroredToDest);
    }

    let parsed_ch = match parse_reality_client_hello_handshake(
        &assembled_hs[..needed_hs_len],
        &rbuf.as_slice()[..wire_cursor],
    ) {
        Ok(ch) => ch,
        Err(_) => {
            spawn_mirror_to_live_target(
                stream,
                rbuf.as_slice().to_vec(),
                cfg.dest.clone(),
                dialer.clone(),
            );
            return Ok(RealityAcceptOutcome::MirroredToDest);
        }
    };

    let Some((auth_key, matched_sni)) = verify_five_fold_reality_auth(&parsed_ch, cfg, replay_filter)
    else {
        spawn_mirror_to_live_target(
            stream,
            rbuf.as_slice().to_vec(),
            cfg.dest.clone(),
            dialer.clone(),
        );
        return Ok(RealityAcceptOutcome::MirroredToDest);
    };

    // Select TLS 1.3 cipher suite (`0x1301` AES-128-GCM-SHA256, `0x1303` ChaCha20-Poly1305-SHA256, `0x1302` AES-256-GCM-SHA384)
    let suite = if parsed_ch.cipher_suites.contains(&TLS13_AES_128_GCM_SHA256) {
        TLS13_AES_128_GCM_SHA256
    } else if parsed_ch
        .cipher_suites
        .contains(&TLS13_CHACHA20_POLY1305_SHA256)
    {
        TLS13_CHACHA20_POLY1305_SHA256
    } else if parsed_ch.cipher_suites.contains(&TLS13_AES_256_GCM_SHA384) {
        TLS13_AES_256_GCM_SHA384
    } else {
        spawn_mirror_to_live_target(
            stream,
            rbuf.as_slice().to_vec(),
            cfg.dest.clone(),
            dialer.clone(),
        );
        return Ok(RealityAcceptOutcome::MirroredToDest);
    };

    rbuf.consume(wire_cursor);

    // Prefer post-quantum hybrid `0x11EC` (`X25519MLKEM768`) if offered by client, else classical `0x001D` (`X25519`).
    let (selected_group, server_keyshare, shared_secret): (u16, Vec<u8>, Vec<u8>) =
        if let Some(ref client_hybrid_pk) = parsed_ch.hybrid_pq_keyshare
            && let Ok((ct_1120, ss_64)) = MlKem768X25519::encapsulate(client_hybrid_pk)
        {
            (
                TLS_GROUP_X25519_MLKEM768,
                ct_1120.to_vec(),
                ss_64.to_vec(),
            )
        } else if let Some(client_x25519) = parsed_ch.x25519_keyshare {
            let srv_eph = X25519KeyPair::generate();
            let ss_32 = srv_eph.diffie_hellman(&client_x25519)?;
            (
                TLS_GROUP_X25519,
                srv_eph.public_bytes().to_vec(),
                ss_32.to_vec(),
            )
        } else {
            bail!("REALITY ClientHello offered neither X25519MLKEM768 nor X25519 key_share");
        };

    let mut server_random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut server_random);
    let echoed_sid = parsed_ch.session_id.as_ref().map(|s| &s[..]).unwrap_or(&[]);

    let sh_hs = build_tls13_server_hello_hs(
        &server_random,
        echoed_sid,
        suite,
        selected_group,
        &server_keyshare,
    );

    // Initialize TLS 1.3 Handshake Key Schedule over `Transcript(ClientHello || ServerHello)`
    let mut transcript = Vec::with_capacity(parsed_ch.handshake_msg.len() + sh_hs.len() + 512);
    transcript.extend_from_slice(&parsed_ch.handshake_msg);
    transcript.extend_from_slice(&sh_hs);

    let schedule = Tls13HandshakeSchedule::new(suite, &shared_secret, &transcript)?;
    let mut srv_hs_cipher =
        Tls13RecordCipher::from_traffic_secret(suite, &schedule.server_hs_traffic)?;
    let mut cli_hs_cipher =
        Tls13RecordCipher::from_traffic_secret(suite, &schedule.client_hs_traffic)?;

    let negotiated_alpn = parsed_ch
        .alpn
        .iter()
        .find(|a| a.as_str() == "h2" || a.as_str() == "http/1.1")
        .cloned();

    let ee_hs = build_encrypted_extensions_hs(negotiated_alpn.as_deref());
    transcript.extend_from_slice(&ee_hs);

    // Generate temporary Ed25519 certificate signed via `HMAC-SHA512(auth_key, temp_ed25519_pub)`!
    let (ed_seed, cert_der) = generate_reality_hmac_ed25519_cert(&auth_key, &matched_sni);
    let cert_hs = build_certificate_hs(&cert_der);
    transcript.extend_from_slice(&cert_hs);

    let cert_hash = tls13_transcript_hash(suite, &transcript)?;
    let cv_hs = build_server_certificate_verify_hs(&ed_seed, &cert_hash);
    transcript.extend_from_slice(&cv_hs);

    let pre_fin_hash = tls13_transcript_hash(suite, &transcript)?;
    let srv_fin_verify = Tls13HandshakeSchedule::compute_finished_verify_data_for_suite(
        suite,
        &schedule.server_hs_traffic,
        &pre_fin_hash,
    )?;
    let srv_fin_hs = build_finished_hs(&srv_fin_verify);
    transcript.extend_from_slice(&srv_fin_hs);

    let through_srv_fin_hash = tls13_transcript_hash(suite, &transcript)?;

    // Assemble Server Flight: ServerHello (0x16) + ChangeCipherSpec (0x14) + Encrypted Handshake Flight (0x17)
    let mut flight = BytesMut::with_capacity(2048);
    flight.put_u8(0x16);
    flight.put_u16(0x0303);
    flight.put_u16(sh_hs.len() as u16);
    flight.put_slice(&sh_hs);
    flight.put_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

    srv_hs_cipher.encrypt_record(0x16, &ee_hs, 0, &mut flight)?;
    srv_hs_cipher.encrypt_record(0x16, &cert_hs, 16, &mut flight)?;
    srv_hs_cipher.encrypt_record(0x16, &cv_hs, 0, &mut flight)?;
    srv_hs_cipher.encrypt_record(0x16, &srv_fin_hs, 0, &mut flight)?;

    stream.write_all(&flight).await?;
    stream.flush().await?;

    // Read client's optional ChangeCipherSpec (0x14) + encrypted Client Finished (0x17 -> inner 0x16 -> 0x14)
    let expected_cli_fin = Tls13HandshakeSchedule::compute_finished_verify_data_for_suite(
        suite,
        &schedule.client_hs_traffic,
        &through_srv_fin_hash,
    )?;

    loop {
        let rec_hdr_slice = rbuf.fill_exact(&mut stream, 5).await?;
        let rec_hdr: [u8; 5] = rec_hdr_slice.try_into().unwrap();
        let rlen = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
        rbuf.fill_exact(&mut stream, 5 + rlen).await?;

        if rec_hdr[0] == 0x14 {
            rbuf.consume(5 + rlen);
            continue;
        }
        if rec_hdr[0] != 0x17 {
            bail!(
                "expected encrypted Client Finished TLS 1.3 record, got 0x{:02x}",
                rec_hdr[0]
            );
        }

        let mut ct = rbuf.as_slice()[5..5 + rlen].to_vec();
        rbuf.consume(5 + rlen);

        let (inner_type, plain) = cli_hs_cipher.decrypt_record(&rec_hdr, &mut ct)?;
        if inner_type != 0x16 || plain.len() != 4 + expected_cli_fin.len() || plain[0] != 0x14 {
            bail!("invalid REALITY Client Finished handshake message");
        }
        let mut diff = 0u8;
        for i in 0..expected_cli_fin.len() {
            diff |= plain[4 + i] ^ expected_cli_fin[i];
        }
        if diff != 0 {
            bail!("REALITY Client Finished verify_data mismatch");
        }
        break;
    }

    let (cli_app_cipher, srv_app_cipher) =
        schedule.derive_application_ciphers(&through_srv_fin_hash)?;
    let trailing_wire = rbuf.take_remaining();

    meta.sni = if matched_sni.is_empty() {
        None
    } else {
        Some(matched_sni)
    };
    meta.alpn = negotiated_alpn;

    let reality_stream = RealityStream::new(stream, cli_app_cipher, srv_app_cipher, trailing_wire);
    meta.set_vision_direct(reality_stream.direct_control());
    Ok(RealityAcceptOutcome::Authenticated {
        stream: Box::new(reality_stream),
        meta,
    })
}
