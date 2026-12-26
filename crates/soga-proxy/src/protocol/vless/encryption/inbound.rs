use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use bytes::BytesMut;
use parking_lot::Mutex;
use rand::RngCore;
use soga_crypto::aead::{AEAD_TAG_LEN, AeadCipherKind};
use soga_crypto::kex::{HYBRID_PUBKEY_LEN, MlKem768X25519};
use soga_crypto::stream::StreamCipher;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::key::VlessServerDecryptionConfig;
use super::stream::VlessEncryptedStream;
use super::{
    VLESS_SERVER_EPH_NONCE, aead_open_len_u16, aead_open_next_nonce, aead_seal_next_nonce,
    apply_vless_xor_mask, blake3_hash, derive_vless_aead, derive_vless_hdr_xor,
    emit_vless_padding, generate_fake_ticket_response, new_vless_xor_stream,
};
use crate::BoxStream;
use crate::transport::tls::VisionDirectControl;

struct ServerTicketEntry {
    eph_ss_64: [u8; 64],
    expires_at: Instant,
    seen_ticket_cts: HashSet<[u8; 32]>,
}

struct ServerTicketStore {
    by_ticket: HashMap<[u8; 16], ServerTicketEntry>,
    expiry_queue: VecDeque<(Instant, [u8; 16])>,
}

impl ServerTicketStore {
    fn new() -> Self {
        Self {
            by_ticket: HashMap::new(),
            expiry_queue: VecDeque::new(),
        }
    }

    /// Purges expired ticket entries matching.
    fn purge_expired(&mut self, now: Instant) {
        while let Some(&(exp, ticket)) = self.expiry_queue.front() {
            if exp > now {
                break;
            }
            self.expiry_queue.pop_front();
            if let Some(entry) = self.by_ticket.get(&ticket)
                && entry.expires_at <= now
            {
                self.by_ticket.remove(&ticket);
            }
        }
    }

    /// Generates and optionally stores a 16-byte ticket matching:
    /// - If `max != 0`: `ttl = min(min, max) + rng % (abs(max - min) + (min == max))`
    /// - Else: `ttl = (min * (rng % 50 + 50)) / 100`
    /// - First 2 bytes are `(ttl.min(0xFFFF) as u16).to_be_bytes()`, remaining 14 bytes random.
    /// - Stored with expiry `now + max(min, max) + 60s` when `ttl > 0`.
    fn issue(&mut self, eph_ss_64: [u8; 64], min_s: u32, max_s: u32) -> [u8; 16] {
        let mut rbuf = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut rbuf);
        let r = u32::from_le_bytes(rbuf);
        let ttl_secs: u64 = if max_s != 0 {
            let lo = min_s.min(max_s);
            let hi = min_s.max(max_s);
            let diff = hi - lo;
            let modulus = diff + u32::from(diff == 0);
            u64::from(lo + (r % modulus))
        } else {
            (u64::from(min_s) * u64::from((r % 50) + 50)) / 100
        };

        let mut ticket = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut ticket);
        let wire_ttl = ttl_secs.min(u16::from(u16::MAX) as u64) as u16;
        ticket[0..2].copy_from_slice(&wire_ttl.to_be_bytes());

        if ttl_secs != 0 {
            let now = Instant::now();
            self.purge_expired(now);
            let max_cfg = u64::from(min_s.max(max_s));
            let expires_at = now + Duration::from_secs(max_cfg.saturating_add(60));
            self.by_ticket.insert(
                ticket,
                ServerTicketEntry {
                    eph_ss_64,
                    expires_at,
                    seen_ticket_cts: HashSet::new(),
                },
            );
            self.expiry_queue.push_back((expires_at, ticket));
        }

        ticket
    }

    /// Looks up `ticket` and checks/inserts `ticket_ct_32` for anti-replay matching.
    /// Returns `Ok(Some(eph_ss_64))` if valid, `Ok(None)` if missing/expired, `Err` if replayed.
    fn lookup_and_mark(
        &mut self,
        ticket: &[u8; 16],
        ticket_ct_32: [u8; 32],
    ) -> Result<Option<[u8; 64]>> {
        let now = Instant::now();
        self.purge_expired(now);
        let Some(entry) = self.by_ticket.get_mut(ticket) else {
            return Ok(None);
        };
        if !entry.seen_ticket_cts.insert(ticket_ct_32) {
            bail!("replayed vless encryption handshake");
        }
        Ok(Some(entry.eph_ss_64))
    }
}

/// Server-side Post-Quantum VLESS Decryption acceptor matching / /.
pub struct VlessEncryptionInbound {
    config: VlessServerDecryptionConfig,
    tickets: Mutex<ServerTicketStore>,
}

impl VlessEncryptionInbound {
    pub fn new(config: VlessServerDecryptionConfig) -> Self {
        Self {
            config,
            tickets: Mutex::new(ServerTicketStore::new()),
        }
    }

    pub async fn accept(&self, stream: BoxStream) -> Result<BoxStream> {
        self.accept_with_direct_control(stream, None).await
    }

    pub async fn accept_with_direct_control(
        &self,
        mut stream: BoxStream,
        direct_ctrl: Option<Arc<VisionDirectControl>>,
    ) -> Result<BoxStream> {
        // Wire header starts directly with 16-byte `client_iv` (no mode byte).
        let mut client_iv = [0u8; 16];
        stream.read_exact(&mut client_iv).await?;

        let mut relay_xor: Option<StreamCipher> = None;
        let mut nfs_key = [0u8; 32];

        for (idx, key_entry) in self.config.keys.iter().enumerate() {
            let mut keyshare = vec![0u8; key_entry.keyshare_len()];
            stream.read_exact(&mut keyshare).await?;

            // : if preceded by a relay hop, decrypt first 32B with continuing `relay_xor`.
            if let Some(rx) = &mut relay_xor {
                rx.apply_keystream(&mut keyshare[..32]);
            }
            //  /: if `xor_mode != Native`, decrypt full keyshare with
            // `Aes256Ctr(blake3_derive_key_raw(b"VLESS", key_entry.pubkey()), client_iv)`.
            if self.config.xor_mode.obfuscates_handshake_pubkeys() {
                apply_vless_xor_mask(key_entry.pubkey(), &client_iv, &mut keyshare)?;
            }

            nfs_key = key_entry.decapsulate_or_dh(&keyshare)?;

            // `..`: verify 32B masked relay hash `blake3::hash(next_pubkey)`.
            if idx + 1 < self.config.keys.len() {
                let mut masked_tag = [0u8; 32];
                stream.read_exact(&mut masked_tag).await?;
                let mut rx = new_vless_xor_stream(&nfs_key, &client_iv)?;
                rx.apply_keystream(&mut masked_tag);
                let expected = blake3_hash(self.config.keys[idx + 1].pubkey());
                if masked_tag != expected {
                    bail!("unexpected vless encryption relay");
                }
                relay_xor = Some(rx);
            }
        }

        // `..`: read 18B AEAD-sealed length header (`nonce=1`, `aad=b""`),
        // trying `Aes256Gcm` (2) first and falling back to `ChaCha20Poly1305` (3).
        let mut len_hdr_18 = [0u8; 2 + AEAD_TAG_LEN];
        stream.read_exact(&mut len_hdr_18).await?;

        let (cipher_kind, early_aead, early_nonce, next_len) = {
            let aes_aead = derive_vless_aead(AeadCipherKind::Aes256Gcm, &client_iv, &nfs_key)?;
            let mut aes_nonce = [0u8; 12];
            if let Ok(len) = aead_open_len_u16(&aes_aead, &mut aes_nonce, &len_hdr_18) {
                (AeadCipherKind::Aes256Gcm, aes_aead, aes_nonce, len)
            } else {
                let chacha_aead =
                    derive_vless_aead(AeadCipherKind::ChaCha20Poly1305, &client_iv, &nfs_key)?;
                let mut chacha_nonce = [0u8; 12];
                match aead_open_len_u16(&chacha_aead, &mut chacha_nonce, &len_hdr_18) {
                    Ok(len) => (
                        AeadCipherKind::ChaCha20Poly1305,
                        chacha_aead,
                        chacha_nonce,
                        len,
                    ),
                    Err(_) => bail!("vless encryption authentication failed"),
                }
            }
        };

        // : 0x20 (32) -> 0-RTT; >= 0x4D0 (1232) -> 1-RTT; otherwise error.
        if next_len == 0x20 {
            self.accept_0rtt(
                stream,
                client_iv,
                nfs_key,
                cipher_kind,
                early_aead,
                early_nonce,
                direct_ctrl,
            )
            .await
        } else if next_len >= 0x4D0 {
            self.accept_1rtt(
                stream,
                client_iv,
                nfs_key,
                cipher_kind,
                early_aead,
                early_nonce,
                usize::from(next_len),
                direct_ctrl,
            )
            .await
        } else {
            bail!("vless encryption public key too short")
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn accept_1rtt(
        &self,
        mut stream: BoxStream,
        client_iv: [u8; 16],
        nfs_key: [u8; 32],
        cipher_kind: AeadCipherKind,
        early_aead: soga_crypto::aead::AeadCipher,
        mut early_nonce: [u8; 12],
        enc_eph_len: usize,
        direct_ctrl: Option<Arc<VisionDirectControl>>,
    ) -> Result<BoxStream> {
        // : decrypt client ephemeral hybrid public key (1216B) with `early_aead` (nonce=2).
        let mut enc_eph = vec![0u8; enc_eph_len];
        stream.read_exact(&mut enc_eph).await?;
        let plain_eph = aead_open_next_nonce(&early_aead, &mut early_nonce, &enc_eph)?;
        if plain_eph.len() < HYBRID_PUBKEY_LEN {
            bail!("vless encryption public key too short");
        }
        let client_eph_pk: [u8; HYBRID_PUBKEY_LEN] =
            plain_eph[..HYBRID_PUBKEY_LEN].try_into().unwrap();

        // : encapsulate against client ephemeral hybrid public key.
        let (server_eph_ct, eph_ss_64) = MlKem768X25519::encapsulate(&client_eph_pk)?;

        // `..`: joint_96 = eph_ss_64 || nfs_key_32.
        let mut joint_96 = [0u8; 96];
        joint_96[..64].copy_from_slice(&eph_ss_64);
        joint_96[64..].copy_from_slice(&nfs_key);

        // : s2c_aead uses `server_eph_ct` (1120B) as context.
        // : c2s_aead uses `client_eph_pk` (1216B) as context.
        let s2c_aead = derive_vless_aead(cipher_kind, &server_eph_ct, &joint_96)?;
        let mut s2c_nonce = [0u8; 12];
        let c2s_aead = derive_vless_aead(cipher_kind, &client_eph_pk, &joint_96)?;
        let c2s_nonce = [0u8; 12];

        //  /: generate and record 16-byte 0-RTT ticket.
        let min_s = self.config.ticket_ttl_min.as_secs().min(u64::from(u32::MAX)) as u32;
        let max_s = self.config.ticket_ttl_max.as_secs().min(u64::from(u32::MAX)) as u32;
        let ticket_16 = self.tickets.lock().issue(eph_ss_64, min_s, max_s);

        // : seal `server_eph_ct` with fixed nonce `[0xFF; 12]`, empty AAD.
        let enc_server_eph_ct =
            early_aead.seal(&VLESS_SERVER_EPH_NONCE, &[], &server_eph_ct)?;
        // : seal `ticket_16` under `s2c_aead` (nonce=1, empty AAD).
        let enc_ticket = aead_seal_next_nonce(&s2c_aead, &mut s2c_nonce, &ticket_16)?;

        let mut resp_prefix = BytesMut::with_capacity(enc_server_eph_ct.len() + enc_ticket.len() + 2048);
        resp_prefix.extend_from_slice(&enc_server_eph_ct);
        resp_prefix.extend_from_slice(&enc_ticket);

        // : send server padding sealed under `s2c_aead` (nonces 2 and 3).
        emit_vless_padding(
            &mut stream,
            resp_prefix,
            &s2c_aead,
            &mut s2c_nonce,
            &self.config.padding,
        )
        .await?;

        //  +: read and discard client padding sealed under `early_aead` (nonces 3 and 4).
        let mut cli_pad_hdr = [0u8; 2 + AEAD_TAG_LEN];
        stream.read_exact(&mut cli_pad_hdr).await?;
        let cli_pad_len =
            usize::from(aead_open_len_u16(&early_aead, &mut early_nonce, &cli_pad_hdr)?);
        let mut cli_pad_body = vec![0u8; cli_pad_len];
        stream.read_exact(&mut cli_pad_body).await?;
        let _ = aead_open_next_nonce(&early_aead, &mut early_nonce, &cli_pad_body)?;

        //  /: header XOR streams (S2C uses `ticket_16` as IV, C2S uses `client_iv`).
        let s2c_hdr_xor = derive_vless_hdr_xor(&joint_96, &ticket_16, self.config.xor_mode)?;
        let c2s_hdr_xor = derive_vless_hdr_xor(&joint_96, &client_iv, self.config.xor_mode)?;

        Ok(Box::new(
            VlessEncryptedStream::new(
                stream,
                c2s_aead,
                c2s_nonce,
                c2s_hdr_xor,
                s2c_aead,
                s2c_nonce,
                s2c_hdr_xor,
                BytesMut::new(),
                BytesMut::new(),
                None,
            )
            .with_direct_control(direct_ctrl),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn accept_0rtt(
        &self,
        mut stream: BoxStream,
        client_iv: [u8; 16],
        nfs_key: [u8; 32],
        cipher_kind: AeadCipherKind,
        early_aead: soga_crypto::aead::AeadCipher,
        mut early_nonce: [u8; 12],
        direct_ctrl: Option<Arc<VisionDirectControl>>,
    ) -> Result<BoxStream> {
        // `..`: read 32B `ticket_ct_32`, preserve raw ciphertext as C2S context & replay token.
        let mut ticket_ct_32 = [0u8; 32];
        stream.read_exact(&mut ticket_ct_32).await?;
        let plain_ticket = aead_open_next_nonce(&early_aead, &mut early_nonce, &ticket_ct_32)?;
        if plain_ticket.len() != 16 {
            return Err(anyhow!("expired vless encryption ticket"));
        }
        let ticket_16: [u8; 16] = plain_ticket.try_into().unwrap();

        let lookup = self.tickets.lock().lookup_and_mark(&ticket_16, ticket_ct_32)?;
        let eph_ss_64 = match lookup {
            Some(ss) => ss,
            None => {
                //  /: anti-probing random response on expired/unknown ticket.
                let fake = generate_fake_ticket_response();
                let _ = stream.write_all(&fake).await;
                let _ = stream.flush().await;
                bail!("expired vless encryption ticket");
            }
        };

        // `..`: joint_96 = ticket_eph_ss_64 || nfs_key_32.
        let mut joint_96 = [0u8; 96];
        joint_96[..64].copy_from_slice(&eph_ss_64);
        joint_96[64..].copy_from_slice(&nfs_key);

        let mut server_iv = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut server_iv);

        // : s2c_aead uses `server_iv` (16B);: c2s_aead uses `ticket_ct_32` (32B).
        let s2c_aead = derive_vless_aead(cipher_kind, &server_iv, &joint_96)?;
        let s2c_hdr_xor = derive_vless_hdr_xor(&joint_96, &server_iv, self.config.xor_mode)?;
        let c2s_aead = derive_vless_aead(cipher_kind, &ticket_ct_32, &joint_96)?;
        let c2s_hdr_xor = derive_vless_hdr_xor(&joint_96, &client_iv, self.config.xor_mode)?;

        // : initial write prefix is raw 16-byte `server_iv` (no server padding in 0-RTT).
        let mut prefix = BytesMut::with_capacity(16);
        prefix.extend_from_slice(&server_iv);

        Ok(Box::new(
            VlessEncryptedStream::new(
                stream,
                c2s_aead,
                [0u8; 12],
                c2s_hdr_xor,
                s2c_aead,
                [0u8; 12],
                s2c_hdr_xor,
                BytesMut::new(),
                prefix,
                None,
            )
            .with_direct_control(direct_ctrl),
        ))
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use soga_crypto::kex::{
        HYBRID_CIPHERTEXT_LEN, HybridKeyPair, encapsulate_mlkem768, x25519_public_key,
    };

    use super::*;
    use crate::protocol::vless::encryption::key::{VlessClientEncryptionConfig, VlessXorMode};
    use crate::protocol::vless::encryption::outbound::VlessEncryptionOutbound;
    use crate::protocol::vless::encryption::stream::VLESS_ENC_MAX_RECORD_READ_PLAINTEXT;

    async fn roundtrip_pair(
        inbound: &VlessEncryptionInbound,
        outbound: &VlessEncryptionOutbound,
        payload: &[u8],
    ) {
        let (cli_io, srv_io) = tokio::io::duplex(256 * 1024);
        let resp_payload = b"server-reply-ok-post-quantum";
        let req = payload.to_vec();
        let srv_task = async {
            let mut s = inbound.accept(Box::new(srv_io)).await.unwrap();
            let mut got = vec![0u8; req.len()];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(got, req);
            s.write_all(resp_payload).await.unwrap();
            s.shutdown().await.unwrap();
        };
        let cli_task = async {
            let mut c = outbound.connect(Box::new(cli_io)).await.unwrap();
            c.write_all(payload).await.unwrap();
            c.flush().await.unwrap();
            let mut got = Vec::new();
            c.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, resp_payload);
        };
        tokio::join!(srv_task, cli_task);
    }

    #[tokio::test]
    async fn test_vless_enc_x25519_mlkem_and_relay_roundtrip_1rtt_0rtt() {
        // Values:,,,,,,.
        let x_sk = [0x21u8; 32];
        let x_pk = x25519_public_key(&x_sk);
        let ml_seed = [0x9Cu8; 64];
        let ml_ek = HybridKeyPair::from_seeds(&ml_seed, &[0x42u8; 32]).mlkem_public_key_bytes();

        let key_sets: Vec<(&str, String, String)> = vec![
            ("x25519", STANDARD.encode(x_sk), STANDARD.encode(x_pk)),
            (
                "mlkem768",
                URL_SAFE_NO_PAD.encode(ml_seed),
                URL_SAFE_NO_PAD.encode(ml_ek),
            ),
            (
                "relay-x-ml",
                format!("{}.{}", STANDARD.encode(x_sk), STANDARD.encode(ml_seed)),
                format!("{}.{}", STANDARD.encode(x_pk), STANDARD.encode(ml_ek)),
            ),
            (
                "relay-ml-x",
                format!(
                    "{}.{}",
                    URL_SAFE_NO_PAD.encode(ml_seed),
                    STANDARD.encode(x_sk)
                ),
                format!(
                    "{}.{}",
                    URL_SAFE_NO_PAD.encode(ml_ek),
                    STANDARD.encode(x_pk)
                ),
            ),
        ];

        let big_payload: Vec<u8> = (0..18_000usize)
            .map(|i| (i.wrapping_mul(13) & 0xFF) as u8)
            .collect();
        for (_label, srv_keys, cli_keys) in key_sets {
            for (xor_mode, srv_ttl, cli_rtt) in [
                ("native", "0s", "1rtt"),
                ("xorpub", "600s", "0rtt"),
                ("random", "300-600s", "0rtt"),
            ] {
                let dec_spec = format!(
                    "mlkem768x25519plus.{xor_mode}.{srv_ttl}.100-40-80.100-0-0.{srv_keys}"
                );
                let enc_spec = format!(
                    "mlkem768x25519plus.{xor_mode}.{cli_rtt}.100-40-80.100-0-0.{cli_keys}"
                );
                let srv_cfg = VlessServerDecryptionConfig::parse(&dec_spec)
                    .unwrap()
                    .unwrap();
                let cli_cfg = VlessClientEncryptionConfig::parse(&enc_spec)
                    .unwrap()
                    .unwrap();
                let inbound = VlessEncryptionInbound::new(srv_cfg);
                let outbound = VlessEncryptionOutbound::new(cli_cfg);

                // Connection 1: 1-RTT
                roundtrip_pair(&inbound, &outbound, &big_payload).await;
                if cli_rtt == "0rtt" {
                    assert!(outbound.has_valid_ticket());
                    // Connection 2: 0-RTT with cached ticket
                    roundtrip_pair(&inbound, &outbound, b"zero-rtt-payload").await;
                }
            }
        }
    }

    #[tokio::test]
    async fn test_vless_enc_chacha20_client_and_0rtt_replay_and_expired_ticket() {
        // Values: (ChaCha20-Poly1305 fallback), (replay), / (expired).
        let ml_seed = [0x5Au8; 64];
        let ml_ek = HybridKeyPair::from_seeds(&ml_seed, &[0x42u8; 32]).mlkem_public_key_bytes();
        let dec_spec = format!(
            "mlkem768x25519plus.random.600s.100-40-40.{}",
            STANDARD.encode(ml_seed)
        );
        let srv_cfg = VlessServerDecryptionConfig::parse(&dec_spec)
            .unwrap()
            .unwrap();
        let inbound = VlessEncryptionInbound::new(srv_cfg);

        // Craft a raw ChaCha20-Poly1305 client 1-RTT handshake, extract ticket, then test 0-RTT + replay.
        let (mut cli_io, srv_io) = tokio::io::duplex(128 * 1024);
        let cli_fut = async {
            let client_iv = [0xABu8; 16];
            let (mut ct, nfs_key) = encapsulate_mlkem768(&ml_ek).unwrap();
            apply_vless_xor_mask(&ml_ek, &client_iv, &mut ct).unwrap();
            let early =
                derive_vless_aead(AeadCipherKind::ChaCha20Poly1305, &client_iv, &nfs_key).unwrap();
            let mut enonce = [0u8; 12];
            let eph = HybridKeyPair::generate();
            let eph_pk = eph.public_key_bytes();
            let mut msg = BytesMut::new();
            msg.extend_from_slice(&client_iv);
            msg.extend_from_slice(&ct);
            msg.extend_from_slice(
                &aead_seal_next_nonce(&early, &mut enonce, &0x04D0u16.to_be_bytes()).unwrap(),
            );
            msg.extend_from_slice(&aead_seal_next_nonce(&early, &mut enonce, &eph_pk).unwrap());
            msg.extend_from_slice(
                &aead_seal_next_nonce(&early, &mut enonce, &22u16.to_be_bytes()).unwrap(),
            );
            msg.extend_from_slice(&aead_seal_next_nonce(&early, &mut enonce, &[0xEE; 6]).unwrap());
            cli_io.write_all(&msg).await.unwrap();
            cli_io.flush().await.unwrap();

            let mut enc_sct = [0u8; HYBRID_CIPHERTEXT_LEN + AEAD_TAG_LEN];
            cli_io.read_exact(&mut enc_sct).await.unwrap();
            let sct: [u8; HYBRID_CIPHERTEXT_LEN] = early
                .open(&VLESS_SERVER_EPH_NONCE, &[], &enc_sct)
                .unwrap()
                .try_into()
                .unwrap();
            let eph_ss = eph.decapsulate(&sct).unwrap();
            let mut joint_96 = [0u8; 96];
            joint_96[..64].copy_from_slice(&eph_ss);
            joint_96[64..].copy_from_slice(&nfs_key);
            let s2c = derive_vless_aead(AeadCipherKind::ChaCha20Poly1305, &sct, &joint_96).unwrap();
            let mut sn = [0u8; 12];
            let mut enc_t = [0u8; 32];
            cli_io.read_exact(&mut enc_t).await.unwrap();
            let t16: [u8; 16] = aead_open_next_nonce(&s2c, &mut sn, &enc_t)
                .unwrap()
                .try_into()
                .unwrap();
            let mut ph = [0u8; 18];
            cli_io.read_exact(&mut ph).await.unwrap();
            let plen = usize::from(aead_open_len_u16(&s2c, &mut sn, &ph).unwrap());
            let mut pb = vec![0u8; plen];
            cli_io.read_exact(&mut pb).await.unwrap();
            let _ = aead_open_next_nonce(&s2c, &mut sn, &pb).unwrap();
            // Send 1 encrypted record with ChaCha20-Poly1305 + Random header XOR
            let c2s =
                derive_vless_aead(AeadCipherKind::ChaCha20Poly1305, &eph_pk, &joint_96).unwrap();
            let mut cx = derive_vless_hdr_xor(&joint_96, &client_iv, VlessXorMode::Random)
                .unwrap()
                .unwrap();
            let payload = b"chacha-ok";
            let mut hdr = [0x17, 0x03, 0x03, 0, (payload.len() + 16) as u8];
            let body = c2s
                .seal(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], &hdr, payload)
                .unwrap();
            cx.apply_keystream(&mut hdr);
            cli_io.write_all(&hdr).await.unwrap();
            cli_io.write_all(&body).await.unwrap();
            cli_io.flush().await.unwrap();
            t16
        };
        let srv_fut = async {
            let mut s = inbound.accept(Box::new(srv_io)).await.unwrap();
            let mut got = [0u8; 9];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"chacha-ok");
        };
        let (ticket_16, ()) = tokio::join!(cli_fut, srv_fut);

        // Build a 0-RTT flight carrying `ticket_16` and verify replay rejection on second send
        let client_iv2 = [0xCDu8; 16];
        let (mut ct2, nfs2) = encapsulate_mlkem768(&ml_ek).unwrap();
        apply_vless_xor_mask(&ml_ek, &client_iv2, &mut ct2).unwrap();
        let early2 = derive_vless_aead(AeadCipherKind::Aes256Gcm, &client_iv2, &nfs2).unwrap();
        let mut n2 = [0u8; 12];
        let mut zflight = BytesMut::new();
        zflight.extend_from_slice(&client_iv2);
        zflight.extend_from_slice(&ct2);
        zflight.extend_from_slice(
            &aead_seal_next_nonce(&early2, &mut n2, &0x0020u16.to_be_bytes()).unwrap(),
        );
        zflight.extend_from_slice(&aead_seal_next_nonce(&early2, &mut n2, &ticket_16).unwrap());

        let (mut c1, s1) = tokio::io::duplex(4096);
        let z1 = zflight.clone();
        tokio::spawn(async move {
            let _ = c1.write_all(&z1).await;
            let _ = c1.flush().await;
        });
        assert!(inbound.accept(Box::new(s1)).await.is_ok());

        let (mut c2, s2) = tokio::io::duplex(4096);
        let z2 = zflight.clone();
        tokio::spawn(async move {
            let _ = c2.write_all(&z2).await;
            let _ = c2.flush().await;
        });
        let err = match inbound.accept(Box::new(s2)).await {
            Ok(_) => panic!("expected replay rejection"),
            Err(e) => e,
        };
        assert_eq!(err.to_string(), "replayed vless encryption handshake");

        // Unknown/expired ticket sends 1279..=2278 random bytes and returns exact error string
        let bad_ticket = [0x99u8; 16];
        let (mut ct3, nfs3) = encapsulate_mlkem768(&ml_ek).unwrap();
        apply_vless_xor_mask(&ml_ek, &client_iv2, &mut ct3).unwrap();
        let early3 = derive_vless_aead(AeadCipherKind::Aes256Gcm, &client_iv2, &nfs3).unwrap();
        let mut n3 = [0u8; 12];
        let mut bflight = BytesMut::new();
        bflight.extend_from_slice(&client_iv2);
        bflight.extend_from_slice(&ct3);
        bflight.extend_from_slice(
            &aead_seal_next_nonce(&early3, &mut n3, &0x0020u16.to_be_bytes()).unwrap(),
        );
        bflight.extend_from_slice(&aead_seal_next_nonce(&early3, &mut n3, &bad_ticket).unwrap());

        let (mut c3, s3) = tokio::io::duplex(8192);
        let srv3 = async { inbound.accept(Box::new(s3)).await };
        let cli3 = async move {
            c3.write_all(&bflight).await.unwrap();
            c3.flush().await.unwrap();
            let mut junk = Vec::new();
            let _ = c3.read_to_end(&mut junk).await;
            assert!(
                (1279..=2278).contains(&junk.len()),
                "fake response len={}",
                junk.len()
            );
        };
        let (res3, ()) = tokio::join!(srv3, cli3);
        let err3 = match res3 {
            Ok(_) => panic!("expected expired ticket error"),
            Err(e) => e,
        };
        assert_eq!(err3.to_string(), "expired vless encryption ticket");

        // Record size check: 0x40F0 (16624) plaintext accepted, 0x40F1 rejected
        let k = [0x12u8; 32];
        let (mut w_io, r_io) = tokio::io::duplex(64 * 1024);
        let mut rs = VlessEncryptedStream::new(
            r_io,
            soga_crypto::aead::AeadCipher::new(AeadCipherKind::Aes256Gcm, &k).unwrap(),
            [0u8; 12],
            None,
            soga_crypto::aead::AeadCipher::new(AeadCipherKind::Aes256Gcm, &k).unwrap(),
            [0u8; 12],
            None,
            BytesMut::new(),
            BytesMut::new(),
            None,
        );
        let max_pt = vec![0x42u8; VLESS_ENC_MAX_RECORD_READ_PLAINTEXT];
        let hdr_ok = [
            0x17,
            0x03,
            0x03,
            ((max_pt.len() + 16) >> 8) as u8,
            (max_pt.len() + 16) as u8,
        ];
        let body_ok = soga_crypto::aead::AeadCipher::new(AeadCipherKind::Aes256Gcm, &k)
            .unwrap()
            .seal(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], &hdr_ok, &max_pt)
            .unwrap();
        let mut hdr_bad = [0x17, 0x03, 0x03, 0, 0];
        let bad_clen = (VLESS_ENC_MAX_RECORD_READ_PLAINTEXT + 17) as u16;
        hdr_bad[3..5].copy_from_slice(&bad_clen.to_be_bytes());
        w_io.write_all(&hdr_ok).await.unwrap();
        w_io.write_all(&body_ok).await.unwrap();
        w_io.write_all(&hdr_bad).await.unwrap();
        w_io.flush().await.unwrap();
        let mut got_max = vec![0u8; max_pt.len()];
        rs.read_exact(&mut got_max).await.unwrap();
        assert_eq!(got_max, max_pt);
        let mut one = [0u8; 1];
        let err_len = rs.read_exact(&mut one).await.unwrap_err();
        assert_eq!(
            err_len.to_string(),
            "invalid vless encryption recordhead length"
        );
    }
}
