use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use bytes::BytesMut;
use parking_lot::Mutex;
use rand::RngCore;
use soga_crypto::aead::{AEAD_TAG_LEN, AeadCipherKind};
use soga_crypto::kex::{HYBRID_CIPHERTEXT_LEN, HybridKeyPair, X25519KeyPair, encapsulate_mlkem768};
use soga_crypto::stream::StreamCipher;
use tokio::io::AsyncReadExt;

use super::key::{VlessClientEncryptionConfig, VlessClientKey};
use super::stream::{PendingClientReadState, VlessEncryptedStream};
use super::{
    VLESS_SERVER_EPH_NONCE, aead_open_len_u16, aead_open_next_nonce, aead_seal_next_nonce,
    apply_vless_xor_mask, blake3_hash, derive_vless_aead, derive_vless_hdr_xor,
    emit_vless_padding, new_vless_xor_stream,
};
use crate::BoxStream;
use crate::transport::tls::VisionDirectControl;

#[derive(Clone)]
struct CachedClientTicket {
    eph_ss_64: [u8; 64],
    ticket_16: [u8; 16],
    expires_at: Instant,
}

/// Client-side Post-Quantum VLESS Encryption connector matching.
pub struct VlessEncryptionOutbound {
    config: VlessClientEncryptionConfig,
    cached_ticket: Mutex<Option<CachedClientTicket>>,
}

impl VlessEncryptionOutbound {
    pub fn new(config: VlessClientEncryptionConfig) -> Self {
        Self {
            config,
            cached_ticket: Mutex::new(None),
        }
    }

    pub fn has_valid_ticket(&self) -> bool {
        if !self.config.rtt_mode.allows_zero_rtt() {
            return false;
        }
        let guard = self.cached_ticket.lock();
        guard
            .as_ref()
            .is_some_and(|t| Instant::now() < t.expires_at)
    }

    pub async fn connect(&self, stream: BoxStream) -> Result<BoxStream> {
        self.connect_with_direct_control(stream, None).await
    }

    pub async fn connect_with_direct_control(
        &self,
        stream: BoxStream,
        direct_ctrl: Option<Arc<VisionDirectControl>>,
    ) -> Result<BoxStream> {
        let valid_ticket = if self.config.rtt_mode.allows_zero_rtt() {
            let mut guard = self.cached_ticket.lock();
            if let Some(t) = &*guard {
                if Instant::now() < t.expires_at {
                    Some(t.clone())
                } else {
                    *guard = None;
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let (client_iv, flight, nfs_key) = self.build_client_hello()?;
        if let Some(ticket) = valid_ticket {
            self.connect_0rtt(stream, client_iv, flight, nfs_key, ticket, direct_ctrl)
                .await
        } else {
            self.connect_1rtt(stream, client_iv, flight, nfs_key, direct_ctrl)
                .await
        }
    }

    /// Builds `[16B client_iv][keyshares... (with 32B masked relay tags between hops)]`
    /// matching `..`.
    fn build_client_hello(&self) -> Result<([u8; 16], BytesMut, [u8; 32])> {
        let mut client_iv = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut client_iv);

        let mut flight = BytesMut::with_capacity(16 + self.config.peer_pubkeys.len() * 1152 + 128);
        flight.extend_from_slice(&client_iv);

        let mut relay_xor: Option<StreamCipher> = None;
        let mut nfs_key = [0u8; 32];

        for (idx, key_entry) in self.config.peer_pubkeys.iter().enumerate() {
            let (mut share, ss_32) = match key_entry {
                VlessClientKey::MlKem768(ek) => {
                    let (ct, ss) = encapsulate_mlkem768(ek)?;
                    (ct.to_vec(), ss)
                }
                VlessClientKey::X25519(peer_pk) => {
                    let eph = X25519KeyPair::generate();
                    let ss = eph.diffie_hellman(peer_pk)?;
                    (eph.public_bytes().to_vec(), ss)
                }
            };

            //  /: mask full keyshare with `VLESS` key derived from server pubkey.
            if self.config.xor_mode.obfuscates_handshake_pubkeys() {
                apply_vless_xor_mask(key_entry.pubkey(), &client_iv, &mut share)?;
            }
            // : if preceded by a relay hop, mask first 32B with continuing `relay_xor`.
            if let Some(rx) = &mut relay_xor {
                rx.apply_keystream(&mut share[..32]);
            }

            flight.extend_from_slice(&share);
            nfs_key = ss_32;

            // `..`: append masked 32B `blake3::hash(next_pubkey)`.
            if idx + 1 < self.config.peer_pubkeys.len() {
                let mut tag = blake3_hash(self.config.peer_pubkeys[idx + 1].pubkey());
                let mut rx = new_vless_xor_stream(&nfs_key, &client_iv)?;
                rx.apply_keystream(&mut tag);
                flight.extend_from_slice(&tag);
                relay_xor = Some(rx);
            }
        }

        Ok((client_iv, flight, nfs_key))
    }

    async fn connect_1rtt(
        &self,
        mut stream: BoxStream,
        client_iv: [u8; 16],
        mut flight: BytesMut,
        nfs_key: [u8; 32],
        direct_ctrl: Option<Arc<VisionDirectControl>>,
    ) -> Result<BoxStream> {
        let early_aead = derive_vless_aead(AeadCipherKind::Aes256Gcm, &client_iv, &nfs_key)?;
        let mut early_nonce = [0u8; 12];

        // `..`: generate ephemeral hybrid keypair (1216B pk), write
        // `AEAD(nonce=1, 0x04D0)` (18B) + `AEAD(nonce=2, client_eph_pk)` (1232B).
        let client_eph_kp = HybridKeyPair::generate();
        let client_eph_pk = client_eph_kp.public_key_bytes();

        let len_hdr = aead_seal_next_nonce(&early_aead, &mut early_nonce, &0x04D0u16.to_be_bytes())?;
        flight.extend_from_slice(&len_hdr);
        let enc_eph = aead_seal_next_nonce(&early_aead, &mut early_nonce, &client_eph_pk)?;
        flight.extend_from_slice(&enc_eph);

        // : append and burst-flush client padding under `early_aead` (nonces 3 and 4).
        emit_vless_padding(
            &mut stream,
            flight,
            &early_aead,
            &mut early_nonce,
            &self.config.padding,
        )
        .await?;

        // : read 1136B (`0x470`) and open `server_eph_ct` with fixed nonce `[0xFF; 12]`, empty AAD.
        let mut enc_server_eph_ct = [0u8; HYBRID_CIPHERTEXT_LEN + AEAD_TAG_LEN];
        stream.read_exact(&mut enc_server_eph_ct).await?;
        let plain_server_ct =
            early_aead.open(&VLESS_SERVER_EPH_NONCE, &[], &enc_server_eph_ct)?;
        let server_eph_ct: [u8; HYBRID_CIPHERTEXT_LEN] = plain_server_ct
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid vless encryption server ciphertext length"))?;

        // : decapsulate hybrid ciphertext -> `eph_ss_64`.
        let eph_ss_64 = client_eph_kp.decapsulate(&server_eph_ct)?;
        let mut joint_96 = [0u8; 96];
        joint_96[..64].copy_from_slice(&eph_ss_64);
        joint_96[64..].copy_from_slice(&nfs_key);

        // : c2s_aead uses `client_eph_pk` (1216B);: s2c_aead uses `server_eph_ct` (1120B).
        let c2s_aead = derive_vless_aead(AeadCipherKind::Aes256Gcm, &client_eph_pk, &joint_96)?;
        let s2c_aead = derive_vless_aead(AeadCipherKind::Aes256Gcm, &server_eph_ct, &joint_96)?;
        let mut s2c_nonce = [0u8; 12];

        // : read 32B and open `ticket_16` under `s2c_aead` (nonce=1, empty AAD).
        let mut enc_ticket = [0u8; 16 + AEAD_TAG_LEN];
        stream.read_exact(&mut enc_ticket).await?;
        let plain_ticket = aead_open_next_nonce(&s2c_aead, &mut s2c_nonce, &enc_ticket)?;
        if plain_ticket.len() != 16 {
            bail!("ticket length");
        }
        let ticket_16: [u8; 16] = plain_ticket.try_into().unwrap();
        let ttl_secs = u16::from_be_bytes([ticket_16[0], ticket_16[1]]);
        if ttl_secs > 0 && self.config.rtt_mode.allows_zero_rtt() {
            *self.cached_ticket.lock() = Some(CachedClientTicket {
                eph_ss_64,
                ticket_16,
                expires_at: Instant::now() + Duration::from_secs(u64::from(ttl_secs)),
            });
        }

        // : read 18B and open `server_pad_len` under `s2c_aead` (nonce=2, empty AAD).
        let mut srv_pad_hdr = [0u8; 2 + AEAD_TAG_LEN];
        stream.read_exact(&mut srv_pad_hdr).await?;
        let srv_pad_len =
            usize::from(aead_open_len_u16(&s2c_aead, &mut s2c_nonce, &srv_pad_hdr)?);

        //  /: C2S header XOR uses `client_iv`, S2C uses `ticket_16`.
        let c2s_hdr_xor = derive_vless_hdr_xor(&joint_96, &client_iv, self.config.xor_mode)?;
        let s2c_hdr_xor = derive_vless_hdr_xor(&joint_96, &ticket_16, self.config.xor_mode)?;

        // : skip/open server padding body (`srv_pad_len`, already includes 16B tag, nonce=3) lazily on first read.
        Ok(Box::new(
            VlessEncryptedStream::new(
                stream,
                s2c_aead,
                s2c_nonce,
                s2c_hdr_xor,
                c2s_aead,
                [0u8; 12],
                c2s_hdr_xor,
                BytesMut::new(),
                BytesMut::new(),
                Some(PendingClientReadState::OneRttSkipServerPadding {
                    pad_len: srv_pad_len,
                    buf: BytesMut::with_capacity(srv_pad_len),
                }),
            )
            .with_direct_control(direct_ctrl),
        ))
    }

    async fn connect_0rtt(
        &self,
        stream: BoxStream,
        client_iv: [u8; 16],
        mut flight: BytesMut,
        nfs_key: [u8; 32],
        ticket: CachedClientTicket,
        direct_ctrl: Option<Arc<VisionDirectControl>>,
    ) -> Result<BoxStream> {
        let early_aead = derive_vless_aead(AeadCipherKind::Aes256Gcm, &client_iv, &nfs_key)?;
        let mut early_nonce = [0u8; 12];

        // `..`: append `AEAD(nonce=1, 0x0020)` (18B) + `AEAD(nonce=2, ticket_16)` (32B).
        let len_hdr = aead_seal_next_nonce(&early_aead, &mut early_nonce, &0x0020u16.to_be_bytes())?;
        flight.extend_from_slice(&len_hdr);
        let ticket_ct = aead_seal_next_nonce(&early_aead, &mut early_nonce, &ticket.ticket_16)?;
        let ticket_ct_32: [u8; 32] = ticket_ct
            .as_slice()
            .try_into()
            .expect("16B plaintext + 16B tag == 32B");
        flight.extend_from_slice(&ticket_ct_32);

        // `..`: joint_96 = ticket_eph_ss_64 || nfs_key_32.
        let mut joint_96 = [0u8; 96];
        joint_96[..64].copy_from_slice(&ticket.eph_ss_64);
        joint_96[64..].copy_from_slice(&nfs_key);

        //  /: C2S AEAD uses `ticket_ct_32`; C2S header XOR uses `client_iv`.
        let c2s_aead = derive_vless_aead(AeadCipherKind::Aes256Gcm, &ticket_ct_32, &joint_96)?;
        let c2s_hdr_xor = derive_vless_hdr_xor(&joint_96, &client_iv, self.config.xor_mode)?;
        let placeholder_s2c = derive_vless_aead(AeadCipherKind::Aes256Gcm, &client_iv, &joint_96)?;

        //  /: coalesce 0-RTT handshake prefix with first outbound record;
        // read 16B `server_iv` lazily on first `poll_read` to initialize S2C cipher.
        Ok(Box::new(
            VlessEncryptedStream::new(
                stream,
                placeholder_s2c,
                [0u8; 12],
                None,
                c2s_aead,
                [0u8; 12],
                c2s_hdr_xor,
                BytesMut::new(),
                flight,
                Some(PendingClientReadState::ZeroRttServerRandom {
                    joint_96,
                    cipher_kind: AeadCipherKind::Aes256Gcm,
                    use_random_xor: self.config.xor_mode.obfuscates_record_headers(),
                    buf: BytesMut::with_capacity(64),
                }),
            )
            .with_direct_control(direct_ctrl),
        ))
    }
}
