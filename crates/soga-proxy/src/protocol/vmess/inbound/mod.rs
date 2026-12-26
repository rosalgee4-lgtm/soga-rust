pub mod md5_auth;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use arc_swap::ArcSwap;
use bytes::BytesMut;
use parking_lot::Mutex;
use smallvec::SmallVec;
use soga_crypto::replay::ShardedBloomReplayFilter;
use tokio::io::AsyncReadExt;
use tokio::sync::oneshot;

use self::md5_auth::Md5AuthTable;
use super::header::{
    decode_aead_request_header_with_prefix, decode_legacy_md5_request_header, unix_timestamp_secs,
};
use super::stream::{VmessStream, VmessUdpDatagram};
use super::{
    DEFAULT_AUTH_TIME_SKEW_SECS, VmessAuthMode, VmessCommand, VmessUserEntry, cmd_key_from_uuid,
};
use crate::candidates::{
    BanConfig, BanTracker, InflightIpMap, InflightLeaderState, InflightRole,
    TRIAL_CANCEL_POLL_STRIDE, TRIAL_QUEUE_DEADLINE, global_trial_semaphore, is_uid_excluded,
    recv_inflight_leader_state,
};
use crate::drain::drain_until_eof;
use crate::ip_cache::IpUserCache;
use crate::prefixed::PrefixedStream;
use crate::{
    BoxFuture, BoxStream, ConnectionMeta, InboundOutcome, InboundProtocolHandler, ProxyUser,
    TargetAddr, canonical_ip,
};

#[derive(Clone, Debug)]
pub struct VmessInboundConfig {
    pub auth_mode: VmessAuthMode,
    pub fallback: Option<TargetAddr>,
    pub reduce_memory: bool,
    pub max_alter_id: u16,
    pub time_skew_secs: i64,
    pub invalid_access: crate::candidates::BanConfig,
    pub ip_cache: Option<Arc<crate::ip_cache::IpUserCache>>,
}

impl Default for VmessInboundConfig {
    fn default() -> Self {
        Self {
            auth_mode: VmessAuthMode::Auto,
            fallback: None,
            reduce_memory: false,
            max_alter_id: 0,
            time_skew_secs: DEFAULT_AUTH_TIME_SKEW_SECS,
            invalid_access: BanConfig::default(),
            ip_cache: None,
        }
    }
}

#[derive(Default)]
struct VmessUserSnapshot {
    raw_users: Vec<ProxyUser>,
    entries: Vec<Arc<VmessUserEntry>>,
    by_uid: HashMap<u32, Arc<VmessUserEntry>>,
}

impl VmessUserSnapshot {
    fn from_users(users: &[ProxyUser], prev: Option<&Self>) -> Self {
        let mut entries = Vec::with_capacity(users.len());
        let mut by_uid = HashMap::with_capacity(users.len());

        for u in users {
            let Some(uuid) = u.credential.parse_uuid_bytes() else {
                continue;
            };
            let entry = if let Some(prev_snap) = prev
                && let Some(existing) = prev_snap.by_uid.get(&u.id)
                && existing.uuid == uuid
            {
                Arc::clone(existing)
            } else {
                Arc::new(VmessUserEntry::new(u.id, uuid))
            };
            by_uid.insert(u.id, Arc::clone(&entry));
            entries.push(entry);
        }

        Self {
            raw_users: users.to_vec(),
            entries,
            by_uid,
        }
    }
}

/// Multi-user VMess AEAD + Legacy MD5 inbound handler.
pub struct VmessInbound {
    config: VmessInboundConfig,
    users: ArcSwap<VmessUserSnapshot>,
    md5_table: Mutex<Option<Md5AuthTable>>,
    replay_filter: ShardedBloomReplayFilter,
    ip_cache: Arc<IpUserCache>,
    inflight: InflightIpMap,
    ban_tracker: Arc<BanTracker>,
}

enum AeadMatchOutcome {
    Matched(Arc<VmessUserEntry>),
    OverloadedOrCancelled,
    NotMatched,
}

impl VmessInbound {
    pub fn new(config: VmessInboundConfig, initial_users: &[ProxyUser]) -> Self {
        let snap = VmessUserSnapshot::from_users(initial_users, None);
        let ban_tracker = Arc::new(BanTracker::new(config.invalid_access));
        let ip_cache = config
            .ip_cache
            .clone()
            .unwrap_or_else(|| Arc::new(IpUserCache::default()));
        Self {
            config,
            users: ArcSwap::from_pointee(snap),
            md5_table: Mutex::new(None),
            replay_filter: ShardedBloomReplayFilter::with_capacity(65_536),
            ip_cache,
            inflight: InflightIpMap::new(),
            ban_tracker,
        }
    }

    #[inline]
    pub fn is_ip_banned(&self, ip: IpAddr) -> bool {
        self.ban_tracker.is_banned(ip)
    }

    #[inline]
    pub fn ip_cache(&self) -> &Arc<IpUserCache> {
        &self.ip_cache
    }

    fn current_md5_table(&self, snap: &VmessUserSnapshot, now_unix: i64) -> Md5AuthTable {
        // Matches `soga` (`234019-234022`, `..`):
        // - `half_window = 30s` when `reduce_memory == true` (10s refresh interval -> 20..30s window),
        //   `70s` by default when `reduce_memory == false` (or custom `time_skew_secs` if explicitly overridden).
        // - `max_alter_id` is NEVER zeroed when `reduce_memory == true`.
        let half_window: i64 = if self.config.reduce_memory {
            30
        } else if self.config.time_skew_secs != DEFAULT_AUTH_TIME_SKEW_SECS {
            self.config.time_skew_secs.max(30)
        } else {
            70
        };
        let margin = (half_window - 10).max(1) as u64;
        let mut guard = self.md5_table.lock();
        if let Some(existing) = &*guard
            && existing.covers_timestamp(now_unix, margin)
        {
            return existing.clone();
        }
        let built = Md5AuthTable::build(
            &snap.raw_users,
            now_unix - half_window,
            now_unix + half_window + 1,
            self.config.max_alter_id,
        );
        *guard = Some(built.clone());
        built
    }

    /// 8-stage multi-user VMess AEAD `AuthID` trial matcher:
    /// - Stage 4: `IpUserCache::get_hints` 64-UID MRU $O(1)$ stack lookup (supports CGNAT multi-user!)
    /// - Stage 5: `InflightIpMap` same-IP Singleflight Leader/Follower coalescing
    /// - Stage 6 & 7: No-Timer `global_trial_semaphore()` + `queued_at.elapsed() > 5s` check
    /// - Stage 8: `tokio::task::spawn_blocking` full-table scan polling cancel/ban every 50 failed trials
    async fn match_aead_user(
        &self,
        snap: Arc<VmessUserSnapshot>,
        client_ip: IpAddr,
        auth_id: [u8; 16],
        now_unix: i64,
    ) -> AeadMatchOutcome {
        if snap.entries.is_empty() {
            return AeadMatchOutcome::NotMatched;
        }
        let skew = self.config.time_skew_secs;
        let mut excluded_uids: SmallVec<[u32; 8]> = SmallVec::new();

        // Stage 4: Sharded IpUserCache MRU hint O(1) synchronous stack fast-path
        for hint_uid in self.ip_cache.get_hints(client_ip) {
            if is_uid_excluded(hint_uid, &excluded_uids) {
                continue;
            }
            if let Some(entry) = snap.by_uid.get(&hint_uid) {
                if entry.verify_auth_id(&auth_id, now_unix, skew).is_some() {
                    return AeadMatchOutcome::Matched(Arc::clone(entry));
                }
                excluded_uids.push(hint_uid);
            }
        }

        // Stage 5: Same-IP `tokio::sync::watch` singleflight Leader/Follower election
        let mut leader_guard = match self.inflight.acquire_or_subscribe(client_ip) {
            InflightRole::Leader(guard) => Some(guard),
            InflightRole::Follower(mut rx) => match recv_inflight_leader_state(&mut rx).await {
                InflightLeaderState::Exhausted => return AeadMatchOutcome::NotMatched,
                InflightLeaderState::Matched(leader_uid) => {
                    if !is_uid_excluded(leader_uid, &excluded_uids)
                        && let Some(entry) = snap.by_uid.get(&leader_uid)
                    {
                        if entry.verify_auth_id(&auth_id, now_unix, skew).is_some() {
                            return AeadMatchOutcome::Matched(Arc::clone(entry));
                        }
                        excluded_uids.push(leader_uid);
                    }
                    // CGNAT fallback: Leader's UID didn't match this Follower -> fall through to Stage 6!
                    None
                }
                InflightLeaderState::Aborted | InflightLeaderState::Pending => {
                    // Leader aborted/timed out/cancelled -> fall through to Stage 6!
                    None
                }
            },
        };

        // Stage 6 & 7: Acquire CPU-bounded global trial semaphore with NO timer allocation
        let queued_at = Instant::now();
        let permit = match Arc::clone(global_trial_semaphore()).acquire_owned().await {
            Ok(permit) => {
                if queued_at.elapsed() > TRIAL_QUEUE_DEADLINE {
                    drop(permit);
                    if let Some(guard) = leader_guard.take() {
                        guard.finish_aborted();
                    }
                    return AeadMatchOutcome::OverloadedOrCancelled;
                }
                permit
            }
            Err(_) => {
                if let Some(guard) = leader_guard.take() {
                    guard.finish_aborted();
                }
                return AeadMatchOutcome::OverloadedOrCancelled;
            }
        };

        if self.ban_tracker.is_banned(client_ip) {
            drop(permit);
            if let Some(guard) = leader_guard.take() {
                guard.finish_aborted();
            }
            return AeadMatchOutcome::OverloadedOrCancelled;
        }

        // Stage 8: Offload full-table AES-128-ECB + CRC32 scan onto `spawn_blocking`
        let (cancel_probe_tx, _cancel_anchor_rx) = oneshot::channel::<()>();
        let ban_for_worker = Arc::clone(&self.ban_tracker);

        enum VmessScanResult {
            Matched(Arc<VmessUserEntry>),
            Exhausted,
            Cancelled,
        }

        let scan_res = tokio::task::spawn_blocking(move || {
            let mut failed_trials = 0usize;
            for entry in &snap.entries {
                if is_uid_excluded(entry.uid, &excluded_uids) {
                    continue;
                }
                if failed_trials != 0
                    && failed_trials % TRIAL_CANCEL_POLL_STRIDE == 0
                    && (cancel_probe_tx.is_closed() || ban_for_worker.is_banned(client_ip))
                {
                    return VmessScanResult::Cancelled;
                }
                if entry.verify_auth_id(&auth_id, now_unix, skew).is_some() {
                    return VmessScanResult::Matched(Arc::clone(entry));
                }
                failed_trials += 1;
            }
            VmessScanResult::Exhausted
        })
        .await;

        drop(permit);
        match scan_res {
            Ok(VmessScanResult::Matched(entry)) => {
                if let Some(guard) = leader_guard.take() {
                    guard.finish_matched(entry.uid);
                }
                AeadMatchOutcome::Matched(entry)
            }
            Ok(VmessScanResult::Exhausted) => {
                if let Some(guard) = leader_guard.take() {
                    guard.finish_exhausted();
                }
                AeadMatchOutcome::NotMatched
            }
            Ok(VmessScanResult::Cancelled) | Err(_) => {
                if let Some(guard) = leader_guard.take() {
                    guard.finish_aborted();
                }
                AeadMatchOutcome::OverloadedOrCancelled
            }
        }
    }

    async fn fail_or_fallback(
        &self,
        preread: BytesMut,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
    ) -> Result<InboundOutcome> {
        meta.vision_direct_control = None;
        if let Some(fallback_target) = &self.config.fallback {
            meta.is_fallback = true;
            let wrapped = PrefixedStream::boxed(preread.freeze(), stream);
            Ok(InboundOutcome::Fallback {
                stream: wrapped,
                meta,
                fallback_target: fallback_target.clone(),
            })
        } else {
            let _ = drain_until_eof(&mut stream).await;
            Ok(InboundOutcome::Drained)
        }
    }
}

impl InboundProtocolHandler for VmessInbound {
    fn protocol_name(&self) -> &'static str {
        "vmess"
    }

    fn handle_stream<'a>(
        &'a self,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundOutcome>> {
        Box::pin(async move {
            meta.vision_direct_control = None;
            let mut preread = BytesMut::with_capacity(64);
            let client_ip = canonical_ip(meta.effective_client_ip());

            // Pre-handshake AEAD IP ban gate:
            // When AEAD is enabled and `client_ip` is banned, skip AEAD scanning; if MD5 is not
            // allowed either (`VmessAuthMode::Aead`), immediately route to `fail_or_fallback`.
            let aead_banned =
                self.config.auth_mode.allows_aead() && self.ban_tracker.is_banned(client_ip);
            if aead_banned && !self.config.auth_mode.allows_md5() {
                return self.fail_or_fallback(preread, stream, meta).await;
            }

            while preread.len() < 16 {
                let mut tmp = [0u8; 16];
                let n = stream.read(&mut tmp[..16 - preread.len()]).await?;
                if n == 0 {
                    if preread.is_empty() {
                        return Ok(InboundOutcome::Drained);
                    }
                    if self.config.auth_mode.allows_aead() {
                        self.ban_tracker.record_fail(client_ip);
                    }
                    return self.fail_or_fallback(preread, stream, meta).await;
                }
                preread.extend_from_slice(&tmp[..n]);
            }

            let mut auth_header = [0u8; 16];
            auth_header.copy_from_slice(&preread[..16]);

            // Stage 3: Read-only pre-auth replay check
            if self.replay_filter.check_readonly(&auth_header) {
                if self.config.auth_mode.allows_aead() {
                    self.ban_tracker.record_fail(client_ip);
                }
                let _ = drain_until_eof(&mut stream).await;
                return Ok(InboundOutcome::Drained);
            }

            let now_unix = unix_timestamp_secs();
            let snap = self.users.load_full();

            // 1. Try VMess AEAD authentication (`AuthID` AES-128 block + CRC32)
            let mut aead_overloaded_or_cancelled = false;
            if self.config.auth_mode.allows_aead()
                && !aead_banned
                && !self.ban_tracker.is_banned(client_ip)
            {
                match self
                    .match_aead_user(Arc::clone(&snap), client_ip, auth_header, now_unix)
                    .await
                {
                    AeadMatchOutcome::Matched(user_entry) => {
                        let mut len_and_nonce = [0u8; 26];
                        let mut filled = 0usize;
                        while filled < 26 {
                            let n = stream.read(&mut len_and_nonce[filled..]).await?;
                            if n == 0 {
                                self.ban_tracker.record_fail(client_ip);
                                preread.extend_from_slice(&len_and_nonce[..filled]);
                                return self.fail_or_fallback(preread, stream, meta).await;
                            }
                            filled += n;
                        }

                        match decode_aead_request_header_with_prefix(
                            &user_entry.cmd_key,
                            &auth_header,
                            &len_and_nonce,
                            &mut stream,
                        )
                        .await
                        {
                            Ok(req_hdr) => {
                                if !self.replay_filter.insert(&auth_header) {
                                    self.ban_tracker.record_fail(client_ip);
                                    let _ = drain_until_eof(&mut stream).await;
                                    return Ok(InboundOutcome::Drained);
                                }
                                self.ban_tracker.clear(client_ip);
                                self.ip_cache.record(client_ip, user_entry.uid);
                                meta.user_id = Some(user_entry.uid);
                                meta.target = Some(req_hdr.target.clone());

                                return match req_hdr.command {
                                    VmessCommand::Tcp => {
                                        let vmess_stream =
                                            VmessStream::new_server_from_parts(stream, &req_hdr)?;
                                        Ok(InboundOutcome::Stream {
                                            stream: Box::new(vmess_stream),
                                            meta,
                                        })
                                    }
                                    VmessCommand::Mux => {
                                        let vmess_stream =
                                            VmessStream::new_server_from_parts(stream, &req_hdr)?;
                                        Ok(crate::mux::mux_cool::accept_mux_cool(
                                            Box::new(vmess_stream),
                                            meta,
                                        ))
                                    }
                                    VmessCommand::Udp => {
                                        let dgram = VmessUdpDatagram::new_server(stream, &req_hdr)?;
                                        Ok(InboundOutcome::Datagram {
                                            datagram: Box::new(dgram),
                                            meta,
                                        })
                                    }
                                };
                            }
                            Err(_) => {
                                self.ban_tracker.record_fail(client_ip);
                                preread.extend_from_slice(&len_and_nonce);
                                return self.fail_or_fallback(preread, stream, meta).await;
                            }
                        }
                    }
                    AeadMatchOutcome::OverloadedOrCancelled => {
                        aead_overloaded_or_cancelled = true;
                    }
                    AeadMatchOutcome::NotMatched => {}
                }
            }

            // 2. Try Legacy MD5 flat `Vec<u64>` authentication table (`O(log N)`)
            if self.config.auth_mode.allows_md5() {
                let table = self.current_md5_table(&snap, now_unix);
                if let Some(md5_match) = table.lookup(&auth_header) {
                    let base_cmd_key = cmd_key_from_uuid(&md5_match.base_uuid);
                    if let Ok(req_hdr) = decode_legacy_md5_request_header(
                        &base_cmd_key,
                        md5_match.timestamp,
                        &mut stream,
                    )
                    .await
                    {
                        if !self.replay_filter.insert(&auth_header) {
                            let _ = drain_until_eof(&mut stream).await;
                            return Ok(InboundOutcome::Drained);
                        }
                        self.ip_cache.record(client_ip, md5_match.uid);
                        meta.user_id = Some(md5_match.uid);
                        meta.target = Some(req_hdr.target.clone());

                        return match req_hdr.command {
                            VmessCommand::Tcp => {
                                let vmess_stream =
                                    VmessStream::new_server_from_parts(stream, &req_hdr)?;
                                Ok(InboundOutcome::Stream {
                                    stream: Box::new(vmess_stream),
                                    meta,
                                })
                            }
                            VmessCommand::Mux => {
                                let vmess_stream =
                                    VmessStream::new_server_from_parts(stream, &req_hdr)?;
                                Ok(crate::mux::mux_cool::accept_mux_cool(
                                    Box::new(vmess_stream),
                                    meta,
                                ))
                            }
                            VmessCommand::Udp => {
                                let dgram = VmessUdpDatagram::new_server(stream, &req_hdr)?;
                                Ok(InboundOutcome::Datagram {
                                    datagram: Box::new(dgram),
                                    meta,
                                })
                            }
                        };
                    }
                }
            }

            if self.config.auth_mode.allows_aead()
                && !aead_overloaded_or_cancelled
                && !aead_banned
            {
                self.ban_tracker.record_fail(client_ip);
            }
            self.fail_or_fallback(preread, stream, meta).await
        })
    }

    fn update_users(&self, users: &[ProxyUser]) {
        let prev = self.users.load_full();
        let next = VmessUserSnapshot::from_users(users, Some(&prev));
        self.users.store(Arc::new(next));
        *self.md5_table.lock() = None;
    }
}
