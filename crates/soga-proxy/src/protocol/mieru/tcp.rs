use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use anyhow::{Result, bail};
use bytes::Bytes;
use parking_lot::Mutex;
use soga_crypto::AeadCipher;
use soga_crypto::aead::{AEAD_TAG_LEN, increment_nonce_be};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::protocol::mieru::entropy::{LowEntropyMode, MAX_MIERU_PDU, TrafficPattern};
use crate::protocol::mieru::secret::{MIERU_NONCE_LEN, generate_tagged_nonce};
use crate::protocol::mieru::segment::{
    DecodedSegment, MIERU_HEADER_WIRE_LEN, ProtocolType, SegmentMetadata, open_segment_payload,
    seal_stream_segment,
};
use crate::protocol::mieru::stream::{
    LogicalStreamHandle, MIERU_WRITE_CHANNEL_CAP, MieruLogicalStream, StreamWriteEvent,
};
use crate::protocol::mieru::tunnel::accept_mieru_session_stream;
use crate::{BoxStream, ConnectionMeta, InboundOutcome};

#[inline]
pub(crate) fn now_unix_secs() -> u64 {
    soga_common::ntp::now_secs()
}

/// Reads the remainder of an already-header-decrypted Mieru TCP segment (`prefix_pad + encrypted_payload + suffix_pad`).
///
/// `read_nonce` MUST already have been incremented once past the nonce that decrypted `meta`.
pub async fn read_tcp_segment_after_header<R>(
    reader: &mut R,
    cipher: &AeadCipher,
    read_nonce: &mut [u8; MIERU_NONCE_LEN],
    meta: SegmentMetadata,
) -> Result<DecodedSegment>
where
    R: AsyncRead + Unpin + ?Sized,
{
    if meta.protocol.is_data_or_ack() && meta.prefix_padding_len > 0 {
        let mut discard = vec![0u8; usize::from(meta.prefix_padding_len)];
        reader.read_exact(&mut discard).await?;
    }

    let payload = if meta.payload_len > 0 {
        let enc_total = usize::from(meta.payload_len) + AEAD_TAG_LEN;
        let mut enc_buf = vec![0u8; enc_total];
        reader.read_exact(&mut enc_buf).await?;
        let payload_nonce = *read_nonce;
        increment_nonce_be(read_nonce);
        open_segment_payload(cipher, &payload_nonce, &meta, &enc_buf)?
    } else {
        Bytes::new()
    };

    if meta.suffix_padding_len > 0 {
        let mut discard = vec![0u8; usize::from(meta.suffix_padding_len)];
        reader.read_exact(&mut discard).await?;
    }

    Ok(DecodedSegment { meta, payload })
}

/// Reads a full subsequent Mieru TCP segment (`48B EncHeader + body`).
pub async fn read_next_tcp_segment<R>(
    reader: &mut R,
    cipher: &AeadCipher,
    read_nonce: &mut [u8; MIERU_NONCE_LEN],
) -> Result<DecodedSegment>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let mut enc_hdr = [0u8; MIERU_HEADER_WIRE_LEN];
    reader.read_exact(&mut enc_hdr).await?;

    let hdr_nonce = *read_nonce;
    increment_nonce_be(read_nonce);

    let plain_hdr = cipher.open_in_place(&hdr_nonce, &[], &mut enc_hdr)?;
    let meta = SegmentMetadata::unmarshal_at(plain_hdr, now_unix_secs())?;
    read_tcp_segment_after_header(reader, cipher, read_nonce, meta).await
}

enum TcpWriterCmd {
    Control {
        meta: SegmentMetadata,
        payload: Bytes,
    },
    Data {
        session_id: u32,
        seq: u32,
        is_server: bool,
        payload: Bytes,
    },
    Shutdown,
}

struct SessionEntry {
    handle: LogicalStreamHandle,
    tx_seq: Arc<AtomicU32>,
    open_waiter: Option<oneshot::Sender<Result<()>>>,
    local_write_closed: bool,
    peer_closed: bool,
}

/// Spawns a server-side Mieru v3 TCP multiplexed underlay loop after the first 72-byte
/// (`24B Nonce + 48B Header`) handshake prefix has been authenticated.
#[allow(clippy::too_many_arguments)]
pub fn spawn_server_tcp_underlay(
    conn: BoxStream,
    cipher: Arc<AeadCipher>,
    read_nonce: [u8; MIERU_NONCE_LEN],
    first_meta: SegmentMetadata,
    username: String,
    pattern: Option<Arc<TrafficPattern>>,
    base_meta: ConnectionMeta,
    outcomes_tx: mpsc::Sender<InboundOutcome>,
) {
    spawn_server_tcp_underlay_with_cancel(
        conn,
        cipher,
        read_nonce,
        first_meta,
        username,
        pattern,
        base_meta,
        outcomes_tx,
        None,
    );
}

/// Spawns a server-side Mieru v3 TCP multiplexed underlay loop bound to an optional per-user
/// [`CancellationToken`] so user deletion or credential rotation immediately closes the outer TCP connection.
#[allow(clippy::too_many_arguments)]
pub fn spawn_server_tcp_underlay_with_cancel(
    conn: BoxStream,
    cipher: Arc<AeadCipher>,
    mut read_nonce: [u8; MIERU_NONCE_LEN],
    first_meta: SegmentMetadata,
    username: String,
    pattern: Option<Arc<TrafficPattern>>,
    base_meta: ConnectionMeta,
    outcomes_tx: mpsc::Sender<InboundOutcome>,
    user_cancel: Option<CancellationToken>,
) {
    let sessions: Arc<Mutex<HashMap<u32, SessionEntry>>> = Arc::new(Mutex::new(HashMap::new()));
    let client_uses_low_entropy = Arc::new(AtomicBool::new(first_meta.protocol.is_low_entropy()));
    let closed = Arc::new(AtomicBool::new(false));
    let conn_cancel = match user_cancel {
        Some(tok) => tok.child_token(),
        None => CancellationToken::new(),
    };

    let (writer_tx, mut writer_rx) = mpsc::channel::<TcpWriterCmd>(MIERU_WRITE_CHANNEL_CAP);
    let (stream_ev_tx, mut stream_ev_rx) =
        mpsc::channel::<StreamWriteEvent>(MIERU_WRITE_CHANNEL_CAP);
    let (mut reader, mut writer) = tokio::io::split(conn);

    // Bridge logical stream Data/Close events into serialized underlay segments with real backpressure
    {
        let sessions_bridge = Arc::clone(&sessions);
        let writer_tx_bridge = writer_tx.clone();
        let cancel_bridge = conn_cancel.clone();
        tokio::spawn(async move {
            loop {
                let ev = tokio::select! {
                    _ = cancel_bridge.cancelled() => break,
                    maybe_ev = stream_ev_rx.recv() => match maybe_ev {
                        Some(ev) => ev,
                        None => break,
                    },
                };
                match ev {
                    StreamWriteEvent::Data {
                        session_id,
                        payload,
                    } => {
                        let seq_opt = sessions_bridge.lock().get(&session_id).and_then(|s| {
                            (!s.local_write_closed)
                                .then(|| s.tx_seq.fetch_add(1, Ordering::Relaxed))
                        });
                        if let Some(seq) = seq_opt {
                            tokio::select! {
                                _ = cancel_bridge.cancelled() => break,
                                res = writer_tx_bridge.send(TcpWriterCmd::Data {
                                    session_id,
                                    seq,
                                    is_server: true,
                                    payload,
                                }) => {
                                    if res.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    StreamWriteEvent::HalfClose { session_id } => {
                        let ctrl_opt = {
                            let mut guard = sessions_bridge.lock();
                            if let Some(entry) = guard.get_mut(&session_id)
                                && !entry.local_write_closed
                            {
                                entry.local_write_closed = true;
                                let seq = entry.tx_seq.fetch_add(1, Ordering::Relaxed);
                                let proto = if entry.peer_closed {
                                    ProtocolType::CloseSessionResponse
                                } else {
                                    ProtocolType::CloseSessionRequest
                                };
                                if entry.peer_closed {
                                    guard.remove(&session_id);
                                }
                                Some((proto, seq))
                            } else {
                                None
                            }
                        };
                        if let Some((proto, seq)) = ctrl_opt {
                            let meta = SegmentMetadata::new_session_ctrl(
                                proto,
                                session_id,
                                seq,
                                now_unix_secs(),
                            );
                            tokio::select! {
                                _ = cancel_bridge.cancelled() => break,
                                res = writer_tx_bridge.send(TcpWriterCmd::Control {
                                    meta,
                                    payload: Bytes::new(),
                                }) => {
                                    if res.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    StreamWriteEvent::Close { session_id } => {
                        let removed = sessions_bridge.lock().remove(&session_id);
                        if let Some(entry) = removed
                            && !entry.local_write_closed
                        {
                            let seq = entry.tx_seq.fetch_add(1, Ordering::Relaxed);
                            let proto = if entry.peer_closed {
                                ProtocolType::CloseSessionResponse
                            } else {
                                ProtocolType::CloseSessionRequest
                            };
                            let meta = SegmentMetadata::new_session_ctrl(
                                proto,
                                session_id,
                                seq,
                                now_unix_secs(),
                            );
                            tokio::select! {
                                _ = cancel_bridge.cancelled() => break,
                                res = writer_tx_bridge.send(TcpWriterCmd::Control {
                                    meta,
                                    payload: Bytes::new(),
                                }) => {
                                    if res.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
    }

    // Dedicated TCP frame writer task (prevents bidirectional TCP send-buffer deadlock!)
    {
        let cipher_w = Arc::clone(&cipher);
        let pattern_w = pattern.clone();
        let low_ent_flag = Arc::clone(&client_uses_low_entropy);
        let closed_w = Arc::clone(&closed);
        let cancel_w = conn_cancel.clone();
        tokio::spawn(async move {
            let mut write_nonce =
                generate_tagged_nonce(Some(username.as_bytes()), pattern_w.as_deref());
            let mut is_first_frame = true;

            loop {
                let cmd = tokio::select! {
                    _ = cancel_w.cancelled() => break,
                    maybe_cmd = writer_rx.recv() => match maybe_cmd {
                        Some(c) => c,
                        None => break,
                    },
                };
                let frame_res = match cmd {
                    TcpWriterCmd::Control { meta, payload } => seal_stream_segment(
                        &cipher_w,
                        &mut write_nonce,
                        is_first_frame,
                        meta,
                        &payload,
                        pattern_w.as_deref(),
                        false,
                    ),
                    TcpWriterCmd::Data {
                        session_id,
                        seq,
                        is_server,
                        payload,
                    } => {
                        let proto = if is_server {
                            ProtocolType::DataServerToClient
                        } else {
                            ProtocolType::DataClientToServer
                        };
                        let meta = SegmentMetadata::new_data(
                            proto,
                            session_id,
                            seq,
                            0,
                            4096,
                            now_unix_secs(),
                        );
                        let allow_low_ent = low_ent_flag.load(Ordering::Acquire);
                        seal_stream_segment(
                            &cipher_w,
                            &mut write_nonce,
                            is_first_frame,
                            meta,
                            &payload,
                            pattern_w.as_deref(),
                            allow_low_ent,
                        )
                    }
                    TcpWriterCmd::Shutdown => break,
                };

                is_first_frame = false;
                match frame_res {
                    Ok(bytes) => {
                        if writer.write_all(&bytes).await.is_err()
                            || writer.flush().await.is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }

            closed_w.store(true, Ordering::Release);
            cancel_w.cancel();
            let _ = writer.shutdown().await;
        });
    }

    // Dedicated TCP frame reader task
    tokio::spawn(async move {
        let max_frag = pattern
            .as_deref()
            .map(TrafficPattern::max_data_fragment)
            .unwrap_or(MAX_MIERU_PDU);

        let first_seg = tokio::select! {
            _ = conn_cancel.cancelled() => {
                closed.store(true, Ordering::Release);
                let remaining: HashMap<u32, SessionEntry> = std::mem::take(&mut *sessions.lock());
                for (_, entry) in remaining {
                    entry.handle.mark_closed();
                }
                let _ = writer_tx.try_send(TcpWriterCmd::Shutdown);
                return;
            }
            res = read_tcp_segment_after_header(&mut reader, &cipher, &mut read_nonce, first_meta) => match res {
                Ok(seg) => seg,
                Err(_) => {
                    closed.store(true, Ordering::Release);
                    conn_cancel.cancel();
                    let _ = writer_tx.try_send(TcpWriterCmd::Shutdown);
                    return;
                }
            }
        };

        let mut next_seg = Some(first_seg);
        loop {
            if closed.load(Ordering::Acquire) || conn_cancel.is_cancelled() {
                break;
            }
            let seg = match next_seg.take() {
                Some(s) => s,
                None => {
                    let read_res = tokio::select! {
                        _ = conn_cancel.cancelled() => break,
                        res = read_next_tcp_segment(&mut reader, &cipher, &mut read_nonce) => res,
                    };
                    match read_res {
                        Ok(s) => s,
                        Err(_) => break,
                    }
                }
            };

            let sid = seg.meta.session_id;
            match seg.meta.protocol {
                ProtocolType::OpenSessionRequest => {
                    if sid == 0 {
                        break;
                    }
                    let tx_seq = Arc::new(AtomicU32::new(0));
                    let (logical_stream, handle) =
                        MieruLogicalStream::pair(sid, max_frag, stream_ev_tx.clone());

                    let inserted = {
                        let mut guard = sessions.lock();
                        if guard.contains_key(&sid) {
                            false
                        } else {
                            guard.insert(
                                sid,
                                SessionEntry {
                                    handle: handle.clone(),
                                    tx_seq: Arc::clone(&tx_seq),
                                    open_waiter: None,
                                    local_write_closed: false,
                                    peer_closed: false,
                                },
                            );
                            true
                        }
                    };
                    if !inserted {
                        continue;
                    }

                    // Send OpenSessionResponse immediately through bounded writer queue
                    let resp_seq = tx_seq.fetch_add(1, Ordering::Relaxed);
                    let resp_meta = SegmentMetadata::new_session_ctrl(
                        ProtocolType::OpenSessionResponse,
                        sid,
                        resp_seq,
                        now_unix_secs(),
                    );
                    let send_res = tokio::select! {
                        _ = conn_cancel.cancelled() => break,
                        res = writer_tx.send(TcpWriterCmd::Control {
                            meta: resp_meta,
                            payload: Bytes::new(),
                        }) => res,
                    };
                    if send_res.is_err() {
                        break;
                    }

                    if !seg.payload.is_empty() {
                        tokio::select! {
                            _ = conn_cancel.cancelled() => break,
                            _ = handle.deliver(seg.payload) => {}
                        }
                    }

                    let session_meta = base_meta.clone();
                    let outcomes_clone = outcomes_tx.clone();
                    let cancel_sub = conn_cancel.clone();
                    tokio::spawn(async move {
                        let accept_res = tokio::select! {
                            _ = cancel_sub.cancelled() => return,
                            res = accept_mieru_session_stream(logical_stream, session_meta) => res,
                        };
                        if let Ok(outcome) = accept_res {
                            tokio::select! {
                                _ = cancel_sub.cancelled() => {}
                                _ = outcomes_clone.send(outcome) => {}
                            }
                        }
                    });
                }
                ProtocolType::DataClientToServer | ProtocolType::DataClientToServerLowEntropy => {
                    if seg.meta.protocol == ProtocolType::DataClientToServerLowEntropy {
                        client_uses_low_entropy.store(true, Ordering::Release);
                    }
                    let handle_opt = sessions.lock().get(&sid).and_then(|e| {
                        (!e.peer_closed).then(|| e.handle.clone())
                    });
                    if let Some(handle) = handle_opt {
                        if !seg.payload.is_empty() {
                            tokio::select! {
                                _ = conn_cancel.cancelled() => break,
                                _ = handle.deliver(seg.payload) => {}
                            }
                        }
                    } else {
                        let close_meta = SegmentMetadata::new_session_ctrl(
                            ProtocolType::CloseSessionRequest,
                            sid,
                            seg.meta.unack_seq,
                            now_unix_secs(),
                        );
                        tokio::select! {
                            _ = conn_cancel.cancelled() => break,
                            _ = writer_tx.send(TcpWriterCmd::Control {
                                meta: close_meta,
                                payload: Bytes::new(),
                            }) => {}
                        }
                    }
                }
                ProtocolType::CloseSessionRequest => {
                    let resp_seq_opt = {
                        let mut guard = sessions.lock();
                        if let Some(entry) = guard.get_mut(&sid) {
                            entry.handle.mark_remote_closed();
                            entry.peer_closed = true;
                            if entry.local_write_closed {
                                let seq = entry.tx_seq.fetch_add(1, Ordering::Relaxed);
                                guard.remove(&sid);
                                Some(seq)
                            } else {
                                None
                            }
                        } else {
                            Some(0)
                        }
                    };
                    if let Some(seq) = resp_seq_opt {
                        let resp = SegmentMetadata::new_session_ctrl(
                            ProtocolType::CloseSessionResponse,
                            sid,
                            seq,
                            now_unix_secs(),
                        );
                        tokio::select! {
                            _ = conn_cancel.cancelled() => break,
                            _ = writer_tx.send(TcpWriterCmd::Control {
                                meta: resp,
                                payload: Bytes::new(),
                            }) => {}
                        }
                    }
                }
                ProtocolType::CloseSessionResponse => {
                    if let Some(entry) = sessions.lock().remove(&sid) {
                        entry.handle.mark_remote_closed();
                    }
                }
                ProtocolType::AckClientToServer => {}
                ProtocolType::CloseConnRequest | ProtocolType::CloseConnResponse => break,
                _ => break,
            }
        }

        closed.store(true, Ordering::Release);
        conn_cancel.cancel();
        let remaining: HashMap<u32, SessionEntry> = std::mem::take(&mut *sessions.lock());
        for (_, entry) in remaining {
            entry.handle.mark_closed();
        }
        let _ = writer_tx.try_send(TcpWriterCmd::Shutdown);
    });
}

/// Client-side multiplexed Mieru v3 TCP underlay connection.
pub struct MieruClientTcpUnderlay {
    next_session_id: AtomicU32,
    sessions: Arc<Mutex<HashMap<u32, SessionEntry>>>,
    writer_tx: mpsc::Sender<TcpWriterCmd>,
    stream_ev_tx: mpsc::Sender<StreamWriteEvent>,
    closed: Arc<AtomicBool>,
    cancel: CancellationToken,
    max_fragment: usize,
}

impl MieruClientTcpUnderlay {
    pub fn connect(
        conn: BoxStream,
        cipher: Arc<AeadCipher>,
        username: String,
        pattern: Option<Arc<TrafficPattern>>,
    ) -> Arc<Self> {
        let sessions: Arc<Mutex<HashMap<u32, SessionEntry>>> = Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();
        let (writer_tx, mut writer_rx) = mpsc::channel::<TcpWriterCmd>(MIERU_WRITE_CHANNEL_CAP);
        let (stream_ev_tx, mut stream_ev_rx) =
            mpsc::channel::<StreamWriteEvent>(MIERU_WRITE_CHANNEL_CAP);
        let (mut reader, mut writer) = tokio::io::split(conn);

        let max_fragment = pattern
            .as_deref()
            .map(TrafficPattern::max_data_fragment)
            .unwrap_or(MAX_MIERU_PDU);

        // Stream event bridge
        {
            let sessions_bridge = Arc::clone(&sessions);
            let writer_tx_bridge = writer_tx.clone();
            let cancel_bridge = cancel.clone();
            tokio::spawn(async move {
                loop {
                    let ev = tokio::select! {
                        _ = cancel_bridge.cancelled() => break,
                        maybe_ev = stream_ev_rx.recv() => match maybe_ev {
                            Some(ev) => ev,
                            None => break,
                        },
                    };
                    match ev {
                        StreamWriteEvent::Data {
                            session_id,
                            payload,
                        } => {
                            let seq_opt = sessions_bridge.lock().get(&session_id).and_then(|s| {
                                (!s.local_write_closed)
                                    .then(|| s.tx_seq.fetch_add(1, Ordering::Relaxed))
                            });
                            if let Some(seq) = seq_opt {
                                tokio::select! {
                                    _ = cancel_bridge.cancelled() => break,
                                    res = writer_tx_bridge.send(TcpWriterCmd::Data {
                                        session_id,
                                        seq,
                                        is_server: false,
                                        payload,
                                    }) => {
                                        if res.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        StreamWriteEvent::HalfClose { session_id } => {
                            let ctrl_opt = {
                                let mut guard = sessions_bridge.lock();
                                if let Some(entry) = guard.get_mut(&session_id)
                                    && !entry.local_write_closed
                                {
                                    entry.local_write_closed = true;
                                    let seq = entry.tx_seq.fetch_add(1, Ordering::Relaxed);
                                    let proto = if entry.peer_closed {
                                        ProtocolType::CloseSessionResponse
                                    } else {
                                        ProtocolType::CloseSessionRequest
                                    };
                                    if entry.peer_closed {
                                        guard.remove(&session_id);
                                    }
                                    Some((proto, seq))
                                } else {
                                    None
                                }
                            };
                            if let Some((proto, seq)) = ctrl_opt {
                                let meta = SegmentMetadata::new_session_ctrl(
                                    proto,
                                    session_id,
                                    seq,
                                    now_unix_secs(),
                                );
                                tokio::select! {
                                    _ = cancel_bridge.cancelled() => break,
                                    res = writer_tx_bridge.send(TcpWriterCmd::Control {
                                        meta,
                                        payload: Bytes::new(),
                                    }) => {
                                        if res.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        StreamWriteEvent::Close { session_id } => {
                            let removed = sessions_bridge.lock().remove(&session_id);
                            if let Some(entry) = removed
                                && !entry.local_write_closed
                            {
                                let seq = entry.tx_seq.fetch_add(1, Ordering::Relaxed);
                                let proto = if entry.peer_closed {
                                    ProtocolType::CloseSessionResponse
                                } else {
                                    ProtocolType::CloseSessionRequest
                                };
                                let meta = SegmentMetadata::new_session_ctrl(
                                    proto,
                                    session_id,
                                    seq,
                                    now_unix_secs(),
                                );
                                tokio::select! {
                                    _ = cancel_bridge.cancelled() => break,
                                    res = writer_tx_bridge.send(TcpWriterCmd::Control {
                                        meta,
                                        payload: Bytes::new(),
                                    }) => {
                                        if res.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            });
        }

        // Client writer task
        {
            let cipher_w = Arc::clone(&cipher);
            let pattern_w = pattern.clone();
            let closed_w = Arc::clone(&closed);
            let cancel_w = cancel.clone();
            tokio::spawn(async move {
                let mut write_nonce =
                    generate_tagged_nonce(Some(username.as_bytes()), pattern_w.as_deref());
                let mut is_first_frame = true;
                let use_low_entropy = pattern_w
                    .as_deref()
                    .map(|p| p.low_entropy_mode != LowEntropyMode::Off)
                    .unwrap_or(false);

                loop {
                    let cmd = tokio::select! {
                        _ = cancel_w.cancelled() => break,
                        maybe_cmd = writer_rx.recv() => match maybe_cmd {
                            Some(c) => c,
                            None => break,
                        },
                    };
                    let frame_res = match cmd {
                        TcpWriterCmd::Control { meta, payload } => seal_stream_segment(
                            &cipher_w,
                            &mut write_nonce,
                            is_first_frame,
                            meta,
                            &payload,
                            pattern_w.as_deref(),
                            false,
                        ),
                        TcpWriterCmd::Data {
                            session_id,
                            seq,
                            payload,
                            ..
                        } => {
                            let meta = SegmentMetadata::new_data(
                                ProtocolType::DataClientToServer,
                                session_id,
                                seq,
                                0,
                                4096,
                                now_unix_secs(),
                            );
                            seal_stream_segment(
                                &cipher_w,
                                &mut write_nonce,
                                is_first_frame,
                                meta,
                                &payload,
                                pattern_w.as_deref(),
                                use_low_entropy,
                            )
                        }
                        TcpWriterCmd::Shutdown => break,
                    };

                    is_first_frame = false;
                    match frame_res {
                        Ok(bytes) => {
                            if writer.write_all(&bytes).await.is_err()
                                || writer.flush().await.is_err()
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                closed_w.store(true, Ordering::Release);
                cancel_w.cancel();
                let _ = writer.shutdown().await;
            });
        }

        // Client reader task (reads server's initial 24B nonce on first server response frame!)
        {
            let cipher_r = Arc::clone(&cipher);
            let sessions_r = Arc::clone(&sessions);
            let writer_tx_r = writer_tx.clone();
            let closed_r = Arc::clone(&closed);
            let cancel_r = cancel.clone();
            tokio::spawn(async move {
                let mut read_nonce = [0u8; MIERU_NONCE_LEN];
                if reader.read_exact(&mut read_nonce).await.is_err() {
                    closed_r.store(true, Ordering::Release);
                    cancel_r.cancel();
                    let _ = writer_tx_r.try_send(TcpWriterCmd::Shutdown);
                    return;
                }

                // First server segment header uses server's `read_nonce` directly, then increments!
                let mut first_hdr = [0u8; MIERU_HEADER_WIRE_LEN];
                if reader.read_exact(&mut first_hdr).await.is_err() {
                    closed_r.store(true, Ordering::Release);
                    cancel_r.cancel();
                    let _ = writer_tx_r.try_send(TcpWriterCmd::Shutdown);
                    return;
                }
                let hdr_nonce0 = read_nonce;
                increment_nonce_be(&mut read_nonce);

                let Ok(plain_hdr0) = cipher_r.open_in_place(&hdr_nonce0, &[], &mut first_hdr)
                else {
                    closed_r.store(true, Ordering::Release);
                    cancel_r.cancel();
                    let _ = writer_tx_r.try_send(TcpWriterCmd::Shutdown);
                    return;
                };
                let Ok(meta0) = SegmentMetadata::unmarshal_at(plain_hdr0, now_unix_secs()) else {
                    closed_r.store(true, Ordering::Release);
                    cancel_r.cancel();
                    let _ = writer_tx_r.try_send(TcpWriterCmd::Shutdown);
                    return;
                };
                let Ok(seg0) =
                    read_tcp_segment_after_header(&mut reader, &cipher_r, &mut read_nonce, meta0)
                        .await
                else {
                    closed_r.store(true, Ordering::Release);
                    cancel_r.cancel();
                    let _ = writer_tx_r.try_send(TcpWriterCmd::Shutdown);
                    return;
                };

                let mut pending = Some(seg0);
                loop {
                    let seg = match pending.take() {
                        Some(s) => s,
                        None => {
                            match read_next_tcp_segment(&mut reader, &cipher_r, &mut read_nonce)
                                .await
                            {
                                Ok(s) => s,
                                Err(_) => break,
                            }
                        }
                    };

                    let sid = seg.meta.session_id;
                    match seg.meta.protocol {
                        ProtocolType::OpenSessionResponse => {
                            let (waiter, handle_opt) = {
                                let mut guard = sessions_r.lock();
                                if let Some(entry) = guard.get_mut(&sid) {
                                    (entry.open_waiter.take(), Some(entry.handle.clone()))
                                } else {
                                    (None, None)
                                }
                            };
                            if let Some(w) = waiter {
                                if seg.meta.status == 0 {
                                    let _ = w.send(Ok(()));
                                } else {
                                    let _ = w.send(Err(anyhow::anyhow!(
                                        "mieru server rejected session {sid} (status={})",
                                        seg.meta.status
                                    )));
                                }
                            }
                            if let Some(h) = handle_opt {
                                if !seg.payload.is_empty() {
                                    let _ = h.deliver(seg.payload).await;
                                }
                            }
                        }
                        ProtocolType::DataServerToClient
                        | ProtocolType::DataServerToClientLowEntropy => {
                            let handle_opt = sessions_r.lock().get(&sid).and_then(|e| {
                                (!e.peer_closed).then(|| e.handle.clone())
                            });
                            if let Some(h) = handle_opt {
                                if !seg.payload.is_empty() {
                                    let _ = h.deliver(seg.payload).await;
                                }
                            }
                        }
                        ProtocolType::CloseSessionRequest => {
                            let resp_seq_opt = {
                                let mut guard = sessions_r.lock();
                                if let Some(entry) = guard.get_mut(&sid) {
                                    entry.handle.mark_remote_closed();
                                    entry.peer_closed = true;
                                    if entry.local_write_closed {
                                        let seq = entry.tx_seq.fetch_add(1, Ordering::Relaxed);
                                        guard.remove(&sid);
                                        Some(seq)
                                    } else {
                                        None
                                    }
                                } else {
                                    Some(0)
                                }
                            };
                            if let Some(seq) = resp_seq_opt {
                                let resp = SegmentMetadata::new_session_ctrl(
                                    ProtocolType::CloseSessionResponse,
                                    sid,
                                    seq,
                                    now_unix_secs(),
                                );
                                let _ = writer_tx_r
                                    .send(TcpWriterCmd::Control {
                                        meta: resp,
                                        payload: Bytes::new(),
                                    })
                                    .await;
                            }
                        }
                        ProtocolType::CloseSessionResponse => {
                            if let Some(entry) = sessions_r.lock().remove(&sid) {
                                entry.handle.mark_remote_closed();
                            }
                        }
                        ProtocolType::AckServerToClient => {}
                        _ => break,
                    }
                }

                closed_r.store(true, Ordering::Release);
                cancel_r.cancel();
                let remaining: HashMap<u32, SessionEntry> =
                    std::mem::take(&mut *sessions_r.lock());
                for (_, entry) in remaining {
                    entry.handle.mark_closed();
                }
                let _ = writer_tx_r.try_send(TcpWriterCmd::Shutdown);
            });
        }

        Arc::new(Self {
            next_session_id: AtomicU32::new(1),
            sessions,
            writer_tx,
            stream_ev_tx,
            closed,
            cancel,
            max_fragment,
        })
    }

    pub fn is_healthy(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && self.sessions.lock().len() < 256
    }

    /// Opens a new logical session (`OpenSessionRequest` -> awaits `OpenSessionResponse`).
    pub async fn open_session(&self) -> Result<MieruLogicalStream> {
        if self.closed.load(Ordering::Acquire) {
            bail!("mieru tcp underlay is closed");
        }
        let sid = loop {
            let candidate = self.next_session_id.fetch_add(1, Ordering::Relaxed);
            if candidate != 0 {
                break candidate;
            }
        };

        let tx_seq = Arc::new(AtomicU32::new(0));
        let (stream, handle) =
            MieruLogicalStream::pair(sid, self.max_fragment, self.stream_ev_tx.clone());
        let (open_tx, open_rx) = oneshot::channel();

        self.sessions.lock().insert(
            sid,
            SessionEntry {
                handle,
                tx_seq: Arc::clone(&tx_seq),
                open_waiter: Some(open_tx),
                local_write_closed: false,
                peer_closed: false,
            },
        );

        let open_seq = tx_seq.fetch_add(1, Ordering::Relaxed);
        let open_meta = SegmentMetadata::new_session_ctrl(
            ProtocolType::OpenSessionRequest,
            sid,
            open_seq,
            now_unix_secs(),
        );
        if self
            .writer_tx
            .send(TcpWriterCmd::Control {
                meta: open_meta,
                payload: Bytes::new(),
            })
            .await
            .is_err()
        {
            self.sessions.lock().remove(&sid);
            bail!("mieru tcp underlay writer closed");
        }

        open_rx
            .await
            .map_err(|_| anyhow::anyhow!("mieru tcp underlay closed during open_session"))??;
        Ok(stream)
    }
}

impl Drop for MieruClientTcpUnderlay {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
    }
}
