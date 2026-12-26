use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use http::{HeaderMap, HeaderValue, StatusCode};
use rand::Rng;
use reqwest::Client;
use serde::Deserialize;
use soga_proxy::canonical_ip;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::access_log::AccessLogRecord;

/// Maximum `AccessLogBatchItem` count submitted per `POST /soga/submitAccessLog` Protobuf chunk
/// ( &: `0x1388` = `5,000`).
pub const SOGA_PANEL_MAX_BATCH_SIZE: usize = 5_000;
/// Periodic flush cadence for direct `PanelAccessLogBatcher` legacy record queue.
pub const SOGA_PANEL_FLUSH_INTERVAL: Duration = Duration::from_secs(2);
/// Protobuf `Content-Type` header sent by /.
pub const ACCESS_LOG_PROTOBUF_CONTENT_TYPE: &str = "application/x-protobuf";
/// Wire schema version header name sent by /.
pub const ACCESS_LOG_DATA_VERSION_HEADER: &str = "X-Data-Version";
/// Wire schema version value sent by /.
pub const ACCESS_LOG_DATA_VERSION_V1: &str = "v1";

const SOGA_PANEL_QUEUE_CAPACITY: usize = 32_768;

/// Returns current Unix epoch time in milliseconds (`>= 1`) (,, `..`).
#[inline]
pub fn unix_epoch_ms() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => {
            let ms = d.as_secs().saturating_mul(1_000).saturating_add(d.subsec_millis() as u64);
            ms.max(1)
        }
        Err(_) => 1,
    }
}

/// Transport network discriminant in `AccessLogConn` (`offset +116` in / field `5` in).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AccessLogNetwork {
    /// TCP connection (`0` — default proto3 value, omitted on wire).
    Tcp = 0,
    /// UDP session (`1` — encoded as varint `1` at tag `0x28`).
    Udp = 1,
}

impl AccessLogNetwork {
    #[inline]
    pub fn from_str_lossy(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("udp") {
            Self::Udp
        } else {
            Self::Tcp
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Connection termination status tracked across `dispatch` and `ClosedGuard` (`dispatch/closed.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AccessLogCloseReason {
    Open = 0,
    Closed = 1,
    IdleTimeout = 2,
    Kicked = 3,
}

impl AccessLogCloseReason {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Closed,
            2 => Self::IdleTimeout,
            3 => Self::Kicked,
            _ => Self::Open,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::IdleTimeout => "idle timeout",
            Self::Kicked => "kicked",
        }
    }
}

/// Normalizes `host` against `dest_ip`: when the target address was a literal IP equal to
/// `dest_ip`, `host` is stored as empty `""` in the Protobuf entry so redundant IP literals are omitted.
#[inline]
pub fn normalize_host_for_dest(host: &str, dest_ip: Option<IpAddr>) -> String {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let (Ok(parsed_host_ip), Some(dip)) = (trimmed.parse::<IpAddr>(), dest_ip)
        && canonical_ip(parsed_host_ip) == canonical_ip(dip)
    {
        return String::new();
    }
    trimmed.to_owned()
}

/// Parameters for opening a live tracked connection access-log session ( ->).
#[derive(Clone, Debug)]
pub struct AccessLogSessionParams {
    pub conn_id: Option<u64>,
    pub start_time_ms: Option<u64>,
    pub network: AccessLogNetwork,
    pub node_id: u32,
    pub user_id: u32,
    pub user_ip: IpAddr,
    pub host: String,
    pub dest_ip: Option<IpAddr>,
    pub dest_port: u16,
}

impl AccessLogSessionParams {
    pub fn new(
        network: AccessLogNetwork,
        node_id: u32,
        user_id: u32,
        user_ip: IpAddr,
        host: impl Into<String>,
        dest_ip: Option<IpAddr>,
        dest_port: u16,
    ) -> Self {
        Self {
            conn_id: None,
            start_time_ms: None,
            network,
            node_id,
            user_id,
            user_ip,
            host: host.into(),
            dest_ip,
            dest_port,
        }
    }
}

/// holding immutable connection metadata alongside lock-free atomic upload/download byte counters
/// and close timestamp.
#[derive(Debug)]
pub struct AccessLogConn {
    conn_id: u64,
    start_time_ms: u64,
    upload_bytes: AtomicU64,
    download_bytes: AtomicU64,
    closed_at_ms: AtomicU64,
    close_reason: AtomicU8,
    network: AccessLogNetwork,
    node_id: u32,
    user_id: u32,
    user_ip: IpAddr,
    raw_host: String,
    proto_host: String,
    dest_ip: Option<IpAddr>,
    dest_port: u16,
}

impl AccessLogConn {
    pub fn new(params: AccessLogSessionParams) -> Self {
        let conn_id = match params.conn_id {
            Some(id) if id != 0 => id,
            _ => {
                let r: u64 = rand::thread_rng().r#gen();
                if r == 0 { 1 } else { r }
            }
        };
        let start_time_ms = params.start_time_ms.unwrap_or_else(unix_epoch_ms).max(1);
        let user_ip = canonical_ip(params.user_ip);
        let dest_ip = params.dest_ip.map(canonical_ip);
        let proto_host = normalize_host_for_dest(&params.host, dest_ip);

        Self {
            conn_id,
            start_time_ms,
            upload_bytes: AtomicU64::new(0),
            download_bytes: AtomicU64::new(0),
            closed_at_ms: AtomicU64::new(0),
            close_reason: AtomicU8::new(AccessLogCloseReason::Open as u8),
            network: params.network,
            node_id: params.node_id,
            user_id: params.user_id,
            user_ip,
            raw_host: params.host,
            proto_host,
            dest_ip,
            dest_port: params.dest_port,
        }
    }

    /// Converts a one-shot [`AccessLogRecord`] into a closed [`AccessLogConn`] so legacy callers
    /// (`AccessLogHub::record` / `SogaPanelService::enqueue_access_log`) emit valid Protobuf entries.
    pub fn from_legacy_record(rec: &AccessLogRecord) -> Self {
        let ts_ms = if rec.timestamp_unix > 0 {
            (rec.timestamp_unix as u64).saturating_mul(1_000)
        } else {
            unix_epoch_ms()
        };
        let user_ip = rec
            .user_ip
            .trim()
            .parse::<IpAddr>()
            .map(canonical_ip)
            .unwrap_or(IpAddr::from([0, 0, 0, 0]));
        let dest_ip = rec.dest_ip.trim().parse::<IpAddr>().ok().map(canonical_ip);
        let conn = Self::new(AccessLogSessionParams {
            conn_id: None,
            start_time_ms: Some(ts_ms),
            network: AccessLogNetwork::from_str_lossy(&rec.network),
            node_id: rec.node_id,
            user_id: rec.user_id,
            user_ip,
            host: rec.host.clone(),
            dest_ip,
            dest_port: rec.dest_port,
        });
        conn.mark_closed_at(ts_ms, AccessLogCloseReason::Closed);
        conn
    }

    /// Builds the 8-field local file / ClickHouse [`AccessLogRecord`] at connection start.
    pub fn to_local_record(&self) -> AccessLogRecord {
        AccessLogRecord {
            timestamp_unix: (self.start_time_ms / 1_000) as i64,
            network: self.network.as_str().to_owned(),
            node_id: self.node_id,
            user_id: self.user_id,
            user_ip: self.user_ip.to_string(),
            host: self.raw_host.clone(),
            dest_ip: self.dest_ip.map(|ip| ip.to_string()).unwrap_or_default(),
            dest_port: self.dest_port,
        }
    }

    #[inline]
    pub const fn conn_id(&self) -> u64 {
        self.conn_id
    }

    #[inline]
    pub const fn start_time_ms(&self) -> u64 {
        self.start_time_ms
    }

    #[inline]
    pub const fn network(&self) -> AccessLogNetwork {
        self.network
    }

    #[inline]
    pub const fn node_id(&self) -> u32 {
        self.node_id
    }

    #[inline]
    pub const fn user_id(&self) -> u32 {
        self.user_id
    }

    #[inline]
    pub const fn user_ip(&self) -> IpAddr {
        self.user_ip
    }

    #[inline]
    pub fn host(&self) -> &str {
        &self.proto_host
    }

    #[inline]
    pub const fn dest_ip(&self) -> Option<IpAddr> {
        self.dest_ip
    }

    #[inline]
    pub const fn dest_port(&self) -> u16 {
        self.dest_port
    }

    #[inline]
    pub fn add_upload(&self, bytes: u64) {
        if bytes > 0 {
            self.upload_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn add_download(&self, bytes: u64) {
        if bytes > 0 {
            self.download_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn swap_upload_bytes(&self) -> u64 {
        self.upload_bytes.swap(0, Ordering::AcqRel)
    }

    #[inline]
    pub fn swap_download_bytes(&self) -> u64 {
        self.download_bytes.swap(0, Ordering::AcqRel)
    }

    #[inline]
    pub fn closed_at_ms(&self) -> u64 {
        self.closed_at_ms.load(Ordering::Acquire)
    }

    #[inline]
    pub fn close_reason(&self) -> AccessLogCloseReason {
        AccessLogCloseReason::from_u8(self.close_reason.load(Ordering::Acquire))
    }

    /// Marks the connection closed at `closed_ms` (`>= 1`) with `reason` using a single CAS ( line 226).
    #[inline]
    pub fn mark_closed_at(&self, closed_ms: u64, reason: AccessLogCloseReason) {
        let ts = closed_ms.max(1);
        let reason_u8 = match reason {
            AccessLogCloseReason::Open => AccessLogCloseReason::Closed as u8,
            other => other as u8,
        };
        let _ = self.close_reason.compare_exchange(
            AccessLogCloseReason::Open as u8,
            reason_u8,
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
        let _ = self
            .closed_at_ms
            .compare_exchange(0, ts, Ordering::AcqRel, Ordering::Relaxed);
    }

    #[inline]
    pub fn mark_closed_with_reason(&self, reason: AccessLogCloseReason) {
        self.mark_closed_at(unix_epoch_ms(), reason);
    }

    #[inline]
    pub fn mark_closed(&self) {
        self.mark_closed_with_reason(AccessLogCloseReason::Closed);
    }
}

/// RAII connection lifecycle handle returned by [`crate::access_log::AccessLogHub::open_session`].
/// Automatically marks the connection closed on `Drop` so `dispatch/mod.rs` and `dispatch/closed.rs`
/// report accurate connection durations, byte deltas, and `is_closed = true` even on early IO errors.
#[derive(Debug)]
pub struct AccessLogSessionGuard {
    conn: Arc<AccessLogConn>,
}

impl AccessLogSessionGuard {
    #[inline]
    pub fn new(conn: Arc<AccessLogConn>) -> Self {
        Self { conn }
    }

    #[inline]
    pub fn conn(&self) -> &Arc<AccessLogConn> {
        &self.conn
    }

    #[inline]
    pub fn conn_id(&self) -> u64 {
        self.conn.conn_id()
    }

    #[inline]
    pub fn add_upload(&self, bytes: u64) {
        self.conn.add_upload(bytes);
    }

    #[inline]
    pub fn add_download(&self, bytes: u64) {
        self.conn.add_download(bytes);
    }

    #[inline]
    pub fn close_with_reason(&self, reason: AccessLogCloseReason) {
        self.conn.mark_closed_with_reason(reason);
    }

    #[inline]
    pub fn close_at(&self, closed_ms: u64, reason: AccessLogCloseReason) {
        self.conn.mark_closed_at(closed_ms, reason);
    }

    /// Convenience completion helper adding any final `(upload_bytes, download_bytes)` and marking closed with `reason`.
    #[inline]
    pub fn finish(self, upload_bytes: u64, download_bytes: u64, reason: AccessLogCloseReason) {
        self.conn.add_upload(upload_bytes);
        self.conn.add_download(download_bytes);
        self.conn.mark_closed_with_reason(reason);
    }
}

impl Drop for AccessLogSessionGuard {
    fn drop(&mut self) {
        self.conn.mark_closed();
    }
}

/// delta collector and consumed by `encode_access_log_protobuf`.
#[derive(Clone, Debug)]
pub struct AccessLogBatchItem {
    pub conn: Arc<AccessLogConn>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub event_time_ms: u64,
    pub is_closed: bool,
}

impl AccessLogBatchItem {
    pub fn from_legacy_record(rec: &AccessLogRecord) -> Self {
        let conn = Arc::new(AccessLogConn::from_legacy_record(rec));
        let event_time_ms = conn.closed_at_ms().max(conn.start_time_ms());
        Self {
            conn,
            upload_bytes: 0,
            download_bytes: 0,
            event_time_ms,
            is_closed: true,
        }
    }
}

#[inline]
pub const fn encode_zigzag_i64(val: i64) -> u64 {
    ((val << 1) ^ (val >> 63)) as u64
}

#[inline]
pub const fn decode_zigzag_u64(raw: u64) -> i64 {
    ((raw >> 1) as i64) ^ (-((raw & 1) as i64))
}

#[inline]
const fn varint_len(mut v: u64) -> usize {
    let mut n = 1usize;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

/// Appends an unsigned 64-bit LEB128 varint.
#[inline]
fn put_varint(mut v: u64, buf: &mut Vec<u8>) {
    while v >= 0x80 {
        buf.push((v as u8) | 0x80);
        v >>= 7;
    }
    buf.push(v as u8);
}

#[inline]
fn ip_raw_len(ip: IpAddr) -> usize {
    match canonical_ip(ip) {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 16,
    }
}

#[inline]
fn put_ip_raw_bytes(ip: IpAddr, buf: &mut Vec<u8>) {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => buf.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => buf.extend_from_slice(&v6.octets()),
    }
}

/// Computes exact encoded byte length of an inner `AccessLogEntryProto` message.
fn entry_encoded_len(base_time: u64, item: &AccessLogBatchItem) -> usize {
    let conn = &item.conn;
    let mut len = 0usize;

    // Field 1: fixed64 conn_id (tag 0x09 = 1B + 8B LE)
    if conn.conn_id != 0 {
        len += 1 + 8;
    }
    // Field 2: sint64 start_delta_ms (tag 0x10)
    let start_delta = (base_time as i64).wrapping_sub(conn.start_time_ms as i64);
    if start_delta != 0 {
        len += 1 + varint_len(encode_zigzag_i64(start_delta));
    }
    // Field 3: sint64 end_delta_ms (tag 0x18)
    let end_delta = (base_time as i64).wrapping_sub(item.event_time_ms as i64);
    if end_delta != 0 {
        len += 1 + varint_len(encode_zigzag_i64(end_delta));
    }
    // Field 4: bool is_closed (tag 0x20)
    if item.is_closed {
        len += 2;
    }
    // Field 5: int32/enum network (tag 0x28: 0=TCP omitted, 1=UDP)
    let net_val = conn.network as i32;
    if net_val != 0 {
        len += 1 + varint_len(net_val as i64 as u64);
    }
    // Field 6: uint32 node_id (tag 0x30)
    if conn.node_id != 0 {
        len += 1 + varint_len(conn.node_id as u64);
    }
    // Field 7: uint32 user_id (tag 0x38)
    if conn.user_id != 0 {
        len += 1 + varint_len(conn.user_id as u64);
    }
    // Field 8: bytes user_ip (tag 0x42, 4 or 16 octets)
    let uip_len = ip_raw_len(conn.user_ip);
    len += 1 + varint_len(uip_len as u64) + uip_len;

    // Field 9: string host (tag 0x4A)
    let host_bytes = conn.proto_host.as_bytes();
    if !host_bytes.is_empty() {
        len += 1 + varint_len(host_bytes.len() as u64) + host_bytes.len();
    }
    // Field 10: bytes dest_ip (tag 0x52, 4 or 16 octets when Some, omitted when None)
    if let Some(dip) = conn.dest_ip {
        let dip_len = ip_raw_len(dip);
        len += 1 + varint_len(dip_len as u64) + dip_len;
    }
    // Field 11: uint32 dest_port (tag 0x58)
    if conn.dest_port != 0 {
        len += 1 + varint_len(conn.dest_port as u64);
    }
    // Field 12: uint64 upload_bytes (tag 0x60)
    if item.upload_bytes != 0 {
        len += 1 + varint_len(item.upload_bytes);
    }
    // Field 13: uint64 download_bytes (tag 0x68)
    if item.download_bytes != 0 {
        len += 1 + varint_len(item.download_bytes);
    }

    len
}

/// Encodes an `AccessLogBatchProto` payload byte-for-byte identical to `soga v3.1.0` ( +):
/// - Outer Field `1` (`0x0A`, `string`): `site_url`
/// - Outer Field `2` (`0x10`, `uint64` varint): `base_time = max(item.event_time_ms)`
/// - Outer Field `3` (`0x1A`, repeated embedded `AccessLogEntryProto`): fields `1..=13`
pub fn encode_access_log_protobuf(site_url: &str, items: &[AccessLogBatchItem]) -> Vec<u8> {
    let base_time = items.iter().map(|it| it.event_time_ms).max().unwrap_or(0);

    let mut total_cap = 0usize;
    if !site_url.is_empty() {
        total_cap += 1 + varint_len(site_url.len() as u64) + site_url.len();
    }
    if base_time != 0 {
        total_cap += 1 + varint_len(base_time);
    }
    for it in items {
        let elen = entry_encoded_len(base_time, it);
        total_cap += 1 + varint_len(elen as u64) + elen;
    }

    let mut buf = Vec::with_capacity(total_cap);

    // Outer field 1: string site_url (tag 10 = 0x0A)
    if !site_url.is_empty() {
        buf.push(0x0A);
        put_varint(site_url.len() as u64, &mut buf);
        buf.extend_from_slice(site_url.as_bytes());
    }

    // Outer field 2: uint64 base_time (tag 16 = 0x10)
    if base_time != 0 {
        buf.push(0x10);
        put_varint(base_time, &mut buf);
    }

    // Outer field 3: repeated AccessLogEntryProto (tag 26 = 0x1A)
    for item in items {
        let elen = entry_encoded_len(base_time, item);
        buf.push(0x1A);
        put_varint(elen as u64, &mut buf);

        let conn = &item.conn;

        // 1: fixed64 conn_id (tag 9 = 0x09)
        if conn.conn_id != 0 {
            buf.push(0x09);
            buf.extend_from_slice(&conn.conn_id.to_le_bytes());
        }

        // 2: sint64 start_delta_ms (tag 16 = 0x10)
        let start_delta = (base_time as i64).wrapping_sub(conn.start_time_ms as i64);
        if start_delta != 0 {
            buf.push(0x10);
            put_varint(encode_zigzag_i64(start_delta), &mut buf);
        }

        // 3: sint64 end_delta_ms (tag 24 = 0x18)
        let end_delta = (base_time as i64).wrapping_sub(item.event_time_ms as i64);
        if end_delta != 0 {
            buf.push(0x18);
            put_varint(encode_zigzag_i64(end_delta), &mut buf);
        }

        // 4: bool is_closed (tag 32 = 0x20)
        if item.is_closed {
            buf.push(0x20);
            buf.push(0x01);
        }

        // 5: int32/enum network (tag 40 = 0x28)
        let net_val = conn.network as i32;
        if net_val != 0 {
            buf.push(0x28);
            put_varint(net_val as i64 as u64, &mut buf);
        }

        // 6: uint32 node_id (tag 48 = 0x30)
        if conn.node_id != 0 {
            buf.push(0x30);
            put_varint(conn.node_id as u64, &mut buf);
        }

        // 7: uint32 user_id (tag 56 = 0x38)
        if conn.user_id != 0 {
            buf.push(0x38);
            put_varint(conn.user_id as u64, &mut buf);
        }

        // 8: bytes user_ip (tag 66 = 0x42)
        let uip_len = ip_raw_len(conn.user_ip);
        buf.push(0x42);
        put_varint(uip_len as u64, &mut buf);
        put_ip_raw_bytes(conn.user_ip, &mut buf);

        // 9: string host (tag 74 = 0x4A)
        let host_bytes = conn.proto_host.as_bytes();
        if !host_bytes.is_empty() {
            buf.push(0x4A);
            put_varint(host_bytes.len() as u64, &mut buf);
            buf.extend_from_slice(host_bytes);
        }

        // 10: bytes dest_ip (tag 82 = 0x52)
        if let Some(dip) = conn.dest_ip {
            let dip_len = ip_raw_len(dip);
            buf.push(0x52);
            put_varint(dip_len as u64, &mut buf);
            put_ip_raw_bytes(dip, &mut buf);
        }

        // 11: uint32 dest_port (tag 88 = 0x58)
        if conn.dest_port != 0 {
            buf.push(0x58);
            put_varint(conn.dest_port as u64, &mut buf);
        }

        // 12: uint64 upload_bytes (tag 96 = 0x60)
        if item.upload_bytes != 0 {
            buf.push(0x60);
            put_varint(item.upload_bytes, &mut buf);
        }

        // 13: uint64 download_bytes (tag 104 = 0x68)
        if item.download_bytes != 0 {
            buf.push(0x68);
            put_varint(item.download_bytes, &mut buf);
        }
    }

    debug_assert_eq!(buf.len(), total_cap);
    buf
}

/// Decoded outer `AccessLogBatchProto` message for protocol verification & testing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodedAccessLogBatch {
    pub site_url: String,
    pub base_time: u64,
    pub entries: Vec<DecodedAccessLogEntry>,
}

/// Decoded inner `AccessLogEntryProto` message (`fields 1..=13`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodedAccessLogEntry {
    pub conn_id: u64,
    pub start_delta_ms: i64,
    pub end_delta_ms: i64,
    pub is_closed: bool,
    pub network: i32,
    pub node_id: u32,
    pub user_id: u32,
    pub user_ip: Option<IpAddr>,
    pub host: String,
    pub dest_ip: Option<IpAddr>,
    pub dest_port: u16,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

fn take_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() {
        let b = data[*pos];
        *pos += 1;
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 64 {
            bail!("protobuf varint overflow");
        }
    }
    bail!("unexpected EOF reading protobuf varint")
}

fn parse_ip_bytes(raw: &[u8]) -> Result<Option<IpAddr>> {
    match raw.len() {
        0 => Ok(None),
        4 => {
            let octets: [u8; 4] = raw.try_into().unwrap();
            Ok(Some(IpAddr::from(octets)))
        }
        16 => {
            let octets: [u8; 16] = raw.try_into().unwrap();
            Ok(Some(IpAddr::from(octets)))
        }
        other => bail!("invalid protobuf IP byte length {other}"),
    }
}

fn decode_entry_proto(data: &[u8]) -> Result<DecodedAccessLogEntry> {
    let mut pos = 0usize;
    let mut entry = DecodedAccessLogEntry::default();
    while pos < data.len() {
        let tag = take_varint(data, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (1, 1) => {
                if pos + 8 > data.len() {
                    bail!("truncated fixed64 conn_id");
                }
                entry.conn_id = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
                pos += 8;
            }
            (2, 0) => entry.start_delta_ms = decode_zigzag_u64(take_varint(data, &mut pos)?),
            (3, 0) => entry.end_delta_ms = decode_zigzag_u64(take_varint(data, &mut pos)?),
            (4, 0) => entry.is_closed = take_varint(data, &mut pos)? != 0,
            (5, 0) => entry.network = take_varint(data, &mut pos)? as i32,
            (6, 0) => entry.node_id = take_varint(data, &mut pos)? as u32,
            (7, 0) => entry.user_id = take_varint(data, &mut pos)? as u32,
            (8, 2) => {
                let len = take_varint(data, &mut pos)? as usize;
                if pos + len > data.len() {
                    bail!("truncated user_ip bytes");
                }
                entry.user_ip = parse_ip_bytes(&data[pos..pos + len])?;
                pos += len;
            }
            (9, 2) => {
                let len = take_varint(data, &mut pos)? as usize;
                if pos + len > data.len() {
                    bail!("truncated host string");
                }
                entry.host = std::str::from_utf8(&data[pos..pos + len])
                    .context("invalid UTF-8 in host")?
                    .to_owned();
                pos += len;
            }
            (10, 2) => {
                let len = take_varint(data, &mut pos)? as usize;
                if pos + len > data.len() {
                    bail!("truncated dest_ip bytes");
                }
                entry.dest_ip = parse_ip_bytes(&data[pos..pos + len])?;
                pos += len;
            }
            (11, 0) => entry.dest_port = take_varint(data, &mut pos)? as u16,
            (12, 0) => entry.upload_bytes = take_varint(data, &mut pos)?,
            (13, 0) => entry.download_bytes = take_varint(data, &mut pos)?,
            (_, 0) => {
                let _ = take_varint(data, &mut pos)?;
            }
            (_, 1) => {
                if pos + 8 > data.len() {
                    bail!("truncated unknown fixed64 field");
                }
                pos += 8;
            }
            (_, 2) => {
                let len = take_varint(data, &mut pos)? as usize;
                if pos + len > data.len() {
                    bail!("truncated unknown length-delimited field");
                }
                pos += len;
            }
            (_, 5) => {
                if pos + 4 > data.len() {
                    bail!("truncated unknown fixed32 field");
                }
                pos += 4;
            }
            (_, wt) => bail!("unsupported protobuf wire type {wt}"),
        }
    }
    Ok(entry)
}

/// Decodes an `AccessLogBatchProto` wire payload produced by [`encode_access_log_protobuf`].
pub fn decode_access_log_protobuf(data: &[u8]) -> Result<DecodedAccessLogBatch> {
    let mut pos = 0usize;
    let mut batch = DecodedAccessLogBatch::default();
    while pos < data.len() {
        let tag = take_varint(data, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        match (field_num, wire_type) {
            (1, 2) => {
                let len = take_varint(data, &mut pos)? as usize;
                if pos + len > data.len() {
                    bail!("truncated site_url");
                }
                batch.site_url = std::str::from_utf8(&data[pos..pos + len])
                    .context("invalid UTF-8 in site_url")?
                    .to_owned();
                pos += len;
            }
            (2, 0) => {
                batch.base_time = take_varint(data, &mut pos)?;
            }
            (3, 2) => {
                let len = take_varint(data, &mut pos)? as usize;
                if pos + len > data.len() {
                    bail!("truncated AccessLogEntryProto");
                }
                batch.entries.push(decode_entry_proto(&data[pos..pos + len])?);
                pos += len;
            }
            (_, 0) => {
                let _ = take_varint(data, &mut pos)?;
            }
            (_, 2) => {
                let len = take_varint(data, &mut pos)? as usize;
                if pos + len > data.len() {
                    bail!("truncated unknown outer bytes");
                }
                pos += len;
            }
            (_, wt) => bail!("unsupported outer protobuf wire type {wt}"),
        }
    }
    Ok(batch)
}

/// Appends or replaces the `?token=<token>` query parameter on `base_url` while preserving all
/// other existing query parameters ( lines 253-325 via `url::Url` + `form_urlencoded`).
pub fn build_token_submit_url(base_url: &str, token: &str) -> Result<String> {
    let mut url = reqwest::Url::parse(base_url.trim())
        .with_context(|| format!("invalid access log submit url '{base_url}'"))?;
    let existing: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(k, _)| k != "token")
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    {
        let mut qp = url.query_pairs_mut();
        qp.clear();
        for (k, v) in existing {
            qp.append_pair(&k, &v);
        }
        qp.append_pair("token", token);
    }
    Ok(url.into())
}

/// Derives the canonical origin `site_url` (`"db"` in DB panel mode, or `<scheme>://<host>[:<port>]`
/// from `webapi_url`) used by the central telemetry sink ( lines 9042-9146).
pub fn derive_panel_site_url(is_db_mode: bool, webapi_url: &str) -> String {
    if is_db_mode {
        return "db".to_owned();
    }
    let trimmed = webapi_url.trim();
    if let Ok(parsed) = reqwest::Url::parse(trimmed)
        && let Some(host) = parsed.host_str()
    {
        return match parsed.port() {
            Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
            None => format!("{}://{host}", parsed.scheme()),
        };
    }
    trimmed.trim_end_matches('/').to_owned()
}

#[derive(Debug, Deserialize)]
struct SubmitAccessLogResponse {
    #[serde(default)]
    success: Option<bool>,
    #[serde(default)]
    msg: Option<String>,
}

/// Submits `items` in chunks of up to `5,000` (`SOGA_PANEL_MAX_BATCH_SIZE`) via
/// `POST {submit_url}` with `Content-Type: application/x-protobuf` and `X-Data-Version: v1`
/// .
pub async fn submit_access_log_protobuf_chunks(
    client: &Client,
    submit_url: &str,
    auth_headers: &HeaderMap,
    site_url: &str,
    items: &[AccessLogBatchItem],
) -> Result<()> {
    if items.is_empty() {
        return Ok(());
    }

    for chunk in items.chunks(SOGA_PANEL_MAX_BATCH_SIZE) {
        let payload = encode_access_log_protobuf(site_url, chunk);
        let mut headers = auth_headers.clone();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static(ACCESS_LOG_PROTOBUF_CONTENT_TYPE),
        );
        headers.insert(
            ACCESS_LOG_DATA_VERSION_HEADER,
            HeaderValue::from_static(ACCESS_LOG_DATA_VERSION_V1),
        );

        let resp = client
            .post(submit_url)
            .headers(headers)
            .body(payload)
            .send()
            .await
            .with_context(|| format!("POST {submit_url} failed"))?;

        let status = resp.status();
        if status == StatusCode::NOT_MODIFIED {
            continue;
        }
        if status != StatusCode::OK {
            let err_text = resp.text().await.unwrap_or_default();
            let msg = format!("HTTP {status}: {err_text}");
            warn!(
                "submit {} access log records to soga panel failed: {msg}",
                chunk.len()
            );
            bail!("submit {} access log records to soga panel failed: {msg}", chunk.len());
        }

        let body = resp
            .bytes()
            .await
            .context("read /soga/submitAccessLog response body failed")?;
        if !body.is_empty() {
            let parsed: SubmitAccessLogResponse = serde_json::from_slice(&body)
                .context("decode /soga/submitAccessLog JSON response failed")?;
            if parsed.success != Some(true) {
                let msg = parsed.msg.unwrap_or_else(|| "success!=true".to_owned());
                warn!(
                    "submit {} access log records to soga panel failed: {msg}",
                    chunk.len()
                );
                bail!(
                    "submit {} access log records to soga panel failed: {msg}",
                    chunk.len()
                );
            }
        }
    }

    Ok(())
}

pub(crate) enum PanelLogCmd {
    Item(AccessLogBatchItem),
    Flush(oneshot::Sender<()>),
}

#[derive(Clone, Debug)]
pub(crate) struct PanelSubmitEndpoint {
    pub submit_url: String,
    pub site_url: String,
    pub headers: HeaderMap,
}

/// Bounded `mpsc` batcher flushing up to `5,000` [`AccessLogBatchItem`]s via Protobuf
/// `POST {url}/soga/submitAccessLog`.
pub(crate) struct PanelAccessLogBatcher {
    tx: mpsc::Sender<PanelLogCmd>,
    endpoint: Arc<ArcSwap<PanelSubmitEndpoint>>,
    client: Client,
}

impl PanelAccessLogBatcher {
    pub fn new_channel(
        client: Client,
        initial_endpoint: PanelSubmitEndpoint,
    ) -> (Self, mpsc::Receiver<PanelLogCmd>) {
        let (tx, rx) = mpsc::channel(SOGA_PANEL_QUEUE_CAPACITY);
        let batcher = Self {
            tx,
            endpoint: Arc::new(ArcSwap::from_pointee(initial_endpoint)),
            client,
        };
        (batcher, rx)
    }

    pub fn update_endpoint(&self, endpoint: PanelSubmitEndpoint) {
        self.endpoint.store(Arc::new(endpoint));
    }

    #[inline]
    pub fn load_endpoint(&self) -> Arc<PanelSubmitEndpoint> {
        self.endpoint.load_full()
    }

    pub fn enqueue(&self, entry: AccessLogRecord) {
        let _ = self
            .tx
            .try_send(PanelLogCmd::Item(AccessLogBatchItem::from_legacy_record(&entry)));
    }

    pub fn enqueue_item(&self, item: AccessLogBatchItem) {
        let _ = self.tx.try_send(PanelLogCmd::Item(item));
    }

    pub async fn flush(&self) {
        let (ack_tx, ack_rx) = oneshot::channel();
        if self.tx.send(PanelLogCmd::Flush(ack_tx)).await.is_ok() {
            let _ = ack_rx.await;
        }
    }

    async fn post_chunks(
        client: &Client,
        endpoint: &PanelSubmitEndpoint,
        buffer: &mut Vec<AccessLogBatchItem>,
    ) {
        if buffer.is_empty() {
            return;
        }
        let batch = std::mem::take(buffer);
        let _ = submit_access_log_protobuf_chunks(
            client,
            &endpoint.submit_url,
            &endpoint.headers,
            &endpoint.site_url,
            &batch,
        )
        .await;
    }

    pub fn spawn_worker(
        &self,
        mut rx: mpsc::Receiver<PanelLogCmd>,
        cancel: CancellationToken,
    ) -> JoinHandle<()> {
        let client = self.client.clone();
        let endpoint_ref = Arc::clone(&self.endpoint);

        tokio::spawn(async move {
            let mut buffer: Vec<AccessLogBatchItem> = Vec::with_capacity(1024);
            let mut ticker = tokio::time::interval(SOGA_PANEL_FLUSH_INTERVAL);
            ticker.tick().await;

            loop {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        let ep = endpoint_ref.load();
                        Self::post_chunks(&client, &ep, &mut buffer).await;
                        break;
                    }
                    maybe_cmd = rx.recv() => {
                        let Some(cmd) = maybe_cmd else {
                            let ep = endpoint_ref.load();
                            Self::post_chunks(&client, &ep, &mut buffer).await;
                            break;
                        };
                        match cmd {
                            PanelLogCmd::Item(item) => {
                                buffer.push(item);
                                if buffer.len() >= SOGA_PANEL_MAX_BATCH_SIZE {
                                    let ep = endpoint_ref.load();
                                    Self::post_chunks(&client, &ep, &mut buffer).await;
                                }
                            }
                            PanelLogCmd::Flush(ack) => {
                                while let Ok(PanelLogCmd::Item(it)) = rx.try_recv() {
                                    buffer.push(it);
                                }
                                let ep = endpoint_ref.load();
                                Self::post_chunks(&client, &ep, &mut buffer).await;
                                let _ = ack.send(());
                            }
                        }
                    }
                    _ = ticker.tick() => {
                        if !buffer.is_empty() {
                            let ep = endpoint_ref.load();
                            Self::post_chunks(&client, &ep, &mut buffer).await;
                        }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protobuf_exact_field_tags_zigzag_fixed64_and_ip_bytes() {
        let conn_tcp = Arc::new(AccessLogConn::new(AccessLogSessionParams {
            conn_id: Some(0x1122_3344_5566_7788),
            start_time_ms: Some(1_777_000_000_000),
            network: AccessLogNetwork::Tcp,
            node_id: 12,
            user_id: 10086,
            user_ip: "203.0.113.45".parse().unwrap(),
            host: "anthropic.com".to_owned(),
            dest_ip: Some("160.79.104.10".parse().unwrap()),
            dest_port: 443,
        }));
        let conn_udp_v6 = Arc::new(AccessLogConn::new(AccessLogSessionParams {
            conn_id: Some(0xAABB_CCDD_EEFF_0011),
            start_time_ms: Some(1_777_000_005_000),
            network: AccessLogNetwork::Udp,
            node_id: 12,
            user_id: 20002,
            user_ip: "2001:db8::1".parse().unwrap(),
            // Literal IP matching dest_ip must normalize to ""
            host: "2606:4700:4700::1111".to_owned(),
            dest_ip: Some("2606:4700:4700::1111".parse().unwrap()),
            dest_port: 53,
        }));

        let items = vec![
            AccessLogBatchItem {
                conn: conn_tcp,
                upload_bytes: 4_096,
                download_bytes: 65_536,
                event_time_ms: 1_777_000_010_000,
                is_closed: false,
            },
            AccessLogBatchItem {
                conn: conn_udp_v6,
                upload_bytes: 512,
                download_bytes: 1_024,
                event_time_ms: 1_777_000_015_000, // max -> base_time!
                is_closed: true,
            },
        ];

        let wire = encode_access_log_protobuf("https://panel.example.com", &items);
        // Outer field 1 tag MUST be 0x0A (`site_url`)
        assert_eq!(wire[0], 0x0A);

        let decoded = decode_access_log_protobuf(&wire).unwrap();
        assert_eq!(decoded.site_url, "https://panel.example.com");
        assert_eq!(decoded.base_time, 1_777_000_015_000);
        assert_eq!(decoded.entries.len(), 2);

        // Entry 0 (open TCP IPv4)
        let e0 = &decoded.entries[0];
        assert_eq!(e0.conn_id, 0x1122_3344_5566_7788);
        assert_eq!(e0.start_delta_ms, 15_000); // base_time - start_time_ms
        assert_eq!(e0.end_delta_ms, 5_000); // base_time - event_time_ms
        assert!(!e0.is_closed);
        assert_eq!(e0.network, 0); // TCP
        assert_eq!(e0.node_id, 12);
        assert_eq!(e0.user_id, 10086);
        assert_eq!(e0.user_ip, Some("203.0.113.45".parse().unwrap()));
        assert_eq!(e0.host, "anthropic.com");
        assert_eq!(e0.dest_ip, Some("160.79.104.10".parse().unwrap()));
        assert_eq!(e0.dest_port, 443);
        assert_eq!(e0.upload_bytes, 4_096);
        assert_eq!(e0.download_bytes, 65_536);

        // Entry 1 (closed UDP IPv6 with literal IP host normalized to "")
        let e1 = &decoded.entries[1];
        assert_eq!(e1.conn_id, 0xAABB_CCDD_EEFF_0011);
        assert_eq!(e1.start_delta_ms, 10_000);
        assert_eq!(e1.end_delta_ms, 0);
        assert!(e1.is_closed);
        assert_eq!(e1.network, 1); // UDP
        assert_eq!(e1.node_id, 12);
        assert_eq!(e1.user_id, 20002);
        assert_eq!(e1.user_ip, Some("2001:db8::1".parse().unwrap()));
        assert_eq!(e1.host, "");
        assert_eq!(e1.dest_ip, Some("2606:4700:4700::1111".parse().unwrap()));
        assert_eq!(e1.dest_port, 53);
        assert_eq!(e1.upload_bytes, 512);
        assert_eq!(e1.download_bytes, 1_024);
    }

    #[test]
    fn test_token_url_builder_and_site_url_derivation() {
        assert_eq!(
            build_token_submit_url("https://log.soga.dev/soga/submitAccessLog", "sk_live_123")
                .unwrap(),
            "https://log.soga.dev/soga/submitAccessLog?token=sk_live_123"
        );
        assert_eq!(
            build_token_submit_url(
                "https://log.soga.dev/api/submit?env=prod&token=old_tok",
                "new_tok"
            )
            .unwrap(),
            "https://log.soga.dev/api/submit?env=prod&token=new_tok"
        );
        assert_eq!(derive_panel_site_url(true, "https://ignored.example.com"), "db");
        assert_eq!(
            derive_panel_site_url(false, "https://panel.example.com:8443/api/v1/"),
            "https://panel.example.com:8443"
        );
    }
}
