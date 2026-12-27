use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use bytes::Bytes;
use dashmap::DashMap;
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use crate::drain::drain_until_eof;
use crate::protocol::socks::addr::{
    AUTH_NO_ACCEPTABLE, AUTH_USER_PASS, CMD_CONNECT, CMD_UDP_ASSOCIATE,
    REP_COMMAND_NOT_SUPPORTED, REP_SUCCEEDED, SOCKS5_VERSION, USERPASS_VERSION, read_addr,
    write_reply,
};
use crate::protocol::socks::datagram::{Socks5TunnelDatagram, Socks5UdpHeader};
use crate::user::{ProxyUser, UserManager, UserSnapshot};
use crate::{
    BoxDatagram, BoxFuture, BoxStream, ConnectionMeta, InboundOutcome, InboundProtocolHandler,
    TargetAddr, canonical_ip,
};

#[derive(Clone, Copy, Debug)]
pub struct Socks5BanConfig {
    pub enable: bool,
    pub max_failures: u32,
    pub window: Duration,
    pub ban_duration: Duration,
}

impl Default for Socks5BanConfig {
    fn default() -> Self {
        Self {
            enable: true,
            max_failures: 30,
            window: Duration::from_secs(60),
            ban_duration: Duration::from_secs(600),
        }
    }
}

/// Hard upper bound on tracked failure/banned IP entries in [`Socks5BanTracker`]
/// to prevent random-IP dictionary floods from causing unbounded memory growth.
pub const MAX_SOCKS5_BAN_TRACKER_ENTRIES: usize = 65_536;

#[derive(Clone, Copy, Debug)]
struct FailureWindow {
    first_at: Instant,
    count: u32,
}

/// Bounded dual-DashMap IP ban tracker with lock-free atomic entry counters and lazy expiry cleanup.
#[derive(Debug)]
struct Socks5BanTracker {
    cfg: Socks5BanConfig,
    cap: usize,
    failures_count: AtomicUsize,
    failures_last_cleanup: Mutex<Instant>,
    failures: DashMap<IpAddr, FailureWindow>,
    banned_count: AtomicUsize,
    banned_last_cleanup: Mutex<Instant>,
    banned_until: DashMap<IpAddr, Instant>,
}

impl Socks5BanTracker {
    fn new(cfg: Socks5BanConfig) -> Self {
        Self::with_capacity(cfg, MAX_SOCKS5_BAN_TRACKER_ENTRIES)
    }

    fn with_capacity(cfg: Socks5BanConfig, cap: usize) -> Self {
        let now = Instant::now();
        Self {
            cfg,
            cap: cap.max(1),
            failures_count: AtomicUsize::new(0),
            failures_last_cleanup: Mutex::new(now),
            failures: DashMap::new(),
            banned_count: AtomicUsize::new(0),
            banned_last_cleanup: Mutex::new(now),
            banned_until: DashMap::new(),
        }
    }

    fn is_banned(&self, ip: IpAddr) -> bool {
        self.is_banned_at(ip, Instant::now())
    }

    fn is_banned_at(&self, ip: IpAddr, now: Instant) -> bool {
        if !self.cfg.enable {
            return false;
        }
        let ip = canonical_ip(ip);
        if let Some(until) = self.banned_until.get(&ip) {
            if now < *until {
                return true;
            }
            drop(until);
            if self.banned_until.remove(&ip).is_some() {
                self.banned_count.fetch_sub(1, Ordering::Relaxed);
            }
        }
        false
    }

    fn lazy_cleanup_failures(&self, now: Instant, force: bool) {
        if let Some(mut last) = self.failures_last_cleanup.try_lock()
            && (force || now.saturating_duration_since(*last) >= self.cfg.window)
        {
            *last = now;
            let window = self.cfg.window;
            let mut removed = 0usize;
            self.failures.retain(|_, entry| {
                if now.saturating_duration_since(entry.first_at) < window {
                    true
                } else {
                    removed += 1;
                    false
                }
            });
            if removed > 0 {
                self.failures_count.fetch_sub(removed, Ordering::Relaxed);
            }
        }
    }

    fn lazy_cleanup_bans(&self, now: Instant, force: bool) {
        if let Some(mut last) = self.banned_last_cleanup.try_lock()
            && (force || now.saturating_duration_since(*last) >= self.cfg.ban_duration)
        {
            *last = now;
            let mut removed = 0usize;
            self.banned_until.retain(|_, until| {
                if now < *until {
                    true
                } else {
                    removed += 1;
                    false
                }
            });
            if removed > 0 {
                self.banned_count.fetch_sub(removed, Ordering::Relaxed);
            }
        }
    }

    fn record_failure(&self, ip: IpAddr) {
        self.record_failure_at(ip, Instant::now());
    }

    fn record_failure_at(&self, ip: IpAddr, now: Instant) {
        if !self.cfg.enable {
            return;
        }
        let ip = canonical_ip(ip);

        self.lazy_cleanup_failures(
            now,
            self.failures_count.load(Ordering::Relaxed) >= self.cap,
        );

        let reached = match self.failures.entry(ip) {
            dashmap::mapref::entry::Entry::Occupied(mut occ) => {
                let entry = occ.get_mut();
                if now.saturating_duration_since(entry.first_at) >= self.cfg.window {
                    entry.first_at = now;
                    entry.count = 1;
                } else {
                    entry.count = entry.count.saturating_add(1);
                }
                if entry.count >= self.cfg.max_failures {
                    occ.remove();
                    self.failures_count.fetch_sub(1, Ordering::Relaxed);
                    true
                } else {
                    false
                }
            }
            dashmap::mapref::entry::Entry::Vacant(vac) => {
                if self.cfg.max_failures <= 1 {
                    true
                } else if self.failures_count.load(Ordering::Relaxed) < self.cap {
                    vac.insert(FailureWindow {
                        first_at: now,
                        count: 1,
                    });
                    self.failures_count.fetch_add(1, Ordering::Relaxed);
                    false
                } else {
                    return;
                }
            }
        };

        if reached {
            self.lazy_cleanup_bans(now, self.banned_count.load(Ordering::Relaxed) >= self.cap);
            let deadline = now + self.cfg.ban_duration;
            match self.banned_until.entry(ip) {
                dashmap::mapref::entry::Entry::Occupied(mut occ) => {
                    occ.insert(deadline);
                }
                dashmap::mapref::entry::Entry::Vacant(vac) => {
                    if self.banned_count.load(Ordering::Relaxed) < self.cap {
                        vac.insert(deadline);
                        self.banned_count.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }

    fn clear(&self, ip: IpAddr) {
        if !self.cfg.enable {
            return;
        }
        let ip = canonical_ip(ip);
        if self.failures.remove(&ip).is_some() {
            self.failures_count.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// RAII guard for an active SOCKS5 `UDP_ASSOCIATE` TCP control connection.
///
/// On `Drop`, removes the last matching `uid` entry for `client_ip` and removes the `client_ip`
/// key from the shared `DashMap` once its vector becomes empty.
struct UdpAssociationGuard {
    sessions: Arc<DashMap<IpAddr, Vec<u32>>>,
    client_ip: IpAddr,
    uid: u32,
}

impl UdpAssociationGuard {
    fn register(
        sessions: &Arc<DashMap<IpAddr, Vec<u32>>>,
        client_ip: IpAddr,
        uid: u32,
    ) -> Self {
        let ip = canonical_ip(client_ip);
        match sessions.entry(ip) {
            dashmap::mapref::entry::Entry::Occupied(mut occ) => {
                occ.get_mut().push(uid);
            }
            dashmap::mapref::entry::Entry::Vacant(vac) => {
                let mut list = Vec::with_capacity(4);
                list.push(uid);
                vac.insert(list);
            }
        }
        Self {
            sessions: Arc::clone(sessions),
            client_ip: ip,
            uid,
        }
    }
}

impl Drop for UdpAssociationGuard {
    fn drop(&mut self) {
        if let dashmap::mapref::entry::Entry::Occupied(mut occ) =
            self.sessions.entry(self.client_ip)
        {
            if let Some(pos) = occ.get().iter().rposition(|&id| id == self.uid) {
                occ.get_mut().remove(pos);
            }
            if occ.get().is_empty() {
                occ.remove();
            }
        }
    }
}

/// Computes the `BND.ADDR:BND.PORT` advertised in a `UDP_ASSOCIATE` reply ():
/// - Reuses the node's own TCP/UDP listener port (`local_addr.port()`), NEVER binding an ephemeral port.
/// - Zeroes RFC 1918 private IPv4 addresses (`10/8`, `172.16/12`, `192.168/16`) to `0.0.0.0:port`
///   and IPv6 Unique Local Addresses (`fc00::/7`) to `[::]:port` so NAT/cloud clients send UDP
///   to the server's public endpoint IP on the shared node port.
pub fn resolve_udp_associate_bind_addr(
    local_addr: Option<SocketAddr>,
    override_ip: Option<IpAddr>,
) -> TargetAddr {
    if let Some(ip) = override_ip {
        let port = local_addr.map(|sa| sa.port()).unwrap_or(0);
        return TargetAddr::new(ip, port);
    }
    match local_addr {
        Some(SocketAddr::V4(v4)) => {
            let ip = if v4.ip().is_private() {
                Ipv4Addr::UNSPECIFIED
            } else {
                *v4.ip()
            };
            TargetAddr::new(IpAddr::V4(ip), v4.port())
        }
        Some(SocketAddr::V6(v6)) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                let ip = if v4.is_private() {
                    Ipv4Addr::UNSPECIFIED
                } else {
                    v4
                };
                TargetAddr::new(IpAddr::V4(ip), v6.port())
            } else {
                let is_ula = (v6.ip().octets()[0] & 0xFE) == 0xFC;
                let ip = if is_ula {
                    Ipv6Addr::UNSPECIFIED
                } else {
                    *v6.ip()
                };
                TargetAddr::new(IpAddr::V6(ip), v6.port())
            }
        }
        None => TargetAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    }
}

/// Configuration for [`Socks5Inbound`].
#[derive(Clone, Debug)]
pub struct Socks5InboundConfig {
    /// Optional advertised IP for `UDP ASSOCIATEBND.ADDR` when overriding `meta.local_addr`.
    pub udp_bind_ip: Option<IpAddr>,
    /// Enable shared-port `UDP ASSOCIATE` (`0x03`). Defaults to `true`.
    pub udp_enabled: bool,
    /// Brute-force IP ban settings.
    pub ban: Socks5BanConfig,
}

impl Default for Socks5InboundConfig {
    fn default() -> Self {
        Self::open_default()
    }
}

impl Socks5InboundConfig {
    pub fn open_default() -> Self {
        Self {
            udp_bind_ip: None,
            udp_enabled: true,
            ban: Socks5BanConfig::default(),
        }
    }
}

pub type SocksInboundConfig = Socks5InboundConfig;
pub type SocksInbound = Socks5Inbound;

/// Full RFC 1928 + RFC 1929 SOCKS5 Inbound Handler.
pub struct Socks5Inbound {
    config: Socks5InboundConfig,
    users: Arc<UserManager>,
    ban_tracker: Socks5BanTracker,
    udp_sessions: Option<Arc<DashMap<IpAddr, Vec<u32>>>>,
    assoc_cancel: CancellationToken,
}

impl Drop for Socks5Inbound {
    fn drop(&mut self) {
        self.assoc_cancel.cancel();
    }
}

impl Socks5Inbound {
    pub fn new(config: Socks5InboundConfig, initial_users: &[ProxyUser]) -> Self {
        let mut cfg = config;
        // Default udp_enabled to true unless caller explicitly disabled it on custom constructor
        if !cfg.udp_enabled && cfg.udp_bind_ip.is_some() {
            cfg.udp_enabled = true;
        }
        let udp_sessions = cfg.udp_enabled.then(|| Arc::new(DashMap::new()));
        Self {
            ban_tracker: Socks5BanTracker::new(cfg.ban),
            config: cfg,
            users: Arc::new(UserManager::from_users(initial_users)),
            udp_sessions,
            assoc_cancel: CancellationToken::new(),
        }
    }

    pub fn with_user_manager(config: Socks5InboundConfig, users: Arc<UserManager>) -> Self {
        let mut cfg = config;
        if !cfg.udp_enabled && cfg.udp_bind_ip.is_some() {
            cfg.udp_enabled = true;
        }
        let udp_sessions = cfg.udp_enabled.then(|| Arc::new(DashMap::new()));
        Self {
            ban_tracker: Socks5BanTracker::new(cfg.ban),
            config: cfg,
            users,
            udp_sessions,
            assoc_cancel: CancellationToken::new(),
        }
    }

    pub fn with_udp_enabled(mut self, enabled: bool) -> Self {
        self.config.udp_enabled = enabled;
        self.udp_sessions = enabled.then(|| Arc::new(DashMap::new()));
        self
    }

    /// Cancels all active `UDP_ASSOCIATE` TCP control keepalive tasks so clients immediately
    /// observe TCP FIN/EOF, tear down stale UDP associations, and reconnect.
    pub fn cancel_associations(&self) {
        self.assoc_cancel.cancel();
    }

    /// Returns `true` if `peer_ip` currently holds an active `UDP_ASSOCIATE` TCP control connection.
    pub fn has_udp_association(&self, peer_ip: IpAddr) -> bool {
        let Some(ref sessions) = self.udp_sessions else {
            return false;
        };
        let ip = canonical_ip(peer_ip);
        sessions.get(&ip).is_some_and(|v| !v.is_empty())
    }

    /// Looks up the most recently associated `user_id` for `peer_ip`.
    pub fn lookup_udp_user(&self, peer_ip: IpAddr) -> Option<u32> {
        let sessions = self.udp_sessions.as_ref()?;
        let ip = canonical_ip(peer_ip);
        sessions.get(&ip).and_then(|v| v.last().copied())
    }

    /// Decodes a shared-port SOCKS5 UDP datagram from `peer_ip`, enforcing that `peer_ip` has an
    /// active `UDP_ASSOCIATE` session and parsing the standard RFC 1928 §7 header (`RSV=0, FRAG=0`).
    pub fn decode_udp_packet(
        &self,
        packet: &[u8],
        peer_ip: IpAddr,
    ) -> Result<(TargetAddr, Bytes, Option<u32>)> {
        let Some(ref sessions) = self.udp_sessions else {
            bail!("socks5 udp is disabled");
        };
        let ip = canonical_ip(peer_ip);
        let uid = sessions
            .get(&ip)
            .and_then(|v| v.last().copied())
            .ok_or_else(|| anyhow!("no socks5 udp association"))?;
        let (hdr, payload) = Socks5UdpHeader::decode(packet)?;
        Ok((hdr.target, Bytes::copy_from_slice(payload), Some(uid)))
    }

    /// Encodes a server->client shared-port SOCKS5 UDP response datagram (`[0x00, 0x00, 0x00, ATYP, ADDR, PORT, DATA]`).
    pub fn encode_udp_packet(&self, source: &TargetAddr, payload: &[u8]) -> Result<Bytes> {
        Ok(Socks5UdpHeader::encode(source, payload)?.freeze())
    }

    fn match_user(snap: &UserSnapshot, username: &str, password: &str) -> Option<Arc<ProxyUser>> {
        if let Some(u) = snap
            .by_user_pass
            .get(&(username.to_string(), password.to_string()))
        {
            return Some(Arc::clone(u));
        }
        // Support panel users identified by numeric `uid` as username and secret/UUID as password
        if let Ok(uid) = username.parse::<u32>() {
            if let Some(u) = snap.by_id.get(&uid) {
                if u.credential.as_secret_str() == password {
                    return Some(Arc::clone(u));
                }
            }
        }
        // Support single-secret lookup when username is empty
        if username.is_empty() {
            if let Some(u) = snap.by_secret.get(password) {
                return Some(Arc::clone(u));
            }
        }
        None
    }
}

impl InboundProtocolHandler for Socks5Inbound {
    fn protocol_name(&self) -> &'static str {
        "socks"
    }

    fn update_users(&self, users: &[ProxyUser]) {
        self.users.update(users);
    }

    fn handle_stream<'a>(
        &'a self,
        mut stream: BoxStream,
        mut meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundOutcome>> {
        Box::pin(async move {
            meta.vision_direct_control = None;
            let client_ip = meta.effective_client_ip();
            if self.ban_tracker.is_banned(client_ip) {
                let _ = drain_until_eof(&mut stream).await;
                return Ok(InboundOutcome::Drained);
            }

            // 1. Greeting: [VER=0x05, NMETHODS, METHODS...]
            let ver = stream.read_u8().await?;
            if ver != SOCKS5_VERSION {
                bail!("unsupported socks version: {ver}");
            }
            let nmethods = stream.read_u8().await? as usize;
            if nmethods == 0 {
                bail!("socks5 greeting has zero methods");
            }
            let mut methods = vec![0u8; nmethods];
            stream.read_exact(&mut methods).await?;

            // Unconditionally require RFC 1929 username/password method `0x02`,
            // even when the current user snapshot is empty.
            if !methods.contains(&AUTH_USER_PASS) {
                let _ = stream
                    .write_all(&[SOCKS5_VERSION, AUTH_NO_ACCEPTABLE])
                    .await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
                bail!("client does not offer username/password auth");
            }
            stream.write_all(&[SOCKS5_VERSION, AUTH_USER_PASS]).await?;
            stream.flush().await?;

            // 2. RFC 1929 Username/Password subnegotiation
            let auth_ver = stream.read_u8().await?;
            if auth_ver != USERPASS_VERSION {
                bail!("unsupported socks5 auth version");
            }
            let ulen = stream.read_u8().await? as usize;
            let mut ubuf = vec![0u8; ulen];
            if ulen > 0 {
                stream.read_exact(&mut ubuf).await?;
            }
            let plen = stream.read_u8().await? as usize;
            let mut pbuf = vec![0u8; plen];
            if plen > 0 {
                stream.read_exact(&mut pbuf).await?;
            }

            let uname = std::str::from_utf8(&ubuf).unwrap_or("");
            let passwd = std::str::from_utf8(&pbuf).unwrap_or("");

            let snap = self.users.load_full();
            if let Some(user) = Self::match_user(&snap, uname, passwd) {
                self.ban_tracker.clear(client_ip);
                meta.user_id = Some(user.id);
                stream.write_all(&[USERPASS_VERSION, 0x00]).await?;
                stream.flush().await?;
            } else {
                self.ban_tracker.record_failure(client_ip);
                let _ = stream.write_all(&[USERPASS_VERSION, 0x01]).await;
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
                bail!("socks5 username/password authentication failed");
            }

            // 3. Request: [VER=0x05, CMD, RSV, ATYP, DST.ADDR, DST.PORT]
            let mut req_head = [0u8; 3];
            stream.read_exact(&mut req_head).await?;
            if req_head[0] != SOCKS5_VERSION {
                bail!("invalid socks5 request version: {}", req_head[0]);
            }
            let cmd = req_head[1];
            let target = read_addr(&mut stream).await?;

            match cmd {
                CMD_CONNECT => {
                    let bnd = meta.local_addr.map(TargetAddr::from);
                    write_reply(&mut stream, REP_SUCCEEDED, bnd.as_ref()).await?;
                    meta.target = Some(target);
                    meta.network = "tcp";
                    Ok(InboundOutcome::Stream { stream, meta })
                }
                CMD_UDP_ASSOCIATE => {
                    let Some(ref sessions) = self.udp_sessions else {
                        let _ = write_reply(&mut stream, REP_COMMAND_NOT_SUPPORTED, None).await;
                        bail!("unsupported socks5 cmd: {cmd}");
                    };
                    let uid = meta.user_id.expect("authenticated socks5 user_id");
                    let assoc_guard = UdpAssociationGuard::register(sessions, client_ip, uid);
                    let bnd_addr =
                        resolve_udp_associate_bind_addr(meta.local_addr, self.config.udp_bind_ip);
                    write_reply(&mut stream, REP_SUCCEEDED, Some(&bnd_addr)).await?;

                    let assoc_cancel = self.assoc_cancel.clone();
                    // Spawn a detached background task holding `assoc_guard` until the TCP
                    // control connection closes or `assoc_cancel` fires, allowing `handle_stream`
                    // to return immediately and exit the outer `InboundChain::accept` handshake timeout.
                    tokio::spawn(async move {
                        let _assoc_guard = assoc_guard;
                        let mut sink = tokio::io::sink();
                        tokio::select! {
                            _ = assoc_cancel.cancelled() => {
                                let _ = stream.shutdown().await;
                            }
                            _ = tokio::io::copy(&mut stream, &mut sink) => {}
                        }
                    });
                    Ok(InboundOutcome::Drained)
                }
                _ => {
                    let _ = write_reply(&mut stream, REP_COMMAND_NOT_SUPPORTED, None).await;
                    bail!("unsupported socks5 cmd: {cmd}");
                }
            }
        })
    }

    fn accept_tunnel_datagram<'a>(
        &'a self,
        datagram: BoxDatagram,
        mut meta: ConnectionMeta,
    ) -> BoxFuture<'a, Result<InboundOutcome>> {
        Box::pin(async move {
            let Some(ref sessions) = self.udp_sessions else {
                bail!("no socks5 udp association");
            };
            let client_ip = meta.effective_client_ip();
            let uid = sessions
                .get(&client_ip)
                .and_then(|v| v.last().copied())
                .ok_or_else(|| anyhow!("no socks5 udp association"))?;

            meta.user_id = Some(uid);
            meta.network = "udp";
            meta.skip_traffic_accounting = true;

            let wrapped =
                Socks5TunnelDatagram::new(datagram, Arc::clone(sessions), client_ip, uid);
            Ok(InboundOutcome::Datagram {
                datagram: Box::new(wrapped),
                meta,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::socks::addr::AUTH_NONE;

    #[tokio::test]
    async fn test_socks5_zero_users_rejects_auth_none_and_user_pass() {
        let mut cfg = Socks5InboundConfig::open_default();
        cfg.ban = Socks5BanConfig {
            enable: true,
            max_failures: 2,
            window: Duration::from_secs(60),
            ban_duration: Duration::from_secs(600),
        };
        let inbound = Socks5Inbound::new(cfg, &[]);
        let peer_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));

        // 1. 0 users + offering only AUTH_NONE (0x00) -> rejected with [0x05, 0xFF]
        {
            let (mut client_io, server_io) = tokio::io::duplex(1024);
            let meta = ConnectionMeta::new(SocketAddr::new(peer_ip, 40001), "tcp");
            let srv_fut = inbound.handle_stream(Box::new(server_io), meta);
            let cli_fut = async move {
                client_io
                    .write_all(&[SOCKS5_VERSION, 0x01, AUTH_NONE])
                    .await
                    .unwrap();
                client_io.flush().await.unwrap();
                let mut reply = [0u8; 2];
                client_io.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, [SOCKS5_VERSION, AUTH_NO_ACCEPTABLE]);
            };
            let (srv_res, ()) = tokio::join!(srv_fut, cli_fut);
            let Err(err) = srv_res else {
                panic!("0-user SOCKS5 must reject AUTH_NONE");
            };
            assert!(
                err.to_string()
                    .contains("client does not offer username/password auth"),
                "unexpected error: {err}"
            );
        }

        // 2. 0 users + offering AUTH_USER_PASS (0x02) -> selects [0x05, 0x02], rejects credentials with [0x01, 0x01], and records ban failures
        for attempt in 0..2u16 {
            assert!(!inbound.ban_tracker.is_banned(peer_ip));
            let (mut client_io, server_io) = tokio::io::duplex(1024);
            let meta = ConnectionMeta::new(SocketAddr::new(peer_ip, 40010 + attempt), "tcp");
            let srv_fut = inbound.handle_stream(Box::new(server_io), meta);
            let cli_fut = async move {
                client_io
                    .write_all(&[SOCKS5_VERSION, 0x02, AUTH_NONE, AUTH_USER_PASS])
                    .await
                    .unwrap();
                client_io.flush().await.unwrap();
                let mut method_reply = [0u8; 2];
                client_io.read_exact(&mut method_reply).await.unwrap();
                assert_eq!(method_reply, [SOCKS5_VERSION, AUTH_USER_PASS]);

                // RFC 1929 credentials: user="alice", pass="secret"
                client_io
                    .write_all(b"\x01\x05alice\x06secret")
                    .await
                    .unwrap();
                client_io.flush().await.unwrap();
                let mut auth_reply = [0u8; 2];
                client_io.read_exact(&mut auth_reply).await.unwrap();
                assert_eq!(auth_reply, [USERPASS_VERSION, 0x01]);
            };
            let (srv_res, ()) = tokio::join!(srv_fut, cli_fut);
            assert!(
                srv_res.is_err(),
                "0-user SOCKS5 must reject any username/password credentials"
            );
        }

        assert!(
            inbound.ban_tracker.is_banned(peer_ip),
            "repeated failed auth attempts on 0-user SOCKS5 must trigger IP ban"
        );
    }

    #[test]
    fn test_socks5_ban_tracker_capacity_cap_and_lazy_expiry_cleanup() {
        let tracker = Socks5BanTracker::with_capacity(
            Socks5BanConfig {
                enable: true,
                max_failures: 3,
                window: Duration::from_secs(60),
                ban_duration: Duration::from_secs(300),
            },
            16,
        );
        let t0 = Instant::now();

        // Flood 100 distinct source IPs at t0 -> map strictly bounded at capacity 16!
        for i in 0..100u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0A00_0001 + i));
            tracker.record_failure_at(ip, t0);
        }
        assert_eq!(tracker.failures.len(), 16);

        // Advance past 60s failure window -> lazy cleanup reclaims all expired entries on next failure!
        let new_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let t1 = t0 + Duration::from_secs(61);
        tracker.record_failure_at(new_ip, t1);
        assert_eq!(tracker.failures.len(), 1);
        tracker.record_failure_at(new_ip, t1 + Duration::from_secs(1));
        tracker.record_failure_at(new_ip, t1 + Duration::from_secs(2));
        assert!(tracker.is_banned_at(new_ip, t1 + Duration::from_secs(3)));
        assert!(!tracker.is_banned_at(new_ip, t1 + Duration::from_secs(305)));
    }

    #[tokio::test]
    async fn test_socks5_udp_associate_shared_port_bnd_addr_rules_codec_and_tunnel_datagram() {
        use crate::AsyncDatagram;
        use crate::transport::tunnel::TunnelDatagram;
        use crate::user::PanelCredential;

        // 1. Verify `resolve_udp_associate_bind_addr` ():
        // RFC1918 IPv4 & IPv6 ULA zero their IP while keeping the shared node listener port;
        // public IPv4 & global IPv6 preserve both IP and shared listener port.
        assert_eq!(
            resolve_udp_associate_bind_addr(Some("10.0.0.5:1080".parse().unwrap()), None),
            TargetAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1080)
        );
        assert_eq!(
            resolve_udp_associate_bind_addr(Some("172.20.1.9:1080".parse().unwrap()), None),
            TargetAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1080)
        );
        assert_eq!(
            resolve_udp_associate_bind_addr(
                Some("192.168.1.2:1080".parse().unwrap()),
                None
            ),
            TargetAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1080)
        );
        assert_eq!(
            resolve_udp_associate_bind_addr(
                Some("[::ffff:192.168.1.2]:1080".parse().unwrap()),
                None
            ),
            TargetAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1080)
        );
        assert_eq!(
            resolve_udp_associate_bind_addr(Some("[fd12::1]:1080".parse().unwrap()), None),
            TargetAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1080)
        );
        assert_eq!(
            resolve_udp_associate_bind_addr(
                Some("203.0.113.8:1080".parse().unwrap()),
                None
            ),
            TargetAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)), 1080)
        );
        assert_eq!(
            resolve_udp_associate_bind_addr(
                Some("[2001:db8::1]:1080".parse().unwrap()),
                None
            ),
            TargetAddr::new(
                IpAddr::V6("2001:db8::1".parse().unwrap()),
                1080
            )
        );

        let users = vec![
            ProxyUser {
                id: 10,
                speed_limit_bps: 0,
                device_limit: 0,
                tcp_limit: 0,
                credential: PanelCredential::UserPass {
                    username: "u10".to_string(),
                    password: "p10".to_string(),
                },
            },
            ProxyUser {
                id: 20,
                speed_limit_bps: 0,
                device_limit: 0,
                tcp_limit: 0,
                credential: PanelCredential::UserPass {
                    username: "u20".to_string(),
                    password: "p20".to_string(),
                },
            },
        ];
        let inbound = Arc::new(SocksInbound::new(SocksInboundConfig::default(), &users));
        let peer_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44));
        let target_dns = TargetAddr::new("8.8.8.8", 53);
        let raw_udp_pkt = inbound.encode_udp_packet(&target_dns, b"dns-ping").unwrap();

        // 2. Before `CMD_UDP_ASSOCIATE`, `peer_ip` is unauthorized on the shared UDP port!
        assert!(!inbound.has_udp_association(peer_ip));
        let unauth_err = inbound
            .decode_udp_packet(&raw_udp_pkt, peer_ip)
            .expect_err("unassociated peer_ip must be rejected");
        assert!(unauth_err.to_string().contains("no socks5 udp association"));

        let (_dummy_c, dummy_s) = tokio::io::duplex(1024);
        let unauth_tun = inbound
            .accept_tunnel_datagram(
                Box::new(TunnelDatagram::new(Box::new(dummy_s))),
                ConnectionMeta::new(SocketAddr::new(peer_ip, 50000), "udp"),
            )
            .await;
        let Err(unauth_tun_err) = unauth_tun else {
            panic!("accept_tunnel_datagram without active UDP_ASSOCIATE must fail");
        };
        assert!(
            unauth_tun_err
                .to_string()
                .contains("no socks5 udp association")
        );

        // Helper opening an authenticated `CMD_UDP_ASSOCIATE` TCP control connection.
        async fn open_udp_associate(
            inbound: Arc<SocksInbound>,
            peer_ip: IpAddr,
            peer_port: u16,
            local_addr: SocketAddr,
            user: &str,
            pass: &str,
        ) -> (
            tokio::io::DuplexStream,
            TargetAddr,
            tokio::task::JoinHandle<Result<InboundOutcome>>,
        ) {
            let (mut cli, srv) = tokio::io::duplex(2048);
            let mut meta = ConnectionMeta::new(SocketAddr::new(peer_ip, peer_port), "tcp");
            meta.local_addr = Some(local_addr);
            let handle = tokio::spawn(async move { inbound.handle_stream(Box::new(srv), meta).await });

            cli.write_all(&[SOCKS5_VERSION, 0x01, AUTH_USER_PASS])
                .await
                .unwrap();
            let mut mrep = [0u8; 2];
            cli.read_exact(&mut mrep).await.unwrap();
            assert_eq!(mrep, [SOCKS5_VERSION, AUTH_USER_PASS]);

            let mut cred = vec![USERPASS_VERSION, user.len() as u8];
            cred.extend_from_slice(user.as_bytes());
            cred.push(pass.len() as u8);
            cred.extend_from_slice(pass.as_bytes());
            cli.write_all(&cred).await.unwrap();
            let mut arep = [0u8; 2];
            cli.read_exact(&mut arep).await.unwrap();
            assert_eq!(arep, [USERPASS_VERSION, 0x00]);

            // CMD_UDP_ASSOCIATE (0x03) with 0.0.0.0:0
            cli.write_all(&[SOCKS5_VERSION, CMD_UDP_ASSOCIATE, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            cli.flush().await.unwrap();

            let mut rhdr = [0u8; 3];
            cli.read_exact(&mut rhdr).await.unwrap();
            assert_eq!(rhdr[0], SOCKS5_VERSION);
            assert_eq!(rhdr[1], REP_SUCCEEDED);
            assert_eq!(rhdr[2], 0x00);
            let bnd = read_addr(&mut cli).await.unwrap();
            (cli, bnd, handle)
        }

        // 3. Open two concurrent `CMD_UDP_ASSOCIATE` sessions from `peer_ip` (`uid=10`, then `uid=20`):
        // replies with shared node listener port `1080` (`0.0.0.0:1080` for RFC1918 local_addr `10.1.2.3:1080`)!
        let local_listen: SocketAddr = "10.1.2.3:1080".parse().unwrap();
        let (ctrl10, bnd10, h10) = open_udp_associate(
            Arc::clone(&inbound),
            peer_ip,
            50100,
            local_listen,
            "u10",
            "p10",
        )
        .await;
        assert_eq!(
            bnd10,
            TargetAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1080)
        );
        // `handle_stream` MUST return `Ok(InboundOutcome::Drained)` immediately after `REP_SUCCEEDED`
        // while keeping the UDP association alive in a detached background task!
        assert!(matches!(h10.await.unwrap().unwrap(), InboundOutcome::Drained));
        assert_eq!(inbound.lookup_udp_user(peer_ip), Some(10));

        let (ctrl20, bnd20, h20) = open_udp_associate(
            Arc::clone(&inbound),
            peer_ip,
            50101,
            local_listen,
            "u20",
            "p20",
        )
        .await;
        assert_eq!(bnd20.port, 1080);
        assert!(matches!(h20.await.unwrap().unwrap(), InboundOutcome::Drained));
        // LIFO `last().copied()` matches (`*(last - 4)`).
        assert_eq!(inbound.lookup_udp_user(peer_ip), Some(20));

        let (dec_dst, dec_payload, dec_uid) =
            inbound.decode_udp_packet(&raw_udp_pkt, peer_ip).unwrap();
        assert_eq!(dec_dst, target_dns);
        assert_eq!(&dec_payload[..], b"dns-ping");
        assert_eq!(dec_uid, Some(20));

        // 4. `accept_tunnel_datagram` sets `meta.skip_traffic_accounting == true` and enforces live session check!
        let (tun_cli_io, tun_srv_io) = tokio::io::duplex(16 * 1024);
        let tun_cli = TunnelDatagram::new(Box::new(tun_cli_io));
        let tun_srv = TunnelDatagram::new(Box::new(tun_srv_io));
        let outcome = inbound
            .accept_tunnel_datagram(
                Box::new(tun_srv),
                ConnectionMeta::new(SocketAddr::new(peer_ip, 50200), "udp"),
            )
            .await
            .unwrap();
        let InboundOutcome::Datagram {
            datagram: socks_dgram,
            meta: dgram_meta,
        } = outcome
        else {
            panic!("expected InboundOutcome::Datagram");
        };
        assert_eq!(dgram_meta.user_id, Some(20));
        assert!(
            dgram_meta.skip_traffic_accounting,
            "SOCKS5 UDP datagram MUST set meta.skip_traffic_accounting = true (`*(meta + 168) = 1`)"
        );

        tun_cli.send_to(b"dns-ping", &target_dns).await.unwrap();
        let (got_payload, got_dst) = socks_dgram.recv_from().await.unwrap();
        assert_eq!(got_dst, target_dns);
        assert_eq!(&got_payload[..], b"dns-ping");

        socks_dgram.send_to(b"dns-pong", &target_dns).await.unwrap();
        let (rep_data, rep_src) = tun_cli.recv_from().await.unwrap();
        assert_eq!(rep_src, target_dns);
        assert_eq!(&rep_data[..], b"dns-pong");

        // 5. Closing `u20`'s TCP control stream revokes `(peer_ip, 20)`:
        // `u20`'s tunnel datagram immediately fails with `"socks5 udp association closed"`,
        // while `u10`'s association on `peer_ip` remains active!
        drop(ctrl20);
        for _ in 0..100 {
            if inbound.lookup_udp_user(peer_ip) == Some(10) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(inbound.lookup_udp_user(peer_ip), Some(10));

        let closed_err = socks_dgram
            .send_to(b"after-close", &target_dns)
            .await
            .expect_err("send_to after u20 TCP control close must fail");
        assert_eq!(closed_err.to_string(), "socks5 udp association closed");

        // Closing `u10`'s TCP control stream prunes `peer_ip` completely from the map!
        drop(ctrl10);
        for _ in 0..100 {
            if !inbound.has_udp_association(peer_ip) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(!inbound.has_udp_association(peer_ip));
        assert!(inbound.decode_udp_packet(&raw_udp_pkt, peer_ip).is_err());
    }

    #[tokio::test]
    async fn test_socks5_udp_associate_survives_past_60s_inbound_chain_handshake_timeout() {
        use crate::chain::InboundChain;
        use crate::user::PanelCredential;

        let users = vec![ProxyUser {
            id: 77,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::UserPass {
                username: "long".to_string(),
                password: "lived".to_string(),
            },
        }];
        let inbound = Arc::new(SocksInbound::new(SocksInboundConfig::default(), &users));
        let chain = InboundChain::new(
            Vec::new(),
            Arc::clone(&inbound) as Arc<dyn InboundProtocolHandler>,
        )
        .with_handshake_timeout(Duration::from_millis(80));

        let peer_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88));
        let (mut cli, srv) = tokio::io::duplex(2048);
        let mut meta = ConnectionMeta::new(SocketAddr::new(peer_ip, 52000), "tcp");
        meta.local_addr = Some("203.0.113.10:1080".parse().unwrap());

        let accept_task = tokio::spawn(async move { chain.accept(Box::new(srv), meta).await });

        cli.write_all(&[SOCKS5_VERSION, 0x01, AUTH_USER_PASS])
            .await
            .unwrap();
        let mut mrep = [0u8; 2];
        cli.read_exact(&mut mrep).await.unwrap();
        assert_eq!(mrep, [SOCKS5_VERSION, AUTH_USER_PASS]);

        cli.write_all(b"\x01\x04long\x05lived").await.unwrap();
        let mut arep = [0u8; 2];
        cli.read_exact(&mut arep).await.unwrap();
        assert_eq!(arep, [USERPASS_VERSION, 0x00]);

        cli.write_all(&[SOCKS5_VERSION, CMD_UDP_ASSOCIATE, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        cli.flush().await.unwrap();

        let mut rhdr = [0u8; 3];
        cli.read_exact(&mut rhdr).await.unwrap();
        assert_eq!(rhdr, [SOCKS5_VERSION, REP_SUCCEEDED, 0x00]);
        let bnd = read_addr(&mut cli).await.unwrap();
        assert_eq!(
            bnd,
            TargetAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 1080)
        );

        // `InboundChain::accept` returns immediately without waiting for `cli` to close!
        let outcome = accept_task.await.unwrap().unwrap();
        assert!(matches!(outcome, InboundOutcome::Drained));
        assert!(inbound.has_udp_association(peer_ip));

        // Sleep 200ms (2.5x beyond the configured 80ms `InboundChain` handshake timeout):
        // the UDP association MUST still be alive!
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(inbound.has_udp_association(peer_ip));

        let dst = TargetAddr::new("1.1.1.1", 53);
        let pkt = inbound.encode_udp_packet(&dst, b"still-associated-at-125s").unwrap();
        let (got_dst, got_data, got_uid) = inbound.decode_udp_packet(&pkt, peer_ip).unwrap();
        assert_eq!(got_dst, dst);
        assert_eq!(&got_data[..], b"still-associated-at-125s");
        assert_eq!(got_uid, Some(77));

        // Now client closes TCP control stream -> association unregisters cleanly!
        drop(cli);
        for _ in 0..40 {
            if !inbound.has_udp_association(peer_ip) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!inbound.has_udp_association(peer_ip));
    }

    #[tokio::test]
    async fn test_socks5_cancel_associations_and_drop_immediately_shutdown_control_streams() {
        use crate::user::PanelCredential;

        let users = vec![ProxyUser {
            id: 99,
            speed_limit_bps: 0,
            device_limit: 0,
            tcp_limit: 0,
            credential: PanelCredential::UserPass {
                username: "u99".to_string(),
                password: "p99".to_string(),
            },
        }];

        async fn handshake_udp_assoc(
            inbound: Arc<SocksInbound>,
            peer_ip: IpAddr,
        ) -> tokio::io::DuplexStream {
            let (mut cli, srv) = tokio::io::duplex(2048);
            let mut meta = ConnectionMeta::new(SocketAddr::new(peer_ip, 53100), "tcp");
            meta.local_addr = Some("203.0.113.20:1080".parse().unwrap());
            let h = tokio::spawn(async move { inbound.handle_stream(Box::new(srv), meta).await });

            cli.write_all(&[SOCKS5_VERSION, 0x01, AUTH_USER_PASS])
                .await
                .unwrap();
            let mut mrep = [0u8; 2];
            cli.read_exact(&mut mrep).await.unwrap();
            cli.write_all(b"\x01\x03u99\x03p99").await.unwrap();
            let mut arep = [0u8; 2];
            cli.read_exact(&mut arep).await.unwrap();
            cli.write_all(&[SOCKS5_VERSION, CMD_UDP_ASSOCIATE, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            cli.flush().await.unwrap();

            let mut rhdr = [0u8; 3];
            cli.read_exact(&mut rhdr).await.unwrap();
            let _bnd = read_addr(&mut cli).await.unwrap();
            assert!(matches!(h.await.unwrap().unwrap(), InboundOutcome::Drained));
            cli
        }

        // 1. Explicit `cancel_associations()` shuts down active TCP control stream and drops `assoc_guard`!
        let peer_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        let inbound1 = Arc::new(SocksInbound::new(SocksInboundConfig::default(), &users));
        let mut ctrl1 = handshake_udp_assoc(Arc::clone(&inbound1), peer_ip).await;
        assert!(inbound1.has_udp_association(peer_ip));

        inbound1.cancel_associations();

        let mut eof_buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(2), ctrl1.read(&mut eof_buf))
            .await
            .expect("client control stream must immediately receive EOF upon cancel_associations()")
            .unwrap();
        assert_eq!(n, 0);
        for _ in 0..40 {
            if !inbound1.has_udp_association(peer_ip) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!inbound1.has_udp_association(peer_ip));

        // 2. Dropping `SocksInbound` also triggers `assoc_cancel` via `Drop`!
        let inbound2 = Arc::new(SocksInbound::new(SocksInboundConfig::default(), &users));
        let mut ctrl2 = handshake_udp_assoc(Arc::clone(&inbound2), peer_ip).await;
        assert!(inbound2.has_udp_association(peer_ip));
        drop(inbound2);

        let n2 = tokio::time::timeout(Duration::from_secs(2), ctrl2.read(&mut eof_buf))
            .await
            .expect("client control stream must immediately receive EOF when SocksInbound is dropped")
            .unwrap();
        assert_eq!(n2, 0);
    }
}
