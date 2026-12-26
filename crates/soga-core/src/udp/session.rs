use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use soga_proxy::transport::proxy_protocol::encode_proxy_protocol_v2;
use soga_proxy::{BoxDatagram, TargetAddr};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::activity::ActivityTimer;

/// Decision returned by the per-packet uplink UDP hook (handling first-packet QUIC/BT sniff,
/// 7-stage `AuditEngine` check, and DNS target resolution).
pub enum UdpPacketDecision {
    /// Forward `payload` to `effective_target`.
    Forward { effective_target: TargetAddr },
    /// Drop this datagram silently (e.g. audit block on one destination without tearing down full-cone association).
    DropPacket,
    /// Terminate the entire UDP session immediately (e.g. BitTorrent ban or fatal policy violation).
    TerminateSession,
}

/// Statistics returned when a [`UdpSession`] closes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpSessionStats {
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub up_packets: u64,
    pub down_packets: u64,
}

/// Optional Proxy Protocol v2 source/destination envelope prepended on the first outbound UDP datagram
/// when `send_udp_proxy_protocol = true` in `routes.toml`.
#[derive(Clone, Copy, Debug)]
pub struct UdpProxyProtocolEnvelope {
    pub client_real_addr: SocketAddr,
    pub local_inbound_addr: SocketAddr,
}

/// Wraps an outbound [`BoxDatagram`] to prepend a HAProxy Proxy Protocol v2 UDP header
/// on the initial packet (`send_udp_proxy_protocol`).
pub struct PpV2OutboundDatagram {
    inner: BoxDatagram,
    envelope: UdpProxyProtocolEnvelope,
    sent_first: std::sync::atomic::AtomicBool,
}

impl PpV2OutboundDatagram {
    pub fn new(inner: BoxDatagram, envelope: UdpProxyProtocolEnvelope) -> Self {
        Self {
            inner,
            envelope,
            sent_first: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl soga_proxy::AsyncDatagram for PpV2OutboundDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> soga_proxy::BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if !self
                .sent_first
                .swap(true, std::sync::atomic::Ordering::AcqRel)
            {
                let mut framed = BytesMut::with_capacity(64 + payload.len());
                encode_proxy_protocol_v2(
                    self.envelope.client_real_addr,
                    self.envelope.local_inbound_addr,
                    true,
                    &[],
                    &mut framed,
                )
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                framed.extend_from_slice(payload);
                self.inner.send_to(&framed, target).await?;
                Ok(payload.len())
            } else {
                self.inner.send_to(payload, target).await
            }
        })
    }

    fn recv_from<'a>(&'a self) -> soga_proxy::BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        self.inner.recv_from()
    }
}

/// Returns `true` for per-destination transient UDP `send_to` errors (such as an unreachable route,
/// broadcast `EACCES` permission denial, unsupported address family on a single packet, or oversized
/// datagram `EMSGSIZE`) that must drop only the offending packet rather than tearing down the entire
/// multi-target UDP association.
fn is_per_destination_udp_send_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::InvalidInput
    ) {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error()
        && matches!(
            code,
            libc::EACCES
                | libc::EAFNOSUPPORT
                | libc::EMSGSIZE
                | libc::ENETUNREACH
                | libc::EHOSTUNREACH
                | libc::EHOSTDOWN
                | libc::EADDRNOTAVAIL
                | libc::ECONNREFUSED
        )
    {
        return true;
    }
    #[cfg(windows)]
    if let Some(code) = err.raw_os_error()
        && matches!(
            code,
            10013 | 10040 | 10047 | 10049 | 10051 | 10061 | 10064 | 10065
        )
    {
        return true;
    }
    false
}

/// Single-task stackless UDP session multiplexer.
///
/// Multiplexes an inbound [`BoxDatagram`] and an outbound [`BoxDatagram`] inside a single
/// `tokio::select!` state machine with [`ActivityTimer`] idle eviction, per-packet sniffing/audit
/// hook, and real-time uplink/downlink byte accounting.
pub struct UdpSession;

impl UdpSession {
    #[allow(clippy::too_many_arguments)]
    pub async fn relay_datagrams<H, Fut, FUp, FDown>(
        client: BoxDatagram,
        outbound: BoxDatagram,
        activity: Arc<ActivityTimer>,
        idle_timeout: Duration,
        cancel: CancellationToken,
        user_cancel: Option<CancellationToken>,
        mut inspect_uplink: H,
        mut on_up: FUp,
        mut on_down: FDown,
    ) -> io::Result<UdpSessionStats>
    where
        H: FnMut(Bytes, TargetAddr) -> Fut,
        Fut: Future<Output = UdpPacketDecision>,
        FUp: FnMut(u64),
        FDown: FnMut(u64, &TargetAddr),
    {
        let mut stats = UdpSessionStats::default();
        if user_cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
            return Ok(stats);
        }
        let effective_timeout = idle_timeout.max(Duration::from_millis(50));
        activity.touch();

        loop {
            let sleep_dur = activity
                .remaining(effective_timeout)
                .max(Duration::from_millis(10));
            let user_cancelled_fut = async {
                match &user_cancel {
                    Some(tok) => tok.cancelled().await,
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                biased;

                _ = cancel.cancelled() => {
                    return Ok(stats);
                }

                _ = user_cancelled_fut => {
                    return Ok(stats);
                }

                up_res = client.recv_from() => {
                    let (payload, orig_target) = match up_res {
                        Ok(pair) => pair,
                        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(stats),
                        Err(e) => return Err(e),
                    };
                    activity.touch();
                    let pkt_len = payload.len() as u64;

                    match inspect_uplink(payload.clone(), orig_target).await {
                        UdpPacketDecision::Forward { effective_target } => {
                            match outbound.send_to(&payload, &effective_target).await {
                                Ok(_) => {
                                    stats.up_bytes = stats.up_bytes.saturating_add(pkt_len);
                                    stats.up_packets = stats.up_packets.saturating_add(1);
                                    on_up(pkt_len);
                                }
                                Err(e) if is_per_destination_udp_send_error(&e) => {
                                    tracing::debug!(
                                        target = %effective_target,
                                        error = %e,
                                        "dropping single UDP datagram due to per-destination send error"
                                    );
                                }
                                Err(e) => return Err(e),
                            }
                        }
                        UdpPacketDecision::DropPacket => {}
                        UdpPacketDecision::TerminateSession => {
                            return Ok(stats);
                        }
                    }
                }

                down_res = outbound.recv_from() => {
                    let (payload, src_addr) = match down_res {
                        Ok(pair) => pair,
                        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(stats),
                        Err(e) => return Err(e),
                    };
                    activity.touch();
                    let pkt_len = payload.len() as u64;
                    client.send_to(&payload, &src_addr).await?;
                    stats.down_bytes = stats.down_bytes.saturating_add(pkt_len);
                    stats.down_packets = stats.down_packets.saturating_add(1);
                    on_down(pkt_len, &src_addr);
                }

                _ = tokio::time::sleep(sleep_dur) => {
                    if activity.is_expired(effective_timeout) {
                        return Ok(stats);
                    }
                }
            }
        }
    }
}

/// Adapts an `mpsc::Receiver<(Bytes, TargetAddr)>` + custom downlink reply closure into a [`soga_proxy::AsyncDatagram`],
/// enabling connectionless Shadowsocks / SSR UDP NAT sessions to plug straight into [`UdpSession::relay_datagrams`]
/// across all 12 outbound protocols (including Trojan/VLESS/Hysteria2/Mieru/SOCKS5/UoT outbounds)!
pub struct ChannelInboundDatagram {
    rx: tokio::sync::Mutex<mpsc::Receiver<(Bytes, TargetAddr)>>,
    reply_fn: Arc<
        dyn Fn(Bytes, TargetAddr) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send>>
            + Send
            + Sync,
    >,
}

impl ChannelInboundDatagram {
    pub fn new<F, Fut>(rx: mpsc::Receiver<(Bytes, TargetAddr)>, reply_fn: F) -> Self
    where
        F: Fn(Bytes, TargetAddr) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<usize>> + Send + 'static,
    {
        Self {
            rx: tokio::sync::Mutex::new(rx),
            reply_fn: Arc::new(move |b, t| Box::pin(reply_fn(b, t))),
        }
    }
}

impl soga_proxy::AsyncDatagram for ChannelInboundDatagram {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a TargetAddr,
    ) -> soga_proxy::BoxFuture<'a, io::Result<usize>> {
        let bytes = Bytes::copy_from_slice(payload);
        let t = target.clone();
        let f = Arc::clone(&self.reply_fn);
        Box::pin(async move { (f)(bytes, t).await })
    }

    fn recv_from<'a>(&'a self) -> soga_proxy::BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
        Box::pin(async move {
            let mut guard = self.rx.lock().await;
            guard.recv().await.ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "UDP NAT session channel closed")
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use soga_proxy::transport::udp::{DirectUdpDatagram, UdpSocketOptions};
    use tokio::net::UdpSocket;

    use super::*;

    #[tokio::test]
    async fn test_udp_session_zero_idle_echo_and_idle_eviction() {
        // Local UDP echo server
        let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_sock.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((n, peer)) = echo_sock.recv_from(&mut buf).await {
                let _ = echo_sock.send_to(&buf[..n], peer).await;
            }
        });

        let (tx, rx) = mpsc::channel::<(Bytes, TargetAddr)>(16);
        let (reply_tx, mut reply_rx) = mpsc::channel::<(Bytes, TargetAddr)>(16);

        let inbound = Box::new(ChannelInboundDatagram::new(rx, move |b, t| {
            let rtx = reply_tx.clone();
            async move {
                let len = b.len();
                let _ = rtx.send((b, t)).await;
                Ok(len)
            }
        }));
        let outbound = Box::new(DirectUdpDatagram::bind(&UdpSocketOptions::client_default()).unwrap());

        let up_bytes = Arc::new(AtomicU64::new(0));
        let down_bytes = Arc::new(AtomicU64::new(0));
        let up_c = Arc::clone(&up_bytes);
        let down_c = Arc::clone(&down_bytes);

        let activity = Arc::new(ActivityTimer::new());
        let cancel = CancellationToken::new();

        tx.send((Bytes::from_static(b"quic-udp-ping"), TargetAddr::from(echo_addr)))
            .await
            .unwrap();

        let stats = UdpSession::relay_datagrams(
            inbound,
            outbound,
            activity,
            Duration::from_millis(120),
            cancel,
            None,
            |_pkt, target| async move {
                UdpPacketDecision::Forward {
                    effective_target: target,
                }
            },
            move |n| {
                up_c.fetch_add(n, Ordering::SeqCst);
            },
            move |n, src| {
                assert_eq!(*src, TargetAddr::from(echo_addr));
                down_c.fetch_add(n, Ordering::SeqCst);
            },
        )
        .await
        .unwrap();

        let (reply_payload, reply_src) = reply_rx.recv().await.unwrap();
        assert_eq!(reply_payload.as_ref(), b"quic-udp-ping");
        assert_eq!(reply_src, TargetAddr::from(echo_addr));
        assert_eq!(stats.up_bytes, 13);
        assert_eq!(stats.down_bytes, 13);
        assert_eq!(up_bytes.load(Ordering::SeqCst), 13);
        assert_eq!(down_bytes.load(Ordering::SeqCst), 13);

        echo_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_udp_session_terminates_immediately_on_user_cancel() {
        let (_tx, rx) = mpsc::channel::<(Bytes, TargetAddr)>(16);
        let inbound = Box::new(ChannelInboundDatagram::new(rx, |_b, _t| async { Ok(0) }));
        let outbound =
            Box::new(DirectUdpDatagram::bind(&UdpSocketOptions::client_default()).unwrap());

        let node_cancel = CancellationToken::new();
        let user_cancel = CancellationToken::new();
        let user_cancel_trigger = user_cancel.clone();

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            user_cancel_trigger.cancel();
        });

        let stats = tokio::time::timeout(
            Duration::from_secs(2),
            UdpSession::relay_datagrams(
                inbound,
                outbound,
                Arc::new(ActivityTimer::new()),
                Duration::from_secs(300),
                node_cancel,
                Some(user_cancel),
                |_pkt, target| async move {
                    UdpPacketDecision::Forward {
                        effective_target: target,
                    }
                },
                |_| {},
                |_, _| {},
            ),
        )
        .await
        .expect("user_cancel must interrupt long UDP idle timeout promptly")
        .unwrap();

        assert_eq!(stats.up_packets, 0);
    }

    #[tokio::test]
    async fn test_udp_session_ignores_per_destination_transient_send_errors() {
                struct FlakyPerDestDatagram {
            inner: DirectUdpDatagram,
            unreach_port: u16,
            emsgsize_port: u16,
            broadcast_port: u16,
        }

        impl soga_proxy::AsyncDatagram for FlakyPerDestDatagram {
            fn send_to<'a>(
                &'a self,
                payload: &'a [u8],
                target: &'a TargetAddr,
            ) -> soga_proxy::BoxFuture<'a, io::Result<usize>> {
                Box::pin(async move {
                    if target.port == self.unreach_port {
                        return Err(io::Error::new(
                            io::ErrorKind::NetworkUnreachable,
                            "simulated ENETUNREACH",
                        ));
                    }
                    if target.port == self.emsgsize_port {
                        #[cfg(unix)]
                        return Err(io::Error::from_raw_os_error(libc::EAFNOSUPPORT));
                        #[cfg(not(unix))]
                        return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "af"));
                    }
                    if target.port == self.broadcast_port {
                        #[cfg(unix)]
                        return Err(io::Error::from_raw_os_error(libc::EACCES));
                        #[cfg(not(unix))]
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "broadcast EACCES",
                        ));
                    }
                    self.inner.send_to(payload, target).await
                })
            }

            fn recv_from<'a>(
                &'a self,
            ) -> soga_proxy::BoxFuture<'a, io::Result<(Bytes, TargetAddr)>> {
                self.inner.recv_from()
            }
        }

        let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_sock.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let (n, peer) = echo_sock.recv_from(&mut buf).await.unwrap();
            echo_sock.send_to(&buf[..n], peer).await.unwrap();
        });

        let (tx, rx) = mpsc::channel::<(Bytes, TargetAddr)>(16);
        let (reply_tx, mut reply_rx) = mpsc::channel::<(Bytes, TargetAddr)>(16);
        let inbound = Box::new(ChannelInboundDatagram::new(rx, move |b, t| {
            let rtx = reply_tx.clone();
            async move {
                let len = b.len();
                let _ = rtx.send((b, t)).await;
                Ok(len)
            }
        }));
        let outbound = Box::new(FlakyPerDestDatagram {
            inner: DirectUdpDatagram::bind(&UdpSocketOptions::client_default()).unwrap(),
            unreach_port: 65531,
            emsgsize_port: 65532,
            broadcast_port: 65533,
        });

        tx.send((
            Bytes::from_static(b"drop-1"),
            TargetAddr::new("127.0.0.1", 65531),
        ))
        .await
        .unwrap();
        tx.send((
            Bytes::from_static(b"drop-2"),
            TargetAddr::new("127.0.0.1", 65532),
        ))
        .await
        .unwrap();
        tx.send((
            Bytes::from_static(b"drop-broadcast-eacces"),
            TargetAddr::new("255.255.255.255", 65533),
        ))
        .await
        .unwrap();
        tx.send((Bytes::from_static(b"survives"), TargetAddr::from(echo_addr)))
            .await
            .unwrap();

        let stats = UdpSession::relay_datagrams(
            inbound,
            outbound,
            Arc::new(ActivityTimer::new()),
            Duration::from_millis(120),
            CancellationToken::new(),
            None,
            |_pkt, target| async move {
                UdpPacketDecision::Forward {
                    effective_target: target,
                }
            },
            |_| {},
            |_, _| {},
        )
        .await
        .expect("transient per-destination send errors must not abort UDP session");

        let (reply, _) = reply_rx.recv().await.unwrap();
        assert_eq!(reply.as_ref(), b"survives");
        assert_eq!(stats.up_packets, 1);
        assert_eq!(stats.down_packets, 1);
        echo_task.await.unwrap();
    }
}
