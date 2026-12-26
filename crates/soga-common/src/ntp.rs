use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::{UdpSocket, lookup_host};
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub const NTP_SERVERS: &[&str] = &[
    "ntp.aliyun.com",
    "pool.ntp.org",
    "asia.pool.ntp.org",
    "time.asia.apple.com",
    "time.windows.com",
    "cn.ntp.org.cn",
    "edu.ntp.org.cn",
];

pub const NTP_PORT: u16 = 123;
/// Seconds between NTP prime epoch (`1900-01-01T00:00:00Z`) and UNIX epoch (`1970-01-01T00:00:00Z`).
pub const NTP_UNIX_EPOCH_OFFSET: u64 = 2_208_988_800;

const NTP_PACKET_LEN: usize = 48;
const PER_SERVER_TIMEOUT: Duration = Duration::from_secs(3);
const SYNC_INTERVAL: Duration = Duration::from_secs(3600);
const MAX_REFERENCE_AGE_NS: i128 = 36 * 3600 * 1_000_000_000; // 36 hours
const MAX_ROOT_DISTANCE_NS: u64 = 5_000_000_000; // 5 seconds
const PAIRWISE_CONSENSUS_TOLERANCE_NS: u64 = 10_000_000_000; // 10 seconds

/// Global calibrated clock offset (`true_utc_ns - system_clock_ns`) in nanoseconds.
pub static CLOCK_OFFSET_NS: AtomicI64 = AtomicI64::new(0);

fn raw_system_unix_nanos() -> i128 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    }
}

/// Returns NTP-calibrated UNIX timestamp in nanoseconds.
pub fn now_unix_nanos() -> i128 {
    let sys_ns = raw_system_unix_nanos();
    let offset_ns = CLOCK_OFFSET_NS.load(Ordering::Relaxed) as i128;
    sys_ns + offset_ns
}

/// Returns NTP-calibrated UNIX timestamp in seconds.
pub fn now_secs() -> u64 {
    let ns = now_unix_nanos();
    if ns <= 0 {
        0
    } else {
        (ns / 1_000_000_000) as u64
    }
}

/// Returns NTP-calibrated UNIX timestamp in milliseconds.
pub fn now_millis() -> u64 {
    let ns = now_unix_nanos();
    if ns <= 0 {
        0
    } else {
        (ns / 1_000_000) as u64
    }
}

/// Encodes a UNIX nanosecond timestamp into a 64-bit NTP timestamp (`seconds << 32 | fraction`).
pub fn unix_nanos_to_ntp_raw(unix_ns: i128) -> u64 {
    let secs = unix_ns.div_euclid(1_000_000_000);
    let subsec_ns = unix_ns.rem_euclid(1_000_000_000) as u128;
    let ntp_secs = (secs + NTP_UNIX_EPOCH_OFFSET as i128) as u64 & 0xFFFF_FFFF;
    let ntp_frac = ((subsec_ns << 32) / 1_000_000_000) as u64 & 0xFFFF_FFFF;
    (ntp_secs << 32) | ntp_frac
}

/// Decodes a 64-bit NTP timestamp into UNIX nanoseconds, handling RFC 4330 / RFC 5905
/// Era 0 (`MSB == 1`, `1968..2036`) and Era 1 (`MSB == 0`, `2036..2104`) rollover.
pub fn ntp_raw_to_unix_nanos(ntp_raw: u64) -> i128 {
    let secs_u32 = (ntp_raw >> 32) as u32;
    let frac_u32 = (ntp_raw & 0xFFFF_FFFF) as u32;
    let full_ntp_secs: i128 = if (secs_u32 & 0x8000_0000) != 0 {
        i128::from(secs_u32)
    } else {
        i128::from(secs_u32) + 0x1_0000_0000
    };
    let frac_ns = ((u128::from(frac_u32) * 1_000_000_000) >> 32) as i128;
    full_ntp_secs * 1_000_000_000 + frac_ns - (NTP_UNIX_EPOCH_OFFSET as i128) * 1_000_000_000
}

/// Builds a 48-byte RFC 5905 NTPv4 client request packet (`LI=0, VN=4, Mode=3`)
/// and returns `(packet, t1_ntp_raw)`.
pub fn build_ntp_request(t1_unix_ns: i128) -> ([u8; NTP_PACKET_LEN], u64) {
    let mut pkt = [0u8; NTP_PACKET_LEN];
    pkt[0] = 0x23; // LI = 0, VN = 4, Mode = 3 (Client)
    let t1_raw = unix_nanos_to_ntp_raw(t1_unix_ns);
    pkt[40..48].copy_from_slice(&t1_raw.to_be_bytes());
    (pkt, t1_raw)
}

/// Validated NTPv4 measurement candidate containing estimated clock offset and root sync distance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NtpSample {
    pub offset_ns: i64,
    pub root_distance_ns: u64,
}

/// Parses and validates a 48-byte NTPv4 server response against all 6 RFC 5905 security checks:
/// 1. `len >= 48`, `LI != 3` (synchronized), and `Mode == 4` (Server).
/// 2. `Stratum` in `1..=15` (rejects Kiss-o'-Death `0` and unsynchronized `>= 16`).
/// 3. `Originate Timestamp == T1` bit-for-bit anti-spoofing check, plus non-zero `Ref`/`T2`/`T3`.
/// 4. Monotonic server timestamps (`T3 >= T2`).
/// 5. Reference clock age `T3 - Ref <= 36 hours`.
/// 6. Root synchronization distance `RootDelay/2 + RootDispersion + RTT/2 <= 5 seconds`.
pub fn parse_ntp_response(
    resp: &[u8],
    expected_t1_raw: u64,
    t1_unix_ns: i128,
    t4_unix_ns: i128,
) -> anyhow::Result<NtpSample> {
    if resp.len() < NTP_PACKET_LEN {
        anyhow::bail!("bad ntp response: packet too short ({})", resp.len());
    }

    let hdr = resp[0];
    let li = hdr >> 6;
    let mode = hdr & 0x07;
    if li == 3 || mode != 4 {
        anyhow::bail!("bad ntp response: invalid LI ({li}) or mode ({mode})");
    }

    let stratum = resp[1];
    if !(1..=15).contains(&stratum) {
        anyhow::bail!("bad ntp response: invalid stratum ({stratum})");
    }

    let ref_raw = u64::from_be_bytes(resp[16..24].try_into().expect("8-byte slice"));
    let orig_raw = u64::from_be_bytes(resp[24..32].try_into().expect("8-byte slice"));
    let recv_raw = u64::from_be_bytes(resp[32..40].try_into().expect("8-byte slice"));
    let tx_raw = u64::from_be_bytes(resp[40..48].try_into().expect("8-byte slice"));

    if orig_raw != expected_t1_raw {
        anyhow::bail!("bad ntp response: originate timestamp mismatch");
    }
    if ref_raw == 0 || recv_raw == 0 || tx_raw == 0 {
        anyhow::bail!("bad ntp response: zero timestamp field");
    }

    let ref_ns = ntp_raw_to_unix_nanos(ref_raw);
    let t2_ns = ntp_raw_to_unix_nanos(recv_raw);
    let t3_ns = ntp_raw_to_unix_nanos(tx_raw);

    if t3_ns < t2_ns {
        anyhow::bail!("bad ntp response: non-monotonic server timestamps (T3 < T2)");
    }

    let ref_age_ns = t3_ns - ref_ns;
    if ref_age_ns > MAX_REFERENCE_AGE_NS {
        anyhow::bail!("bad ntp response: stale reference timestamp");
    }

    let rtt_ns_i128 = ((t4_unix_ns - t1_unix_ns) - (t3_ns - t2_ns)).max(0);
    let rtt_ns = u64::try_from(rtt_ns_i128).unwrap_or(u64::MAX);

    let root_delay_raw = u64::from(u32::from_be_bytes(
        resp[4..8].try_into().expect("4-byte slice"),
    ));
    let root_disp_raw = u64::from(u32::from_be_bytes(
        resp[8..12].try_into().expect("4-byte slice"),
    ));

    let half_root_delay_ns = (1_000_000_000u64.saturating_mul(root_delay_raw)) >> 17;
    let root_disp_ns = (1_000_000_000u64.saturating_mul(root_disp_raw)) >> 16;
    let root_distance_ns = (rtt_ns >> 1)
        .saturating_add(half_root_delay_ns)
        .saturating_add(root_disp_ns);

    if root_distance_ns > MAX_ROOT_DISTANCE_NS {
        anyhow::bail!(
            "bad ntp response: root synchronization distance {}ns exceeds 5s",
            root_distance_ns
        );
    }

    let offset_i128 = ((t2_ns - t1_unix_ns) + (t3_ns - t4_unix_ns)) / 2;
    let offset_ns = i64::try_from(offset_i128)
        .map_err(|_| anyhow::anyhow!("bad ntp response: clock offset overflow"))?;

    Ok(NtpSample {
        offset_ns,
        root_distance_ns,
    })
}

/// Applies the 10-second pairwise consensus filter across candidate NTP samples:
/// - Requires `>= 2` validated samples.
/// - Sorts candidates by `root_distance_ns` ascending (best synchronization quality first).
/// - Selects the first pair `(i, j)` with `|offset_i - offset_j| <= 10s` and returns their midpoint.
/// - Returns `None` when `< 2` samples arrived or `>= 2` samples all disagree by `> 10s`.
pub fn select_consensus_offset(samples: &[NtpSample]) -> Option<i64> {
    if samples.len() < 2 {
        return None;
    }

    let mut sorted = samples.to_vec();
    sorted.sort_by_key(|s| s.root_distance_ns);

    for i in 0..sorted.len() {
        for j in (i + 1)..sorted.len() {
            let a = sorted[i].offset_ns;
            let b = sorted[j].offset_ns;
            if a.abs_diff(b) <= PAIRWISE_CONSENSUS_TOLERANCE_NS {
                let midpoint = ((i128::from(a) + i128::from(b)) / 2) as i64;
                return Some(midpoint);
            }
        }
    }

    None
}

async fn resolve_dual_stack_targets(server: &str) -> Vec<SocketAddr> {
    let lookup_fut = async {
        if let Ok(addr) = server.parse::<SocketAddr>() {
            return Ok::<Vec<SocketAddr>, std::io::Error>(vec![addr]);
        }
        // Check if an explicit `host:port` or `[ipv6]:port` was provided.
        let has_port = if server.starts_with('[') {
            server.contains("]:")
        } else {
            server.contains(':')
        };
        if has_port {
            Ok(lookup_host(server).await?.collect::<Vec<_>>())
        } else {
            Ok(lookup_host((server, NTP_PORT)).await?.collect::<Vec<_>>())
        }
    };

    let Ok(Ok(addrs)) = tokio::time::timeout(PER_SERVER_TIMEOUT, lookup_fut).await else {
        return Vec::new();
    };

    let mut first_v4: Option<SocketAddr> = None;
    let mut first_v6: Option<SocketAddr> = None;
    for addr in addrs {
        match addr {
            SocketAddr::V4(_) if first_v4.is_none() => first_v4 = Some(addr),
            SocketAddr::V6(_) if first_v6.is_none() => first_v6 = Some(addr),
            _ => {}
        }
        if first_v4.is_some() && first_v6.is_some() {
            break;
        }
    }

    let mut out = Vec::with_capacity(2);
    if let Some(v4) = first_v4 {
        out.push(v4);
    }
    if let Some(v6) = first_v6 {
        out.push(v6);
    }
    out
}

async fn query_ntp_addr(target: SocketAddr) -> anyhow::Result<NtpSample> {
    let bind_addr = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };

    tokio::time::timeout(PER_SERVER_TIMEOUT, async move {
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(target).await?;

        let t1_unix_ns = raw_system_unix_nanos();
        let (req_pkt, t1_raw) = build_ntp_request(t1_unix_ns);
        sock.send(&req_pkt).await?;

        let mut resp_buf = [0u8; 64];
        let n = sock.recv(&mut resp_buf).await?;
        let t4_unix_ns = raw_system_unix_nanos();

        parse_ntp_response(&resp_buf[..n], t1_raw, t1_unix_ns, t4_unix_ns)
    })
    .await
    .map_err(|_| anyhow::anyhow!("ntp query to {} timed out", target))?
}

/// Queries the provided NTP servers sequentially in list order (up to 1 IPv4 + 1 IPv6 address
/// per host), validates responses against RFC 5905, checks each valid sample immediately against
/// previously collected samples for `<= 10s` pairwise consensus, updates [`CLOCK_OFFSET_NS`], and
/// short-circuits as soon as the first agreeing pair is found.
pub async fn sync_once_with_servers(servers: &[&str]) -> anyhow::Result<i64> {
    let mut any_resolved = false;
    let mut samples: Vec<NtpSample> = Vec::new();

    for &srv in servers {
        let addrs = resolve_dual_stack_targets(srv).await;
        if addrs.is_empty() {
            continue;
        }
        any_resolved = true;

        for addr in addrs {
            let Ok(sample) = query_ntp_addr(addr).await else {
                continue;
            };
            for prev in &samples {
                if prev.offset_ns.abs_diff(sample.offset_ns) <= PAIRWISE_CONSENSUS_TOLERANCE_NS {
                    let offset_ns =
                        ((i128::from(prev.offset_ns) + i128::from(sample.offset_ns)) / 2) as i64;
                    CLOCK_OFFSET_NS.store(offset_ns, Ordering::Relaxed);
                    return Ok(offset_ns);
                }
            }
            samples.push(sample);
        }
    }

    if !any_resolved {
        anyhow::bail!("ntp sync failed: could not resolve any upstream server");
    }
    anyhow::bail!(
        "ntp sync failed: no consensus across {} valid samples",
        samples.len()
    )
}

/// Performs a single dual-stack NTPv4 consensus synchronization pass across [`NTP_SERVERS`].
pub async fn sync_once() -> anyhow::Result<i64> {
    sync_once_with_servers(NTP_SERVERS).await
}

/// Runs the background 3600-second NTP calibration loop until `shutdown` signals `true`
/// (or all senders are dropped).
pub async fn run_sync_loop(mut shutdown: watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }

    loop {
        tokio::select! {
            res = sync_once() => {
                let _ = res;
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(SYNC_INTERVAL) => {}
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}

/// Spawns [`run_sync_loop`] onto the current Tokio runtime.
pub fn spawn_sync_task(shutdown: watch::Receiver<bool>) -> JoinHandle<()> {
    tokio::spawn(run_sync_loop(shutdown))
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;

    static CLOCK_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn craft_server_packet(
        li: u8,
        mode: u8,
        stratum: u8,
        root_delay_q16: u32,
        root_disp_q16: u32,
        ref_ns: i128,
        orig_raw: u64,
        t2_ns: i128,
        t3_ns: i128,
    ) -> [u8; 48] {
        let mut pkt = [0u8; 48];
        pkt[0] = ((li & 0x03) << 6) | (4 << 3) | (mode & 0x07);
        pkt[1] = stratum;
        pkt[4..8].copy_from_slice(&root_delay_q16.to_be_bytes());
        pkt[8..12].copy_from_slice(&root_disp_q16.to_be_bytes());
        pkt[16..24].copy_from_slice(&unix_nanos_to_ntp_raw(ref_ns).to_be_bytes());
        pkt[24..32].copy_from_slice(&orig_raw.to_be_bytes());
        pkt[32..40].copy_from_slice(&unix_nanos_to_ntp_raw(t2_ns).to_be_bytes());
        pkt[40..48].copy_from_slice(&unix_nanos_to_ntp_raw(t3_ns).to_be_bytes());
        pkt
    }

    #[test]
    fn test_ntp_timestamp_roundtrip_including_post_2036_era1() {
        assert_eq!(NTP_SERVERS.len(), 7);
        assert_eq!(NTP_SERVERS[0], "ntp.aliyun.com");
        assert_eq!(NTP_SERVERS[3], "time.asia.apple.com");
        assert_eq!(NTP_SERVERS[6], "edu.ntp.org.cn");

        // Era 0 timestamp (2026)
        let t_2026: i128 = 1_780_000_000_500_000_000;
        let raw_2026 = unix_nanos_to_ntp_raw(t_2026);
        let decoded_2026 = ntp_raw_to_unix_nanos(raw_2026);
        assert!((decoded_2026 - t_2026).abs() <= 1);

        // Era 1 timestamp after 2036-02-07 rollover (e.g. year 2040)
        let t_2040: i128 = 2_215_000_000_250_000_000;
        let raw_2040 = unix_nanos_to_ntp_raw(t_2040);
        let decoded_2040 = ntp_raw_to_unix_nanos(raw_2040);
        assert!((decoded_2040 - t_2040).abs() <= 1);
    }

    #[test]
    fn test_parse_ntp_response_all_six_rfc5905_checks() {
        let t1: i128 = 1_770_000_000_000_000_000;
        let t4: i128 = t1 + 40_000_000; // 40ms RTT
        let (_, t1_raw) = build_ntp_request(t1);

        // True clock is +3.000s ahead of local clock
        let offset: i128 = 3_000_000_000;
        let t2 = t1 + offset + 20_000_000;
        let t3 = t2 + 1_000_000;
        let ref_ns = t3 - 600_000_000_000; // synced 10 min ago

        let valid_pkt = craft_server_packet(0, 4, 2, 655, 655, ref_ns, t1_raw, t2, t3);
        let sample = parse_ntp_response(&valid_pkt, t1_raw, t1, t4).expect("valid response");
        assert!((sample.offset_ns - 3_000_500_000).abs() < 5_000_000);

        // 1. LI == 3 (unsynchronized)
        let bad_li = craft_server_packet(3, 4, 2, 655, 655, ref_ns, t1_raw, t2, t3);
        assert!(parse_ntp_response(&bad_li, t1_raw, t1, t4).is_err());

        // 2. Mode != 4
        let bad_mode = craft_server_packet(0, 3, 2, 655, 655, ref_ns, t1_raw, t2, t3);
        assert!(parse_ntp_response(&bad_mode, t1_raw, t1, t4).is_err());

        // 3. Stratum 0 (KoD) and Stratum 16
        let bad_stratum0 = craft_server_packet(0, 4, 0, 655, 655, ref_ns, t1_raw, t2, t3);
        let bad_stratum16 = craft_server_packet(0, 4, 16, 655, 655, ref_ns, t1_raw, t2, t3);
        assert!(parse_ntp_response(&bad_stratum0, t1_raw, t1, t4).is_err());
        assert!(parse_ntp_response(&bad_stratum16, t1_raw, t1, t4).is_err());

        // 4. Originate timestamp != T1
        let bad_orig = craft_server_packet(0, 4, 2, 655, 655, ref_ns, t1_raw ^ 1, t2, t3);
        assert!(parse_ntp_response(&bad_orig, t1_raw, t1, t4).is_err());

        // 5. Reference timestamp age > 36h
        let stale_ref = t3 - (37 * 3600 * 1_000_000_000);
        let bad_ref = craft_server_packet(0, 4, 2, 655, 655, stale_ref, t1_raw, t2, t3);
        assert!(parse_ntp_response(&bad_ref, t1_raw, t1, t4).is_err());

        // 6. Root synchronization distance > 5s (root_dispersion = 6.0s = 6 << 16)
        let bad_dist = craft_server_packet(0, 4, 2, 0, 6 << 16, ref_ns, t1_raw, t2, t3);
        assert!(parse_ntp_response(&bad_dist, t1_raw, t1, t4).is_err());

        // Short packet (< 48B) & non-monotonic T3 < T2
        assert!(parse_ntp_response(&valid_pkt[..47], t1_raw, t1, t4).is_err());
        let non_monotonic = craft_server_packet(0, 4, 2, 655, 655, ref_ns, t1_raw, t3, t2);
        assert!(parse_ntp_response(&non_monotonic, t1_raw, t1, t4).is_err());
    }

    #[test]
    fn test_pairwise_consensus_filter_rejects_outliers_and_split_brain() {
        // Byzantine outlier has forged tiny root_distance=1ms at +120s, while two honest servers
        // report +5.0s and +5.6s (within 10s tolerance -> midpoint +5.3s).
        let samples = [
            NtpSample {
                offset_ns: 120_000_000_000,
                root_distance_ns: 1_000_000,
            },
            NtpSample {
                offset_ns: 5_000_000_000,
                root_distance_ns: 20_000_000,
            },
            NtpSample {
                offset_ns: 5_600_000_000,
                root_distance_ns: 30_000_000,
            },
        ];
        assert_eq!(select_consensus_offset(&samples), Some(5_300_000_000));

        // Split-brain disagreement > 10s with 2 servers -> None
        let discordant = [
            NtpSample {
                offset_ns: 0,
                root_distance_ns: 10_000_000,
            },
            NtpSample {
                offset_ns: 25_000_000_000,
                root_distance_ns: 12_000_000,
            },
        ];
        assert_eq!(select_consensus_offset(&discordant), None);

        // Single sample is insufficient (< 2 samples) -> returns None
        assert_eq!(
            select_consensus_offset(&[NtpSample {
                offset_ns: -2_000_000_000,
                root_distance_ns: 15_000_000
            }]),
            None
        );
        // Two agreeing samples within 10s tolerance -> returns midpoint
        assert_eq!(
            select_consensus_offset(&[
                NtpSample {
                    offset_ns: -2_000_000_000,
                    root_distance_ns: 15_000_000,
                },
                NtpSample {
                    offset_ns: -3_000_000_000,
                    root_distance_ns: 18_000_000,
                },
            ]),
            Some(-2_500_000_000)
        );
        assert_eq!(select_consensus_offset(&[]), None);
    }

    #[tokio::test]
    async fn test_end_to_end_udp_sync_and_shutdown_loop() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;

        let _clock_guard = CLOCK_TEST_LOCK.lock();
        async fn spawn_mock_ntp(offset_secs: i64) -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
            let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
            let addr = sock.local_addr().expect("local addr");
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_srv = Arc::clone(&hits);
            let handle = tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok((n, peer)) = sock.recv_from(&mut buf).await
                    && n >= 48
                {
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    let orig_raw = u64::from_be_bytes(buf[40..48].try_into().unwrap());
                    let now_ns = raw_system_unix_nanos() + i128::from(offset_secs) * 1_000_000_000;
                    let pkt = craft_server_packet(
                        0,
                        4,
                        2,
                        655,
                        655,
                        now_ns - 60_000_000_000,
                        orig_raw,
                        now_ns,
                        now_ns + 500_000,
                    );
                    let _ = sock.send_to(&pkt, peer).await;
                }
            });
            (addr, hits, handle)
        }

        // Order: Byzantine outlier (+500s) -> honest #1 (+12s) -> honest #2 (+14s, triggers short-circuit) -> trailing #4 (+13s, never queried!)
        let (a_outlier, hits_outlier, h_outlier) = spawn_mock_ntp(500).await;
        let (a1, hits1, h1) = spawn_mock_ntp(12).await;
        let (a2, hits2, h2) = spawn_mock_ntp(14).await;
        let (a_trailing, hits_trailing, h_trailing) = spawn_mock_ntp(13).await;

        let s_out = a_outlier.to_string();
        let s1 = a1.to_string();
        let s2 = a2.to_string();
        let s_trail = a_trailing.to_string();
        let servers = [s_out.as_str(), s1.as_str(), s2.as_str(), s_trail.as_str()];

        let calibrated = sync_once_with_servers(&servers)
            .await
            .expect("sync_once_with_servers");
        let approx_secs = calibrated / 1_000_000_000;
        assert!(
            (11..=15).contains(&approx_secs),
            "expected ~13s offset, got {calibrated}ns"
        );
        assert_eq!(CLOCK_OFFSET_NS.load(Ordering::Relaxed), calibrated);
        assert!(now_secs() > 0);
        assert!(now_millis() >= now_secs() * 1000);

        assert_eq!(hits_outlier.load(Ordering::SeqCst), 1);
        assert_eq!(hits1.load(Ordering::SeqCst), 1);
        assert_eq!(hits2.load(Ordering::SeqCst), 1);
        assert_eq!(
            hits_trailing.load(Ordering::SeqCst),
            0,
            "sequential probe must short-circuit immediately on first <=10s consensus pair"
        );

        let _ = tokio::join!(h_outlier, h1, h2);
        h_trailing.abort();

        // Reset global offset to 0 after test so other tests observe real system clock
        CLOCK_OFFSET_NS.store(0, Ordering::Relaxed);

        // Verify run_sync_loop terminates cleanly when shutdown fires immediately
        let (tx, rx) = watch::channel(true);
        let task = spawn_sync_task(rx);
        drop(tx);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("loop exited promptly")
            .expect("loop join");
    }
}
