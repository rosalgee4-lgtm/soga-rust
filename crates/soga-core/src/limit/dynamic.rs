use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use ipnet::IpNet;
use soga_config::{DyLimitConf, NodeSpec, TimeRange};
use soga_proxy::canonical_ip;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::info;

use super::layer::GcraBucket;

/// Fixed UTC+8 (`+28,800s` Beijing Time) offset hardcoded by `soga v3.1.0`
/// when evaluating `dy_limit_duration` active time windows.
pub const UTC_PLUS_8_OFFSET_SECS: i64 = 28_800;

/// 5-second throughput sampling interval for `DynamicSpeedLimiter`.
pub const DY_SAMPLE_INTERVAL_SECS: u64 = 5;

/// Evaluates whether `unix_secs` falls within at least one `dy_limit_duration` [`TimeRange`] in `UTC+8`.
/// When `ranges` is empty, dynamic limiting is active 24 hours a day.
pub fn is_in_active_window_utc8(unix_secs: i64, ranges: &[TimeRange]) -> bool {
    if ranges.is_empty() {
        return true;
    }
    let sec_of_day = (unix_secs + UTC_PLUS_8_OFFSET_SECS).rem_euclid(86_400);
    let minute_of_day = (sec_of_day / 60) as u16;
    ranges.iter().any(|r| r.contains_minute(minute_of_day))
}

#[derive(Clone, Debug, Default)]
struct CompiledWhitelist {
    exact_domains: HashSet<String>,
    suffix_domains: Vec<String>,
    keywords: Vec<String>,
    exact_ips: HashSet<IpAddr>,
    cidrs: Vec<IpNet>,
}

impl CompiledWhitelist {
    fn compile(rules: &[String]) -> Self {
        let mut out = Self::default();
        for raw in rules {
            let rule = raw.trim();
            if rule.is_empty() || rule.starts_with('#') {
                continue;
            }
            if let Some(rest) = rule.strip_prefix("full:") {
                let d = rest.trim().trim_end_matches('.').to_ascii_lowercase();
                if !d.is_empty() {
                    out.exact_domains.insert(d);
                }
            } else if let Some(rest) = rule.strip_prefix("domain:") {
                let d = rest
                    .trim()
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if !d.is_empty() {
                    out.suffix_domains.push(d);
                }
            } else if let Some(rest) = rule.strip_prefix("keyword:") {
                let kw = rest.trim().to_ascii_lowercase();
                if !kw.is_empty() {
                    out.keywords.push(kw);
                }
            } else if let Some(rest) = rule.strip_prefix("ip:") {
                Self::insert_ip_or_cidr(&mut out, rest.trim());
            } else if !Self::insert_ip_or_cidr(&mut out, rule) {
                let lower = rule.trim_end_matches('.').to_ascii_lowercase();
                if let Some(stripped) = lower.strip_prefix("*.").or_else(|| lower.strip_prefix('.'))
                {
                    if !stripped.is_empty() {
                        out.suffix_domains.push(stripped.to_owned());
                    }
                } else {
                    out.suffix_domains.push(lower.clone());
                    out.exact_domains.insert(lower);
                }
            }
        }
        out
    }

    fn insert_ip_or_cidr(out: &mut Self, candidate: &str) -> bool {
        if let Ok(ip) = IpAddr::from_str(candidate) {
            out.exact_ips.insert(canonical_ip(ip));
            true
        } else if let Ok(net) = IpNet::from_str(candidate) {
            out.cidrs.push(net);
            true
        } else {
            false
        }
    }

    fn is_empty(&self) -> bool {
        self.exact_domains.is_empty()
            && self.suffix_domains.is_empty()
            && self.keywords.is_empty()
            && self.exact_ips.is_empty()
            && self.cidrs.is_empty()
    }

    fn matches_ip(&self, ip: IpAddr) -> bool {
        let canon = canonical_ip(ip);
        if self.exact_ips.contains(&canon) {
            return true;
        }
        self.cidrs.iter().any(|net| net.contains(&canon))
    }

    fn matches_host(&self, host: &str) -> bool {
        let cleaned = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.');
        if cleaned.is_empty() {
            return false;
        }
        if let Ok(ip) = IpAddr::from_str(cleaned) {
            return self.matches_ip(ip);
        }
        let lower = cleaned.to_ascii_lowercase();
        if self.exact_domains.contains(&lower) {
            return true;
        }
        for suffix in &self.suffix_domains {
            if lower == *suffix
                || (lower.len() > suffix.len()
                    && lower.ends_with(suffix.as_str())
                    && lower.as_bytes()[lower.len() - suffix.len() - 1] == b'.')
            {
                return true;
            }
        }
        self.keywords.iter().any(|kw| lower.contains(kw.as_str()))
    }
}

#[derive(Debug)]
struct DynamicUserState {
    bucket: Arc<GcraBucket>,
    samples: VecDeque<u64>,
    penalty_until: Option<Instant>,
    user_static_limit_bps: u64,
}

#[derive(Clone, Debug)]
struct DynamicConfigSnapshot {
    conf: DyLimitConf,
    white_users: HashSet<u32>,
    slots: usize,
    trigger_total_bytes: u64,
    penalty_speed_bps: u64,
    penalty_duration: Duration,
}

impl DynamicConfigSnapshot {
    fn from_conf(conf: DyLimitConf) -> Self {
        let mut white_users = HashSet::new();
        for s in &conf.white_user_id {
            if let Ok(uid) = s.trim().parse::<u32>() {
                white_users.insert(uid);
            }
        }
        let trigger_secs = conf.trigger_time.max(5) as u64;
        let slots = ((trigger_secs / DY_SAMPLE_INTERVAL_SECS).max(1)) as usize;
        let trigger_total_bytes = conf.trigger_speed_bps().saturating_mul(trigger_secs);
        let penalty_speed_bps = conf.speed_bps();
        let penalty_duration = Duration::from_secs(conf.time.max(1) as u64);

        Self {
            conf,
            white_users,
            slots,
            trigger_total_bytes,
            penalty_speed_bps,
            penalty_duration,
        }
    }
}

/// Per-node dynamic burst-trigger speed limiter:
/// - Evaluates `dy_limit_duration` in **`UTC+8`** (`+28,800s`).
/// - Bypasses `dy_limit_white_user_id` and whitelisted target domains/IPs with zero bucket attachment.
/// - Samples per-user traffic into a 5-second rolling ring buffer and applies `dy_limit_speed` penalty
///   for `dy_limit_time` seconds when rolling throughput reaches `dy_limit_trigger_speed * dy_limit_trigger_time`.
pub struct DynamicSpeedLimiter {
    spec: NodeSpec,
    cfg: ArcSwap<DynamicConfigSnapshot>,
    whitelist: ArcSwap<CompiledWhitelist>,
    users: DashMap<u32, DynamicUserState>,
}

impl DynamicSpeedLimiter {
    pub fn new(spec: NodeSpec, conf: DyLimitConf) -> Arc<Self> {
        Arc::new(Self {
            spec,
            cfg: ArcSwap::from_pointee(DynamicConfigSnapshot::from_conf(conf)),
            whitelist: ArcSwap::from_pointee(CompiledWhitelist::default()),
            users: DashMap::new(),
        })
    }

    pub fn update_conf(&self, conf: DyLimitConf) {
        let next = DynamicConfigSnapshot::from_conf(conf);
        if !next.conf.enable {
            for mut entry in self.users.iter_mut() {
                entry.bucket.set_rate_bps(0);
                entry.samples.clear();
                entry.penalty_until = None;
            }
        } else {
            for uid in &next.white_users {
                if let Some((_, removed)) = self.users.remove(uid) {
                    removed.bucket.set_rate_bps(0);
                }
            }
        }
        self.cfg.store(Arc::new(next));
    }

    pub fn update_whitelist(&self, rules: &[String]) {
        self.whitelist
            .store(Arc::new(CompiledWhitelist::compile(rules)));
    }

    pub fn update_user_static_limit(&self, user_id: u32, static_limit_bps: u64) {
        if let Some(mut entry) = self.users.get_mut(&user_id) {
            entry.user_static_limit_bps = static_limit_bps;
        }
    }

    /// Returns the 3rd-tier dynamic penalty [`GcraBucket`] for `(user_id, peer_ip, real_ip, target_host)`,
    /// or `None` when disabled or exempted by `dy_limit_white_user_id` / domain / IP whitelist.
    pub fn bucket_for_connection(
        &self,
        user_id: u32,
        user_static_limit_bps: u64,
        peer_ip: IpAddr,
        real_ip: IpAddr,
        target_host: Option<&str>,
    ) -> Option<Arc<GcraBucket>> {
        if user_id == 0 {
            return None;
        }
        let cfg = self.cfg.load();
        if !cfg.conf.enable || cfg.white_users.contains(&user_id) {
            return None;
        }

        // Exempt users whose static speed limit is already <= penalty speed.
        if user_static_limit_bps > 0 && user_static_limit_bps <= cfg.penalty_speed_bps {
            return None;
        }

        let wl = self.whitelist.load();
        if !wl.is_empty() {
            if wl.matches_ip(peer_ip) || wl.matches_ip(real_ip) {
                return None;
            }
            if let Some(host) = target_host
                && wl.matches_host(host)
            {
                return None;
            }
        }

        let mut entry = self
            .users
            .entry(user_id)
            .or_insert_with(|| DynamicUserState {
                bucket: GcraBucket::new_arc(0, true),
                samples: VecDeque::with_capacity(cfg.slots),
                penalty_until: None,
                user_static_limit_bps,
            });
        entry.user_static_limit_bps = user_static_limit_bps;
        Some(Arc::clone(&entry.bucket))
    }

    /// Returns the currently active penalty speed (`Bytes/s`) for `user_id` (`0` if unthrottled).
    pub fn current_penalty_rate_bps(&self, user_id: u32) -> u64 {
        self.users
            .get(&user_id)
            .map(|e| e.bucket.rate_bps())
            .unwrap_or(0)
    }

    /// Executes one 5-second sampling and penalty evaluation pass at `(now_instant, now_unix_secs)`.
    pub fn tick_with_time(&self, now_instant: Instant, now_unix_secs: i64) {
        let cfg = self.cfg.load_full();
        if !cfg.conf.enable {
            return;
        }

        if !is_in_active_window_utc8(now_unix_secs, &cfg.conf.duration) {
            for mut entry in self.users.iter_mut() {
                let _ = entry.bucket.swap_consumed_bytes();
                entry.samples.clear();
                if entry.penalty_until.take().is_some() || entry.bucket.rate_bps() != 0 {
                    entry.bucket.set_rate_bps(0);
                }
            }
            return;
        }

        let mut idle_to_remove = Vec::new();

        for mut entry in self.users.iter_mut() {
            let uid = *entry.key();
            if cfg.white_users.contains(&uid) {
                entry.bucket.set_rate_bps(0);
                entry.penalty_until = None;
                entry.samples.clear();
                continue;
            }

            let delta_bytes = entry.bucket.swap_consumed_bytes();
            while entry.samples.len() >= cfg.slots {
                entry.samples.pop_front();
            }
            entry.samples.push_back(delta_bytes);

            // Check penalty expiration first (`dynamic.rs:102`)
            if let Some(deadline) = entry.penalty_until
                && now_instant >= deadline
            {
                entry.penalty_until = None;
                entry.bucket.set_rate_bps(0);
                info!(
                    "{}:{} user {} recover from dynamic speed limit",
                    self.spec.server_type, self.spec.node_id, uid
                );
            }

            if entry.user_static_limit_bps > 0
                && entry.user_static_limit_bps <= cfg.penalty_speed_bps
            {
                if entry.penalty_until.take().is_some() {
                    entry.bucket.set_rate_bps(0);
                }
                continue;
            }

            let window_sum: u64 = entry
                .samples
                .iter()
                .fold(0u64, |acc, &x| acc.saturating_add(x));

            if cfg.trigger_total_bytes > 0 && window_sum >= cfg.trigger_total_bytes {
                let old_rate = entry.bucket.rate_bps();
                let was_penalized = entry.penalty_until.is_some();
                entry.penalty_until = Some(now_instant + cfg.penalty_duration);
                entry.bucket.set_rate_bps(cfg.penalty_speed_bps);
                if !was_penalized || old_rate != cfg.penalty_speed_bps {
                    info!(
                        "{}:{} user {} dynamic speed limit: {} -> {} bytes/s",
                        self.spec.server_type,
                        self.spec.node_id,
                        uid,
                        old_rate,
                        cfg.penalty_speed_bps
                    );
                }
            } else if window_sum == 0
                && entry.penalty_until.is_none()
                && Arc::strong_count(&entry.bucket) <= 1
            {
                idle_to_remove.push(uid);
            }
        }

        for uid in idle_to_remove {
            self.users.remove_if(&uid, |_, st| {
                st.penalty_until.is_none()
                    && st.bucket.load_consumed_bytes() == 0
                    && Arc::strong_count(&st.bucket) <= 1
            });
        }
    }

    pub fn spawn_tick_loop(self: &Arc<Self>, cancel: CancellationToken) -> JoinHandle<()> {
        let limiter = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(DY_SAMPLE_INTERVAL_SECS));
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let now_inst = Instant::now();
                        let now_unix = soga_common::ntp::now_secs() as i64;
                        limiter.tick_with_time(now_inst, now_unix);
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soga_config::{ServerType, parse_dy_limit_duration};
    use std::net::Ipv4Addr;

    #[test]
    fn test_utc8_window_rolling_5s_trigger_expiry_and_whitelist_bypass() {
        // Active window: 20:00 - 22:00 UTC+8 (i.e. 12:00 - 14:00 UTC)
        let conf = DyLimitConf {
            enable: true,
            duration: parse_dy_limit_duration("20:00-22:00").unwrap(),
            trigger_time: 15, // 3 slots of 5s
            trigger_speed: 10.0, // 10 Mbps = 1,310,720 B/s -> 15s threshold = 19,660,800 B
            speed: 2.0, // 2 Mbps = 262,144 B/s penalty
            time: 60,
            white_user_id: vec!["999".to_owned()],
        };

        let limiter = DynamicSpeedLimiter::new(NodeSpec::new(1, ServerType::Vless), conf);
        limiter.update_whitelist(&[
            "domain:cdn.exempt.com".to_owned(),
            "10.88.0.0/16".to_owned(),
        ]);

        let normal_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let white_ip = IpAddr::V4(Ipv4Addr::new(10, 88, 1, 2));

        // 1. Whitelisted user ID (999), whitelisted IP, and whitelisted target domain return None!
        assert!(
            limiter
                .bucket_for_connection(999, 0, normal_ip, normal_ip, Some("video.test"))
                .is_none()
        );
        assert!(
            limiter
                .bucket_for_connection(42, 0, white_ip, white_ip, Some("video.test"))
                .is_none()
        );
        assert!(
            limiter
                .bucket_for_connection(42, 0, normal_ip, normal_ip, Some("sub.cdn.exempt.com"))
                .is_none()
        );

        // 2. Normal user 42 gets a dynamic bucket initially at rate 0 (unthrottled)
        let b42 = limiter
            .bucket_for_connection(42, 0, normal_ip, normal_ip, Some("heavy.download.org"))
            .expect("normal user must receive dynamic bucket");
        assert_eq!(b42.rate_bps(), 0);

        let t0 = Instant::now();
        // 12:30 UTC == 20:30 UTC+8 (INSIDE 20:00-22:00 UTC+8!)
        let utc_12_30 = 12 * 3600 + 30 * 60;
        assert!(is_in_active_window_utc8(
            utc_12_30,
            &parse_dy_limit_duration("20:00-22:00").unwrap()
        ));

        // Feed 3 x 7,000,000 B = 21,000,000 B (>= 19,660,800 B threshold) over three 5s ticks
        b42.add_consumed_bytes(7_000_000);
        limiter.tick_with_time(t0 + Duration::from_secs(5), utc_12_30 + 5);
        assert_eq!(b42.rate_bps(), 0);

        b42.add_consumed_bytes(7_000_000);
        limiter.tick_with_time(t0 + Duration::from_secs(10), utc_12_30 + 10);
        assert_eq!(b42.rate_bps(), 0);

        b42.add_consumed_bytes(7_000_000);
        limiter.tick_with_time(t0 + Duration::from_secs(15), utc_12_30 + 15);
        assert_eq!(b42.rate_bps(), 262_144); // Penalty triggered!

        // After 65s with 0 traffic, penalty expires and rate returns to 0!
        limiter.tick_with_time(t0 + Duration::from_secs(80), utc_12_30 + 80);
        assert_eq!(b42.rate_bps(), 0);

        // Outside UTC+8 window (e.g. 15:00 UTC == 23:00 UTC+8): even massive traffic does not trigger!
        let utc_15_00 = 15 * 3600;
        b42.add_consumed_bytes(100_000_000);
        limiter.tick_with_time(t0 + Duration::from_secs(90), utc_15_00);
        assert_eq!(b42.rate_bps(), 0);
    }
}
