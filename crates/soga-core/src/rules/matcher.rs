use std::net::IpAddr;
use std::str::FromStr;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use anyhow::Result;
use hashbrown::{HashMap, HashSet};
use ipnet::IpNet;
use regex::{RegexSet, RegexSetBuilder};
use tracing::warn;

use super::geo::{GeoDomainEntry, GeoDomainType, GeoStore, IpIntervalSet};

/// Controls how unprefixed bare rule strings (neither IP/CIDR nor `prefix:value`) are interpreted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BareRuleMode {
    /// Standard `soga v3.1.0` rule parsing: unprefixed bare strings compile as
    /// case-insensitive `AhoCorasick` domain substring keywords (`Keyword` variant `2`).
    /// Kept under the `DomainSuffix` identifier as well for cross-module source compatibility.
    #[default]
    DomainSuffix,
    /// Explicit alias for `Keyword` bare-string matching (`blockList`, `whiteList`, `routes.toml`, `dns.yml`, `AuditRuleIndex`).
    Keyword,
    /// Treats unprefixed strings as regular expressions.
    Regex,
}

/// Reversed-label domain suffix Trie.
///
/// Splits domain names on `'.'` from TLD to leaf (`com -> google -> mail`), matching both
/// the root domain (`google.com`) and arbitrary subdomains (`a.b.google.com`) in $O(k)$ labels
/// while strictly respecting label boundaries (`notgoogle.com` never false-matches).
#[derive(Clone, Debug, Default)]
pub struct DomainSuffixTrie {
    root: TrieNode,
    rule_count: usize,
}

#[derive(Clone, Debug, Default)]
struct TrieNode {
    terminal: bool,
    children: HashMap<String, TrieNode>,
}

impl DomainSuffixTrie {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.rule_count == 0
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.rule_count
    }

    pub fn insert(&mut self, domain: &str) {
        let normalized = normalize_domain_str(domain);
        if normalized.is_empty() {
            return;
        }
        let mut cur = &mut self.root;
        for label in normalized.rsplit('.') {
            if label.is_empty() {
                continue;
            }
            if cur.terminal {
                // Broader parent suffix already covers all subdomains beneath it.
                return;
            }
            cur = cur.children.entry(label.to_string()).or_default();
        }
        if !cur.terminal {
            cur.terminal = true;
            // Prune redundant deeper subdomain branches already subsumed by this parent domain.
            cur.children.clear();
            self.rule_count += 1;
        }
    }

    pub fn matches(&self, candidate: &str) -> bool {
        if self.rule_count == 0 {
            return false;
        }
        let normalized = candidate.trim().trim_start_matches('.').trim_end_matches('.');
        if normalized.is_empty() {
            return false;
        }

        let mut cur = &self.root;
        for raw_label in normalized.rsplit('.') {
            if raw_label.is_empty() {
                continue;
            }
            if cur.terminal {
                return true;
            }
            // Fast stack lowercase conversion avoiding heap allocation on hot path
            let mut lower_buf = [0u8; 256];
            let bytes = raw_label.as_bytes();
            let lookup_str: &str = if bytes.len() <= lower_buf.len() {
                for (i, &b) in bytes.iter().enumerate() {
                    lower_buf[i] = b.to_ascii_lowercase();
                }
                std::str::from_utf8(&lower_buf[..bytes.len()]).unwrap_or(raw_label)
            } else {
                raw_label
            };

            match cur.children.get(lookup_str) {
                Some(next) => cur = next,
                None => return false,
            }
        }
        cur.terminal
    }
}

/// 65,536-bit (`8 KiB`) $O(1)$ destination port lookup set (`port:80,443,8000-9000`).
#[derive(Clone, Debug)]
pub struct PortRangeSet {
    bits: Box<[u64; 1024]>,
    has_any: bool,
}

impl Default for PortRangeSet {
    fn default() -> Self {
        Self::new()
    }
}

impl PortRangeSet {
    pub fn new() -> Self {
        Self {
            bits: Box::new([0u64; 1024]),
            has_any: false,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        !self.has_any
    }

    pub fn insert_port(&mut self, port: u16) {
        let idx = (port as usize) >> 6;
        let bit = (port as usize) & 63;
        self.bits[idx] |= 1u64 << bit;
        self.has_any = true;
    }

    pub fn insert_range(&mut self, start: u16, end: u16) {
        let lo = start.min(end);
        let hi = start.max(end);
        for p in lo..=hi {
            self.insert_port(p);
        }
    }

    pub fn insert_spec(&mut self, spec: &str) {
        for raw_seg in spec.split([',', ';']) {
            let seg = raw_seg.trim();
            if seg.is_empty() {
                continue;
            }
            if let Some((a, b)) = seg.split_once('-') {
                if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                    self.insert_range(lo, hi);
                }
            } else if let Ok(p) = seg.parse::<u16>() {
                self.insert_port(p);
            }
        }
    }

    #[inline]
    pub fn contains(&self, port: u16) -> bool {
        if !self.has_any {
            return false;
        }
        let idx = (port as usize) >> 6;
        let bit = (port as usize) & 63;
        (self.bits[idx] & (1u64 << bit)) != 0
    }
}

/// Evaluation context passed into [`RuleMatcher::matches`].
#[derive(Clone, Copy, Debug, Default)]
pub struct MatchInput<'a> {
    pub domain: Option<&'a str>,
    pub ip: Option<IpAddr>,
    pub port: Option<u16>,
    /// `"tcp"` or `"udp"`.
    pub network: Option<&'a str>,
    /// Sniffed application protocol: `"tls"`, `"http"`, `"quic"`, or `"bt"`.
    pub sniff_protocol: Option<&'a str>,
    pub user_id: Option<u32>,
    /// First-packet payload bytes inspected only when `detect_packet = true`.
    pub payload: Option<&'a [u8]>,
}

/// High-speed compiled composite rule matcher.
///
/// Combines:
/// - `full:` exact `hashbrown::HashSet<String>` ($O(1)$)
/// - `domain:` reversed-label `DomainSuffixTrie` ($O(k)$)
/// - `keyword:` single compiled `AhoCorasick` automaton ($O(n)$)
/// - `regexp:` single compiled `RegexSet` (`256 MiB` DFA budget, $O(n)$)
/// - `ip:` / `geoip:` sorted merged `IpIntervalSet` ($O(\log M)$ binary search)
/// - `port:` $O(1)$ 64K bitset
/// - `network:`, `protocol:`, and `user:` fast predicates
/// - `any` catch-all (`"any"` / `"*"` / `"all"`)
#[derive(Clone, Debug, Default)]
pub struct RuleMatcher {
    match_all: bool,
    full_domains: HashSet<String>,
    domain_trie: DomainSuffixTrie,
    keyword_ac: Option<AhoCorasick>,
    regex_set: Option<RegexSet>,
    unicode_bytes_regex_set: Option<regex::bytes::RegexSet>,
    raw_bytes_regex_set: Option<regex::bytes::RegexSet>,
    ip_intervals: IpIntervalSet,
    ports: PortRangeSet,
    networks: HashSet<String>,
    protocols: HashSet<String>,
    users: HashSet<u32>,
    node_ids: HashSet<i32>,
}

impl RuleMatcher {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Compiles a list of rule strings into a single immutable [`RuleMatcher`].
    pub fn compile<I, S>(rules: I, geo: Option<&GeoStore>, bare_mode: BareRuleMode) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut builder = RuleMatcherBuilder::new(bare_mode);
        for rule in rules {
            builder.add_rule(rule.as_ref(), geo);
        }
        builder.build()
    }

    fn is_non_node_empty(&self) -> bool {
        !self.match_all
            && self.full_domains.is_empty()
            && self.domain_trie.is_empty()
            && self.keyword_ac.is_none()
            && self.regex_set.is_none()
            && self.unicode_bytes_regex_set.is_none()
            && self.raw_bytes_regex_set.is_none()
            && self.ip_intervals.is_empty()
            && self.ports.is_empty()
            && self.networks.is_empty()
            && self.protocols.is_empty()
            && self.users.is_empty()
    }

    pub fn is_empty(&self) -> bool {
        self.is_non_node_empty() && self.node_ids.is_empty()
    }

    /// Returns the compiled `node_id:1,2,3` set.
    #[inline]
    pub fn node_ids(&self) -> &HashSet<i32> {
        &self.node_ids
    }

    /// Returns `true` if at least one `node_id:...` rule was compiled into this matcher.
    #[inline]
    pub fn has_node_ids(&self) -> bool {
        !self.node_ids.is_empty()
    }

    /// Returns `true` if this matcher contains `node_id:...` rules and no other domain/IP/port rules.
    #[inline]
    pub fn has_only_node_ids(&self) -> bool {
        !self.node_ids.is_empty() && self.is_non_node_empty()
    }

    /// Checks whether `node_id` matches any `node_id:1,2,3` rule in this matcher.
    #[inline]
    pub fn matches_node_id(&self, node_id: i32) -> bool {
        self.node_ids.contains(&node_id)
    }

    /// Checks whether `ip` explicitly matches an `ip:` / `cidr:` / `geoip:` interval rule,
    /// ignoring `match_all`, `domain:`, `port:`, and `user:` rules.
    #[inline]
    pub fn matches_ip_only(&self, ip: IpAddr) -> bool {
        !self.ip_intervals.is_empty() && self.ip_intervals.contains(ip)
    }

    /// Evaluates only compiled `regexp:` patterns against raw packet `payload` bytes.
    #[inline]
    pub fn matches_payload_regex(&self, payload: &[u8]) -> bool {
        if payload.is_empty() {
            return false;
        }
        self.unicode_bytes_regex_set
            .as_ref()
            .is_some_and(|bre| bre.is_match(payload))
            || self
                .raw_bytes_regex_set
                .as_ref()
                .is_some_and(|bre| bre.is_match(payload))
    }

    /// Evaluates whether `input` matches any rule compiled into this [`RuleMatcher`].
    pub fn matches(&self, input: &MatchInput<'_>) -> bool {
        if self.match_all {
            return true;
        }

        if let Some(port) = input.port
            && self.ports.contains(port)
        {
            return true;
        }

        if let Some(uid) = input.user_id
            && self.users.contains(&uid)
        {
            return true;
        }

        if let Some(net) = input.network
            && !self.networks.is_empty()
            && self.networks.contains(&net.to_ascii_lowercase())
        {
            return true;
        }

        if let Some(proto) = input.sniff_protocol
            && !self.protocols.is_empty()
            && self.protocols.contains(&proto.to_ascii_lowercase())
        {
            return true;
        }

        if let Some(ip) = input.ip
            && !self.ip_intervals.is_empty()
            && self.ip_intervals.contains(ip)
        {
            return true;
        }

        if let Some(raw_domain) = input.domain {
            let domain = normalize_domain_str(raw_domain);
            if !domain.is_empty() {
                // Also check if `domain` was passed as a literal IP string
                if !self.ip_intervals.is_empty()
                    && let Ok(parsed_ip) = IpAddr::from_str(&domain)
                    && self.ip_intervals.contains(parsed_ip)
                {
                    return true;
                }

                if self.full_domains.contains(&domain) {
                    return true;
                }
                if self.domain_trie.matches(&domain) {
                    return true;
                }
                if let Some(ref ac) = self.keyword_ac
                    && ac.is_match(&domain)
                {
                    return true;
                }
                if let Some(ref re) = self.regex_set
                    && re.is_match(&domain)
                {
                    return true;
                }
            }
        }

        // `keyword_ac` matches domain names only; packet payload DPI runs only `unicode_bytes_regex_set` and `raw_bytes_regex_set`.
        if let Some(payload) = input.payload
            && self.matches_payload_regex(payload)
        {
            return true;
        }

        false
    }

    #[inline]
    pub fn matches_domain(&self, domain: &str) -> bool {
        self.matches(&MatchInput {
            domain: Some(domain),
            ..MatchInput::default()
        })
    }

    #[inline]
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        self.matches(&MatchInput {
            ip: Some(ip),
            ..MatchInput::default()
        })
    }
}

pub struct RuleMatcherBuilder {
    bare_mode: BareRuleMode,
    match_all: bool,
    full_domains: HashSet<String>,
    domain_trie: DomainSuffixTrie,
    keywords: Vec<String>,
    regexes: Vec<String>,
    ip_intervals: IpIntervalSet,
    ports: PortRangeSet,
    networks: HashSet<String>,
    protocols: HashSet<String>,
    users: HashSet<u32>,
    node_ids: HashSet<i32>,
}

impl RuleMatcherBuilder {
    pub fn new(bare_mode: BareRuleMode) -> Self {
        Self {
            bare_mode,
            match_all: false,
            full_domains: HashSet::new(),
            domain_trie: DomainSuffixTrie::new(),
            keywords: Vec::new(),
            regexes: Vec::new(),
            ip_intervals: IpIntervalSet::new(),
            ports: PortRangeSet::new(),
            networks: HashSet::new(),
            protocols: HashSet::new(),
            users: HashSet::new(),
            node_ids: HashSet::new(),
        }
    }

    pub fn add_geo_domain(&mut self, entry: &GeoDomainEntry) {
        match entry.kind {
            GeoDomainType::Plain => {
                if !entry.value.is_empty() {
                    self.keywords.push(entry.value.to_ascii_lowercase());
                }
            }
            GeoDomainType::Regex => {
                if !entry.value.is_empty() {
                    self.regexes.push(entry.value.clone());
                }
            }
            GeoDomainType::RootDomain => {
                self.domain_trie.insert(&entry.value);
            }
            GeoDomainType::Full => {
                let d = normalize_domain_str(&entry.value);
                if !d.is_empty() {
                    self.full_domains.insert(d);
                }
            }
        }
    }

    pub fn add_rule(&mut self, raw_rule: &str, geo: Option<&GeoStore>) {
        // Strip trailing `# comment` (when preceded by whitespace) or whole-line comments
        let trimmed = strip_rule_comment(raw_rule);
        if trimmed.is_empty() {
            return;
        }

        if matches!(trimmed.to_ascii_lowercase().as_str(), "any" | "*" | "all") {
            self.match_all = true;
            return;
        }

        // Check `prefix:value` forms ( taking care not to split bare IPv6 CIDRs/addresses on `:`!)
        if let Some((prefix, rest)) = split_rule_prefix(trimmed) {
            let val = rest.trim();
            if val.is_empty() {
                return;
            }
            match prefix.as_str() {
                "full" => {
                    if val == "*" {
                        self.match_all = true;
                    } else if let Some(stripped) = val.strip_prefix("*.")
                        && !stripped.is_empty()
                        && !looks_like_regex(stripped)
                    {
                        self.domain_trie.insert(stripped);
                    } else {
                        let d = normalize_domain_str(val);
                        if !d.is_empty() {
                            self.full_domains.insert(d);
                        }
                    }
                }
                "domain" | "suffix" => {
                    if matches!(val.to_ascii_lowercase().as_str(), "*" | "any" | "all") {
                        self.match_all = true;
                    } else if let Some(stripped) = val.strip_prefix("*.")
                        && !stripped.is_empty()
                        && !looks_like_regex(stripped)
                    {
                        self.domain_trie.insert(stripped);
                    } else {
                        self.domain_trie.insert(val);
                    }
                }
                "keyword" | "plain" => {
                    self.keywords.push(val.to_ascii_lowercase());
                }
                "regexp" | "regex" => {
                    self.regexes.push(val.to_string());
                }
                "geosite" | "ext-domain" => {
                    if let Some(store) = geo {
                        for entry in store.lookup_geosite(val) {
                            self.add_geo_domain(&entry);
                        }
                    }
                }
                "geoip" => {
                    if let Some(store) = geo {
                        if let Some(set) = store.lookup_geoip(val) {
                            self.ip_intervals.extend_from(&set);
                        }
                    } else if val.eq_ignore_ascii_case("private") {
                        self.ip_intervals
                            .extend_from(&IpIntervalSet::builtin_private());
                    }
                }
                "ip" | "cidr" => {
                    self.insert_ip_or_cidr_str(val);
                }
                "port" => {
                    self.ports.insert_spec(val);
                }
                "network" | "net" => {
                    for seg in val.split(',') {
                        let s = seg.trim().to_ascii_lowercase();
                        if !s.is_empty() {
                            self.networks.insert(s);
                        }
                    }
                }
                "protocol" | "proto" => {
                    for seg in val.split(',') {
                        let s = seg.trim().to_ascii_lowercase();
                        if !s.is_empty() {
                            self.protocols.insert(s);
                        }
                    }
                }
                "user" | "uid" => {
                    for seg in val.split(',') {
                        if let Ok(uid) = seg.trim().parse::<u32>() {
                            self.users.insert(uid);
                        }
                    }
                }
                "node_id" => {
                    for seg in val.split(',') {
                        let s = seg.trim();
                        if !s.is_empty()
                            && !s.starts_with('-')
                            && let Ok(nid) = s.parse::<i32>()
                        {
                            self.node_ids.insert(nid);
                        }
                    }
                }
                _ => {}
            }
            return;
        }

        // Bare unprefixed token: check IPNet / IpAddr first
        if let Ok(net) = IpNet::from_str(trimmed) {
            self.ip_intervals.insert_net(net);
            return;
        }
        if let Ok(ip) = IpAddr::from_str(trimmed) {
            self.ip_intervals.insert_ip(ip);
            return;
        }

        if let Some(stripped) = trimmed.strip_prefix("*.")
            && !stripped.is_empty()
            && !looks_like_regex(stripped)
        {
            self.domain_trie.insert(stripped);
            return;
        }

        match self.bare_mode {
            BareRuleMode::Regex => {
                self.regexes.push(trimmed.to_string());
            }
            BareRuleMode::DomainSuffix | BareRuleMode::Keyword => {
                // compile into `Keyword` (`AhoCorasick` case-insensitive domain substring match).
                self.keywords.push(trimmed.to_ascii_lowercase());
            }
        }
    }

    fn insert_ip_or_cidr_str(&mut self, val: &str) {
        for seg in val.split(',') {
            let s = seg.trim();
            if s.is_empty() {
                continue;
            }
            if let Ok(net) = IpNet::from_str(s) {
                self.ip_intervals.insert_net(net);
            } else if let Ok(ip) = IpAddr::from_str(s) {
                self.ip_intervals.insert_ip(ip);
            }
        }
    }

    pub fn build(mut self) -> Result<RuleMatcher> {
        self.ip_intervals.finalize();

        let keyword_ac = if self.keywords.is_empty() {
            None
        } else {
            self.keywords.sort_unstable();
            self.keywords.dedup();
            Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .build(&self.keywords)?,
            )
        };

        let (regex_set, unicode_bytes_regex_set, raw_bytes_regex_set) = if self.regexes.is_empty() {
            (None, None, None)
        } else {
            // Validate domain (UTF-8 string) regexes and packet-payload (bytes) regexes independently so
            // raw single-byte patterns such as `(?-u)[\x80-\xff]` or `\xff` are never rejected upfront by
            // UTF-8 string `regex::RegexBuilder`, while Unicode patterns such as `[中文]` compile into
            // `unicode_bytes_regex_set` (`.unicode(true)`) and raw high-byte patterns compile into
            // `raw_bytes_regex_set` (`.unicode(false)`).
            let mut domain_valid_patterns = Vec::with_capacity(self.regexes.len());
            let mut unicode_bytes_patterns = Vec::with_capacity(self.regexes.len());
            let mut raw_bytes_patterns = Vec::with_capacity(self.regexes.len());

            for pat in self.regexes {
                let domain_ok = regex::RegexBuilder::new(&pat)
                    .case_insensitive(true)
                    .size_limit(16 * 1024 * 1024)
                    .build()
                    .is_ok();
                if domain_ok {
                    domain_valid_patterns.push(pat.clone());
                }

                let prefer_raw =
                    contains_raw_high_hex_escape(&pat) || contains_disable_unicode_flag(&pat);
                let primary_ok = regex::bytes::RegexBuilder::new(&pat)
                    .case_insensitive(true)
                    .unicode(!prefer_raw)
                    .size_limit(16 * 1024 * 1024)
                    .build()
                    .is_ok();

                if primary_ok {
                    if prefer_raw {
                        raw_bytes_patterns.push(pat);
                    } else {
                        unicode_bytes_patterns.push(pat);
                    }
                } else {
                    match regex::bytes::RegexBuilder::new(&pat)
                        .case_insensitive(true)
                        .unicode(prefer_raw)
                        .size_limit(16 * 1024 * 1024)
                        .build()
                    {
                        Ok(_) => {
                            if prefer_raw {
                                unicode_bytes_patterns.push(pat);
                            } else {
                                raw_bytes_patterns.push(pat);
                            }
                        }
                        Err(err) => {
                            if !domain_ok {
                                warn!(pattern = %pat, error = %err, "skipping invalid rule regexp");
                            }
                        }
                    }
                }
            }

            let rset = if domain_valid_patterns.is_empty() {
                None
            } else {
                Some(
                    RegexSetBuilder::new(&domain_valid_patterns)
                        .case_insensitive(true)
                        .dfa_size_limit(256 * 1024 * 1024)
                        .size_limit(64 * 1024 * 1024)
                        .build()?,
                )
            };
            let ubset = compile_bytes_regex_set(&unicode_bytes_patterns, true);
            let rbset = compile_bytes_regex_set(&raw_bytes_patterns, false);
            (rset, ubset, rbset)
        };

        Ok(RuleMatcher {
            match_all: self.match_all,
            full_domains: self.full_domains,
            domain_trie: self.domain_trie,
            keyword_ac,
            regex_set,
            unicode_bytes_regex_set,
            raw_bytes_regex_set,
            ip_intervals: self.ip_intervals,
            ports: self.ports,
            networks: self.networks,
            protocols: self.protocols,
            users: self.users,
            node_ids: self.node_ids,
        })
    }
}

fn normalize_domain_str(s: &str) -> String {
    s.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn strip_rule_comment(raw: &str) -> &str {
    let t = raw.trim();
    if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
        return "";
    }
    if let Some(idx) = t.find(" #") {
        return t[..idx].trim();
    }
    if let Some(idx) = t.find("\t#") {
        return t[..idx].trim();
    }
    t
}

fn split_rule_prefix(s: &str) -> Option<(String, &str)> {
    let (lhs, rhs) = s.split_once(':')?;
    let p = lhs.trim().to_ascii_lowercase();
    match p.as_str() {
        "full" | "domain" | "suffix" | "keyword" | "plain" | "regexp" | "regex" | "geosite"
        | "ext-domain" | "geoip" | "ip" | "cidr" | "port" | "network" | "net" | "protocol"
        | "proto" | "user" | "uid" | "node_id" => Some((p, rhs)),
        _ => None,
    }
}

fn looks_like_regex(s: &str) -> bool {
    s.bytes()
        .any(|b| matches!(b, b'^' | b'$' | b'\\' | b'(' | b')' | b'[' | b']' | b'|' | b'+' | b'?' | b'*'))
}

fn compile_bytes_regex_set(
    patterns: &[String],
    unicode: bool,
) -> Option<regex::bytes::RegexSet> {
    if patterns.is_empty() {
        return None;
    }
    match regex::bytes::RegexSetBuilder::new(patterns)
        .case_insensitive(true)
        .unicode(unicode)
        .dfa_size_limit(256 * 1024 * 1024)
        .size_limit(64 * 1024 * 1024)
        .build()
    {
        Ok(set) => Some(set),
        Err(err) => {
            warn!(
                unicode,
                error = %err,
                "failed to compile packet payload RegexSet"
            );
            None
        }
    }
}

/// Detects unescaped single-byte high hex escapes (`\x80`..`\xff`, excluding braced Unicode `\x{...}`)
/// that must be compiled with `.unicode(false)` so they match raw binary octets `128..=255` instead
/// of multi-byte UTF-8 code points.
fn contains_raw_high_hex_escape(pat: &str) -> bool {
    let bytes = pat.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 3 < bytes.len()
                && bytes[i + 1] == b'x'
                && matches!(bytes[i + 2], b'8'..=b'9' | b'a'..=b'f' | b'A'..=b'F')
                && bytes[i + 3].is_ascii_hexdigit()
            {
                return true;
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    false
}

/// Detects explicit inline flags disabling Unicode mode (such as `(?-u)` or `(?i-u:...)`).
fn contains_disable_unicode_flag(pat: &str) -> bool {
    let bytes = pat.as_bytes();
    let mut i = 0;
    while i + 3 < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'(' && bytes[i + 1] == b'?' {
            let mut j = i + 2;
            let mut after_minus = false;
            while j < bytes.len() {
                match bytes[j] {
                    b'-' => after_minus = true,
                    b'u' if after_minus => return true,
                    b'i' | b'm' | b's' | b'U' | b'R' | b'x' | b'u' => {}
                    b')' | b':' => break,
                    _ => break,
                }
                j += 1;
            }
        }
        i += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::super::geo::{encode_geoip_dat, encode_geosite_dat};
    use super::*;

    #[test]
    fn test_rule_matcher_trie_ac_regexset_ip_port_and_geo_expansion() {
        let site_bytes = encode_geosite_dat(&[(
            "openai",
            &[
                GeoDomainEntry {
                    kind: GeoDomainType::RootDomain,
                    value: "openai.com".to_string(),
                    attrs: vec![],
                },
                GeoDomainEntry {
                    kind: GeoDomainType::Full,
                    value: "chatgpt.com".to_string(),
                    attrs: vec![],
                },
            ],
        )]);
        let ip_bytes = encode_geoip_dat(&[("telegram", &["91.108.4.0/22".parse().unwrap()])]);
        let geo = GeoStore::from_in_memory(Some(&site_bytes), Some(&ip_bytes)).unwrap();

        let matcher = RuleMatcher::compile(
            [
                "full:exact.example.org",
                "domain:anthropic.com",
                "keyword:claude-ai",
                r"regexp:^api-[0-9]+\.service\.io$",
                "geosite:openai",
                "geoip:telegram",
                "ip:10.20.0.0/16",
                "2001:db8:abcd::/48",
                "port:25,465,6881-6889",
                "protocol:bt",
                "user:777",
            ],
            Some(&geo),
            BareRuleMode::DomainSuffix,
        )
        .unwrap();

        // full:
        assert!(matcher.matches_domain("exact.example.org"));
        assert!(!matcher.matches_domain("sub.exact.example.org"));

        // domain: Trie
        assert!(matcher.matches_domain("anthropic.com"));
        assert!(matcher.matches_domain("api.console.anthropic.com."));
        assert!(!matcher.matches_domain("fakeanthropic.com"));

        // keyword: AhoCorasick
        assert!(matcher.matches_domain("cdn.CLAUDE-AI.net"));

        // regexp: RegexSet
        assert!(matcher.matches_domain("api-42.service.io"));
        assert!(!matcher.matches_domain("api-ab.service.io"));

        // geosite:openai
        assert!(matcher.matches_domain("platform.openai.com"));
        assert!(matcher.matches_domain("chatgpt.com"));
        assert!(!matcher.matches_domain("sub.chatgpt.com"));

        // geoip:telegram + ip: + bare IPv6 CIDR
        assert!(matcher.matches_ip("91.108.5.10".parse().unwrap()));
        assert!(matcher.matches_ip("10.20.99.1".parse().unwrap()));
        assert!(matcher.matches_ip("2001:db8:abcd::1".parse().unwrap()));
        assert!(!matcher.matches_ip("1.1.1.1".parse().unwrap()));

        // port:, protocol:, user:
        assert!(matcher.matches(&MatchInput {
            port: Some(6885),
            ..MatchInput::default()
        }));
        assert!(!matcher.matches(&MatchInput {
            port: Some(443),
            ..MatchInput::default()
        }));
        assert!(matcher.matches(&MatchInput {
            sniff_protocol: Some("bt"),
            ..MatchInput::default()
        }));
        assert!(matcher.matches(&MatchInput {
            user_id: Some(777),
            ..MatchInput::default()
        }));
    }

    #[test]
    fn test_wildcard_domain_and_star_rules_in_domain_suffix_and_regex_modes() {
        let m_suffix = RuleMatcher::compile(
            [
                "*.wildcard.example.com",
                "domain:*.prefixed.org",
                "suffix:*.suffixed.io",
                r"regexp:.*\.true-regex\.net$",
            ],
            None,
            BareRuleMode::DomainSuffix,
        )
        .unwrap();

        assert!(m_suffix.matches_domain("api.wildcard.example.com"));
        assert!(m_suffix.matches_domain("wildcard.example.com"));
        assert!(!m_suffix.matches_domain("fakewildcard.example.com"));

        assert!(m_suffix.matches_domain("a.b.prefixed.org"));
        assert!(m_suffix.matches_domain("prefixed.org"));
        assert!(m_suffix.matches_domain("sub.suffixed.io"));
        assert!(m_suffix.matches_domain("cdn.true-regex.net"));

        // Also verify `*.blocked.com` works in `BareRuleMode::Regex` instead of failing regex compilation!
        let m_audit =
            RuleMatcher::compile(["*.blocked.com"], None, BareRuleMode::Regex).unwrap();
        assert!(m_audit.matches_domain("sub.blocked.com"));
        assert!(m_audit.matches_domain("blocked.com"));
        assert!(!m_audit.matches_domain("unblocked.com"));

        // Bare `*` and `domain:*` match everything
        let m_star = RuleMatcher::compile(["*"], None, BareRuleMode::DomainSuffix).unwrap();
        assert!(m_star.matches_domain("anything.invalid"));
        let m_dom_star =
            RuleMatcher::compile(["domain:*"], None, BareRuleMode::DomainSuffix).unwrap();
        assert!(m_dom_star.matches_domain("anything.invalid"));
    }

    #[test]
    fn test_bare_string_keyword_substring_and_node_id_parsing_matches_v3_1_0() {
        // D15: bare strings match any substring of domain (case-insensitive literal substring, NOT regex wildcard and NOT payload!)
        let m_kw = RuleMatcher::compile(
            ["sina.com", "google", r"regexp:^evil-payload-[0-9]+"],
            None,
            BareRuleMode::DomainSuffix,
        )
        .unwrap();

        assert!(m_kw.matches_domain("sina.com"));
        assert!(m_kw.matches_domain("sina.com.cn"));
        assert!(m_kw.matches_domain("www.sina.com"));
        assert!(m_kw.matches_domain("WWW.SINA.COM.CN"));
        // Literal `.` must NOT act as regex wildcard!
        assert!(!m_kw.matches_domain("sinaxcom.cn"));
        assert!(m_kw.matches_domain("mail.google.co.jp"));

        // Bare keyword must NOT false-match raw binary/HTTP payload when domain doesn't match ( &)!
        assert!(!m_kw.matches(&MatchInput {
            domain: Some("safe.example.org"),
            payload: Some(b"GET /search?q=google&ref=sina.com HTTP/1.1\r\n"),
            ..MatchInput::default()
        }));
        assert!(!m_kw.matches_payload_regex(b"google sina.com"));
        assert!(m_kw.matches_payload_regex(b"evil-payload-42\r\n"));

        // D16-rule: `node_id:1,2,3` parsing & `is_empty()` semantics
        let m_nodes = RuleMatcher::compile(
            ["node_id: 1, +2, 35 "],
            None,
            BareRuleMode::DomainSuffix,
        )
        .unwrap();
        assert!(!m_nodes.is_empty());
        assert!(m_nodes.has_node_ids());
        assert!(m_nodes.has_only_node_ids());
        assert_eq!(m_nodes.node_ids().len(), 3);
        assert!(m_nodes.matches_node_id(1));
        assert!(m_nodes.matches_node_id(2));
        assert!(m_nodes.matches_node_id(35));
        assert!(!m_nodes.matches_node_id(99));
        // Does not match ordinary traffic by domain alone when `node_id` isn't checked
        assert!(!m_nodes.matches_domain("any.example.com"));
    }

    #[test]
    fn test_chinese_char_class_packet_regex_and_bad_pattern_isolation() {
        let matcher = RuleMatcher::compile(
            [
                "regexp:[中文]+测试",
                "regexp:BitTorrent protocol",
                "regexp:[unclosed-bad-pattern",
            ],
            None,
            BareRuleMode::DomainSuffix,
        )
        .unwrap();

        let mut raw_packet = vec![0xff, 0x00, 0xfe];
        raw_packet.extend_from_slice("前缀文测试后缀".as_bytes());
        raw_packet.push(0x80);

        assert!(
            matcher.matches_payload_regex(&raw_packet),
            "Unicode char class [中文] must match UTF-8 bytes inside arbitrary binary payload"
        );
        assert!(
            matcher.matches_payload_regex(b"\x13BitTorrent protocol\x00\x00"),
            "sibling detect_packet regex rules must remain active alongside [中文] and invalid regex"
        );
        assert!(!matcher.matches_payload_regex(b"harmless ascii payload"));
    }

    #[test]
    fn test_raw_high_byte_and_disable_unicode_packet_regex_coexist_with_unicode_rules() {
        // Pure `(?-u)[\x80-\xff]` matcher must not be discarded by UTF-8 string pre-filtering
        // and must report `!is_empty()`.
        let raw_only = RuleMatcher::compile(
            [r"regexp:(?-u)^[\x80-\xff]{2}$"],
            None,
            BareRuleMode::DomainSuffix,
        )
        .unwrap();
        assert!(!raw_only.is_empty());
        assert!(raw_only.matches_payload_regex(&[0x80, 0xff]));
        assert!(!raw_only.matches_payload_regex(b"ab"));

        // Combined matcher mixing unprefixed raw hex escapes (`[\x80-\xff]`, `\xfe\xff`),
        // explicit `(?-u)`, UTF-8 Chinese character classes (`[中文]`), and domain regexes.
        let combined = RuleMatcher::compile(
            [
                r"regexp:^raw-hdr-[\x80-\xff]$",
                r"regexp:\xfe\xffmagic",
                r"regexp:(?-u)bin-\x9a+",
                "regexp:[中文]{2}载荷",
                r"regexp:^api-[0-9]+\.example\.org$",
            ],
            None,
            BareRuleMode::DomainSuffix,
        )
        .unwrap();

        // Single raw high byte (128..=255) matches directly without UTF-8 2-byte encoding
        assert!(combined.matches_payload_regex(b"raw-hdr-\x80"));
        assert!(combined.matches_payload_regex(b"raw-hdr-\xff"));
        assert!(!combined.matches_payload_regex(b"raw-hdr-A"));
        assert!(combined.matches_payload_regex(b"\x00\xfe\xffMAGIC\x00"));
        assert!(combined.matches_payload_regex(b"prefix-BIN-\x9a\x9a-suffix"));

        // UTF-8 Chinese character class still matches inside binary packets
        let mut cn_pkt = vec![0x99, 0x00];
        cn_pkt.extend_from_slice("中文载荷".as_bytes());
        assert!(combined.matches_payload_regex(&cn_pkt));

        // Domain regex continues matching UTF-8 domains normally
        assert!(combined.matches_domain("api-7.example.org"));
        assert!(!combined.matches_domain("safe.example.org"));
    }
}
