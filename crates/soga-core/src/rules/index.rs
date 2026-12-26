use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Result;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use soga_panel::PanelAuditRule;

use super::geo::GeoStore;
use super::matcher::{BareRuleMode, MatchInput, RuleMatcher};

/// Lock-free `ArcSwap`-backed rule index for line-based rule files
/// (`blockList`, `whiteList`) and dynamic node lists (`panel.block_rules`, `panel.white_list`).
///
/// Retains the raw rule source so when `GeoStore` auto-updates `geosite.dat` / `geoip.dat`,
/// [`Self::recompile`] atomically rebuilds the underlying [`RuleMatcher`].
pub struct RuleIndex {
    geo: Option<Arc<GeoStore>>,
    bare_mode: BareRuleMode,
    raw_lines: Mutex<Vec<String>>,
    matcher: ArcSwap<RuleMatcher>,
}

impl std::fmt::Debug for RuleIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuleIndex")
            .field("bare_mode", &self.bare_mode)
            .field("line_count", &self.raw_lines.lock().len())
            .finish()
    }
}

impl Default for RuleIndex {
    fn default() -> Self {
        Self::new(None)
    }
}

impl RuleIndex {
    pub fn new(geo: Option<Arc<GeoStore>>) -> Self {
        Self::with_mode(geo, BareRuleMode::DomainSuffix)
    }

    pub fn with_mode(geo: Option<Arc<GeoStore>>, bare_mode: BareRuleMode) -> Self {
        Self {
            geo,
            bare_mode,
            raw_lines: Mutex::new(Vec::new()),
            matcher: ArcSwap::from_pointee(RuleMatcher::empty()),
        }
    }

    pub fn from_lines<I, S>(
        lines: I,
        geo: Option<Arc<GeoStore>>,
        bare_mode: BareRuleMode,
    ) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let idx = Self::with_mode(geo, bare_mode);
        let collected: Vec<String> = lines.into_iter().map(Into::into).collect();
        idx.reload_from_lines(&collected)?;
        Ok(idx)
    }

    /// Parses UTF-8 line-separated rules (used directly as a `ConfigWatcher` callback target)
    /// and atomically swaps in the compiled [`RuleMatcher`].
    pub fn reload_from_bytes(&self, bytes: &[u8]) -> Result<()> {
        let text = String::from_utf8_lossy(bytes);
        let lines: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("//"))
            .map(str::to_owned)
            .collect();
        self.reload_from_lines(&lines)
    }

    pub fn reload_from_lines(&self, lines: &[String]) -> Result<()> {
        let compiled = RuleMatcher::compile(lines, self.geo.as_deref(), self.bare_mode)?;
        *self.raw_lines.lock() = lines.to_vec();
        self.matcher.store(Arc::new(compiled));
        Ok(())
    }

    /// Recompiles the stored raw rules against the latest `GeoStore` data.
    pub fn recompile(&self) -> Result<()> {
        let lines = self.raw_lines.lock().clone();
        let compiled = RuleMatcher::compile(&lines, self.geo.as_deref(), self.bare_mode)?;
        self.matcher.store(Arc::new(compiled));
        Ok(())
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.matcher.load().is_empty()
    }

    #[inline]
    pub fn matches(&self, input: &MatchInput<'_>) -> bool {
        self.matcher.load().matches(input)
    }

    /// Checks whether `ip` explicitly matches an `ip:` / `cidr:` / `geoip:` rule.
    #[inline]
    pub fn matches_ip_only(&self, ip: IpAddr) -> bool {
        self.matcher.load().matches_ip_only(ip)
    }

    /// Checks whether raw packet `payload` matches any compiled `regexp:` rule.
    #[inline]
    pub fn matches_payload_regex(&self, payload: &[u8]) -> bool {
        self.matcher.load().matches_payload_regex(payload)
    }
}

#[derive(Clone, Debug, Default)]
struct AuditRuleSnapshot {
    /// Fast pre-filter combining all panel audit rules into a single pass!
    /// If `combined` does NOT match, we skip individual rule ID resolution in O(1)/single-pass DFA!
    combined: RuleMatcher,
    per_rule: Vec<(u32, RuleMatcher)>,
}

/// Two-tier panel audit rule evaluator.
///
/// First tests a single merged `RuleMatcher` across all `PanelAuditRule` patterns (`O(n)` single DFA pass);
/// only when a violation is detected does it pinpoint the exact `audit_id: u32` to report in `AuditLogRecord`.
pub struct AuditRuleIndex {
    geo: Option<Arc<GeoStore>>,
    raw_rules: Mutex<Vec<PanelAuditRule>>,
    snapshot: ArcSwap<AuditRuleSnapshot>,
}

impl std::fmt::Debug for AuditRuleIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditRuleIndex")
            .field("rule_count", &self.raw_rules.lock().len())
            .finish()
    }
}

impl Default for AuditRuleIndex {
    fn default() -> Self {
        Self::new(None)
    }
}

impl AuditRuleIndex {
    pub fn new(geo: Option<Arc<GeoStore>>) -> Self {
        Self {
            geo,
            raw_rules: Mutex::new(Vec::new()),
            snapshot: ArcSwap::from_pointee(AuditRuleSnapshot::default()),
        }
    }

    pub fn update_rules(&self, rules: &[PanelAuditRule]) -> Result<()> {
        if rules.is_empty() {
            *self.raw_rules.lock() = Vec::new();
            self.snapshot
                .store(Arc::new(AuditRuleSnapshot::default()));
            return Ok(());
        }

        //  -> ->: panel audit rules use the exact same rule parser
        // as `RuleIndex`, where bare unprefixed strings compile as `Keyword` (`AhoCorasick`)
        // and regular expressions use the `regexp:` prefix.
        let all_patterns: Vec<&str> = rules.iter().map(|r| r.rule.as_str()).collect();
        let combined = RuleMatcher::compile(
            all_patterns,
            self.geo.as_deref(),
            BareRuleMode::Keyword,
        )?;

        let mut per_rule = Vec::with_capacity(rules.len());
        for item in rules {
            if item.rule.trim().is_empty() {
                continue;
            }
            if let Ok(m) = RuleMatcher::compile(
                [item.rule.as_str()],
                self.geo.as_deref(),
                BareRuleMode::Keyword,
            ) && !m.is_empty()
            {
                per_rule.push((item.id, m));
            }
        }

        *self.raw_rules.lock() = rules.to_vec();
        self.snapshot.store(Arc::new(AuditRuleSnapshot {
            combined,
            per_rule,
        }));
        Ok(())
    }

    pub fn recompile(&self) -> Result<()> {
        let rules = self.raw_rules.lock().clone();
        self.update_rules(&rules)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.snapshot.load().per_rule.is_empty()
    }

    /// Evaluates `input` and returns `Some(audit_id)` for the first matching [`PanelAuditRule`].
    pub fn match_audit_id(&self, input: &MatchInput<'_>) -> Option<u32> {
        let snap = self.snapshot.load();
        if snap.per_rule.is_empty() || !snap.combined.matches(input) {
            return None;
        }
        for (audit_id, matcher) in &snap.per_rule {
            if matcher.matches(input) {
                return Some(*audit_id);
            }
        }
        None
    }

    /// Evaluates raw packet `payload` against compiled `regexp:` rules only.
    pub fn match_payload_audit_id(&self, payload: &[u8]) -> Option<u32> {
        if payload.is_empty() {
            return None;
        }
        let snap = self.snapshot.load();
        if snap.per_rule.is_empty() || !snap.combined.matches_payload_regex(payload) {
            return None;
        }
        for (audit_id, matcher) in &snap.per_rule {
            if matcher.matches_payload_regex(payload) {
                return Some(*audit_id);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_rule_index_keyword_and_regexp() {
        let idx = AuditRuleIndex::new(None);
        idx.update_rules(&[
            PanelAuditRule {
                id: 1,
                rule: "sina.com".to_string(),
            },
            PanelAuditRule {
                id: 2,
                rule: r"regexp:(Subject|HELO)".to_string(),
            },
        ])
        .unwrap();

        // Bare `"sina.com"` is a literal Keyword (`AhoCorasick`), matching `sina.com.cn` but NOT `sinaxcom.cn`
        assert_eq!(
            idx.match_audit_id(&MatchInput {
                domain: Some("www.sina.com.cn"),
                ..MatchInput::default()
            }),
            Some(1)
        );
        assert_eq!(
            idx.match_audit_id(&MatchInput {
                domain: Some("www.sinaxcom.cn"),
                ..MatchInput::default()
            }),
            None
        );

        // Payload DPI matches only `regexp:` rules, never bare `Keyword` rules
        assert_eq!(idx.match_payload_audit_id(b"Host: sina.com\r\n"), None);
        assert_eq!(
            idx.match_payload_audit_id(b"HELO spammer.invalid\r\n"),
            Some(2)
        );
    }
}
