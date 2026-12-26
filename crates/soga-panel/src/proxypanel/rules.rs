use serde::Deserialize;
use tracing::warn;

use crate::PanelAuditRule;
use crate::serde_util::{de_opt_u32, de_str};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RawProxyPanelRule {
    #[serde(deserialize_with = "de_opt_u32")]
    pub id: Option<u32>,
    #[serde(rename = "type", deserialize_with = "de_str")]
    pub rule_type: String,
    #[serde(deserialize_with = "de_str")]
    pub pattern: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RawNodeRuleData {
    #[serde(deserialize_with = "de_str")]
    pub mode: String,
    pub rules: Vec<RawProxyPanelRule>,
}

pub struct ParsedProxyPanelRules {
    pub audit_rules: Vec<PanelAuditRule>,
    pub block_domains: Vec<String>,
    pub forbidden_bit_torrent: bool,
}

/// Convert ProxyPanel `nodeRule` entries (`type in {"reg", "domain", "protocol"}`)
/// into unified [`PanelAuditRule`]s and protocol/domain blocking flags.
pub fn convert_proxypanel_rules(raw: RawNodeRuleData) -> ParsedProxyPanelRules {
    let mut audit_rules = Vec::new();
    let mut block_domains = Vec::new();
    let mut forbidden_bit_torrent = false;
    let is_allow_mode = raw.mode.trim().eq_ignore_ascii_case("allow");

    for item in raw.rules {
        let pat = item.pattern.trim();
        if pat.is_empty() {
            continue;
        }
        let id = item.id.unwrap_or(0);
        match item.rule_type.trim() {
            "reg" => {
                if !is_allow_mode {
                    audit_rules.push(PanelAuditRule {
                        id,
                        rule: format!("regexp:{pat}"),
                    });
                }
            }
            "domain" => {
                if !is_allow_mode {
                    let domain_rule = format!("domain:{pat}");
                    block_domains.push(domain_rule.clone());
                    audit_rules.push(PanelAuditRule {
                        id,
                        rule: domain_rule,
                    });
                }
            }
            "protocol" => {
                if !is_allow_mode
                    && (pat.eq_ignore_ascii_case("bittorrent") || pat.eq_ignore_ascii_case("bt"))
                {
                    forbidden_bit_torrent = true;
                }
            }
            other => {
                warn!("unsupported audit rule type '{}'", other);
            }
        }
    }

    ParsedProxyPanelRules {
        audit_rules,
        block_domains,
        forbidden_bit_torrent,
    }
}
