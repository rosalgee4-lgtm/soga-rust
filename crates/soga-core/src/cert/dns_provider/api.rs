use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;

use anyhow::{Result, bail};

pub type DnsBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// State handle returned when creating a temporary `_acme-challenge` TXT record so `delete_txt`
/// can deterministically remove the exact record even when multiple SANs share a zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsRecordHandle {
    pub fqdn: String,
    pub root_domain: String,
    pub sub_domain: String,
    pub value: String,
    pub record_id: Option<String>,
    pub zone_id: Option<String>,
}

impl DnsRecordHandle {
    pub fn new(
        fqdn: impl Into<String>,
        root_domain: impl Into<String>,
        sub_domain: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        Self {
            fqdn: fqdn.into(),
            root_domain: root_domain.into(),
            sub_domain: sub_domain.into(),
            value: value.into(),
            record_id: None,
            zone_id: None,
        }
    }

    pub fn with_record_id(mut self, id: impl Into<String>) -> Self {
        self.record_id = Some(id.into());
        self
    }

    pub fn with_zone_id(mut self, zone_id: impl Into<String>) -> Self {
        self.zone_id = Some(zone_id.into());
        self
    }
}

/// Unified async DNS-01 TXT record provider interface.
pub trait DnsProvider: Send + Sync {
    fn name(&self) -> &'static str;

    fn create_txt<'a>(
        &'a self,
        fqdn: &'a str,
        value: &'a str,
    ) -> DnsBoxFuture<'a, Result<DnsRecordHandle>>;

    fn create_txt_in_zone<'a>(
        &'a self,
        fqdn: &'a str,
        zone: &'a str,
        sub_domain: &'a str,
        value: &'a str,
    ) -> DnsBoxFuture<'a, Result<DnsRecordHandle>>;

    fn delete_txt<'a>(&'a self, handle: &'a DnsRecordHandle) -> DnsBoxFuture<'a, Result<()>>;
}

/// Normalizes a domain or wildcard (`*.example.com`) into its canonical ACME DNS-01 TXT FQDN
/// (`_acme-challenge.example.com`).
pub fn normalize_acme_challenge_fqdn(domain: &str) -> Result<String> {
    let mut cleaned = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(stripped) = cleaned.strip_prefix("*.") {
        cleaned = stripped.to_owned();
    }
    if cleaned.is_empty() || !cleaned.contains('.') {
        bail!("invalid ACME DNS-01 domain '{domain}'");
    }
    let ascii = idna::domain_to_ascii(&cleaned)
        .map_err(|_| anyhow::anyhow!("IDNA conversion failed for domain '{cleaned}'"))?;
    if ascii.starts_with("_acme-challenge.") {
        Ok(ascii)
    } else {
        Ok(format!("_acme-challenge.{ascii}"))
    }
}

/// Known two-level public suffixes (ccSLDs) so providers without dynamic zone discovery
/// (such as DNSPod, GoDaddy, Namecheap, NameSilo) split `_acme-challenge.app.example.co.uk`
/// into `("_acme-challenge.app", "example.co.uk")` cleanly.
const MULTI_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "me.uk", "ac.uk", "gov.uk", "net.uk", "com.cn", "net.cn", "org.cn",
    "gov.cn", "edu.cn", "ac.cn", "com.hk", "org.hk", "net.hk", "edu.hk", "gov.hk", "com.tw",
    "org.tw", "net.tw", "idv.tw", "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "com.au", "net.au",
    "org.au", "edu.au", "gov.au", "co.nz", "net.nz", "org.nz", "co.kr", "or.kr", "ne.kr",
    "com.sg", "net.sg", "org.sg", "edu.sg", "com.my", "net.my", "org.my", "com.br", "net.br",
    "org.br", "co.in", "net.in", "org.in", "co.za", "org.za", "com.mx", "com.tr", "com.ua",
    "com.ru", "org.ru", "net.ru",
];

/// Returns `true` when `domain` is a bare TLD or known multi-label public suffix (e.g. `"co.uk"`, `"com.cn"`).
pub fn is_public_suffix(domain: &str) -> bool {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let label_count = clean.split('.').filter(|s| !s.is_empty()).count();
    label_count < 2 || MULTI_LABEL_PUBLIC_SUFFIXES.contains(&clean.as_str())
}

/// Splits an `fqdn` against an already-discovered authoritative `zone` into `(zone, sub_domain)`
/// (`sub_domain == "@"` when `fqdn == zone`).
pub fn split_fqdn_with_zone(fqdn: &str, zone: &str) -> Result<(String, String)> {
    let clean_fqdn = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    let clean_zone = zone.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean_zone.is_empty() || !clean_zone.contains('.') {
        bail!("invalid DNS zone '{zone}'");
    }
    if clean_fqdn == clean_zone {
        return Ok((clean_zone, "@".to_owned()));
    }
    let suffix = format!(".{clean_zone}");
    if let Some(sub) = clean_fqdn.strip_suffix(&suffix)
        && !sub.is_empty()
    {
        return Ok((clean_zone, sub.to_owned()));
    }
    bail!("FQDN '{fqdn}' does not belong to zone '{zone}'");
}

/// Splits an FQDN (e.g. `_acme-challenge.sub.example.com`) into `(root_domain, sub_domain)`
/// (`("example.com", "_acme-challenge.sub")`). When `fqdn == root_domain`, `sub_domain` is `"@"`.
pub fn split_root_and_sub(fqdn: &str) -> Result<(String, String)> {
    let clean = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 2 {
        bail!("FQDN '{fqdn}' must contain at least two DNS labels");
    }

    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let root_label_count =
        if labels.len() >= 3 && MULTI_LABEL_PUBLIC_SUFFIXES.contains(&last_two.as_str()) {
            3
        } else {
            2
        };

    let split_idx = labels.len() - root_label_count;
    let root_domain = labels[split_idx..].join(".");
    let sub_domain = if split_idx == 0 {
        "@".to_owned()
    } else {
        labels[..split_idx].join(".")
    };
    Ok((root_domain, sub_domain))
}

/// Generates candidate zone names from most-specific to 2-label root for authoritative zone lookup:
/// e.g. `_acme-challenge.a.b.example.com` -> `["a.b.example.com", "b.example.com", "example.com"]`.
pub fn candidate_zones(fqdn: &str) -> Result<Vec<String>> {
    let clean = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 2 {
        bail!("FQDN '{fqdn}' must contain at least two DNS labels");
    }
    let start = usize::from(labels[0] == "_acme-challenge" && labels.len() > 2);
    let mut out = Vec::with_capacity(labels.len() - start - 1);
    for idx in start..=(labels.len() - 2) {
        out.push(labels[idx..].join("."));
    }
    Ok(out)
}

/// Case-insensitive credential lookup supporting both stripped `CertConf::dns_env` keys
/// (e.g. `"CF_Token"`), unstripped `"DNS_CF_Token"` keys, and process environment variables.
///
/// Exact key match takes precedence over ASCII case-insensitive fallback, and `dns_env` takes
/// precedence over OS environment variables.
pub fn lookup_dns_credential(dns_env: &HashMap<String, String>, candidates: &[&str]) -> Option<String> {
    let os_vars: Vec<(String, String)> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect();
    lookup_dns_credential_with_os(dns_env, &os_vars, candidates)
}

/// Pure credential resolver accepting an explicit OS environment slice for deterministic testing.
pub fn lookup_dns_credential_with_os(
    dns_env: &HashMap<String, String>,
    os_env: &[(String, String)],
    candidates: &[&str],
) -> Option<String> {
    for &raw_key in candidates {
        let bare = raw_key
            .strip_prefix("DNS_")
            .or_else(|| raw_key.strip_prefix("dns_"))
            .unwrap_or(raw_key);
        let prefixed = format!("DNS_{bare}");

        // 1. Exact match in dns_env (bare or DNS_ prefixed)
        for probe in [bare, prefixed.as_str(), raw_key] {
            if let Some(val) = dns_env.get(probe) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
            }
        }

        // 2. Case-insensitive match in dns_env
        for (k, v) in dns_env {
            let k_trimmed = k.trim();
            if (k_trimmed.eq_ignore_ascii_case(bare) || k_trimmed.eq_ignore_ascii_case(&prefixed))
                && !v.trim().is_empty()
            {
                return Some(v.trim().to_owned());
            }
        }

        // 3. Exact match in OS environment
        for probe in [prefixed.as_str(), bare, raw_key] {
            if let Some((_, val)) = os_env.iter().find(|(k, _)| k == probe) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
            }
        }

        // 4. Case-insensitive match in OS environment
        for (k, v) in os_env {
            if (k.eq_ignore_ascii_case(&prefixed) || k.eq_ignore_ascii_case(bare))
                && !v.trim().is_empty()
            {
                return Some(v.trim().to_owned());
            }
        }
    }
    None
}

/// Requires a non-empty credential from `candidates`, formatting the error template
/// `"dns_provider {provider} needs credential {joined}"` (,, `" or "` separator).
pub fn require_dns_credential(
    provider: &str,
    dns_env: &HashMap<String, String>,
    candidates: &[&str],
) -> Result<String> {
    lookup_dns_credential(dns_env, candidates).ok_or_else(|| {
        anyhow::anyhow!(
            "dns_provider {provider} needs credential {}",
            candidates.join(" or ")
        )
    })
}
