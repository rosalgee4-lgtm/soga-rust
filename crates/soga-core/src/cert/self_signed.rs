use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384, SanType, SignatureAlgorithm, string::Ia5String,
};
use time::{Duration as TimeDuration, OffsetDateTime};

use super::ResolvedTlsMaterial;

/// Resolves the `rcgen` ECDSA signature algorithm for `cert_key_length` (`""` | `"ec-256"` -> P-256, `"ec-384"` -> P-384).
pub fn resolve_ecdsa_alg(cert_key_length: &str) -> Result<&'static SignatureAlgorithm> {
    match cert_key_length.trim().to_ascii_lowercase().as_str() {
        "" | "ec-256" => Ok(&PKCS_ECDSA_P256_SHA256),
        "ec-384" => Ok(&PKCS_ECDSA_P384_SHA384),
        other => bail!("invalid cert_key_length '{other}', must be ec-256 or ec-384"),
    }
}

/// Normalizes a domain/IP entry (stripping optional `:port` or `[ipv6]` brackets) for X.509 SAN encoding.
pub fn normalize_san_entry(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(after_open) = trimmed.strip_prefix('[') {
        if let Some((v6, _)) = after_open.split_once(']') {
            return (!v6.is_empty()).then(|| v6.to_owned());
        }
    }
    if IpAddr::from_str(trimmed).is_ok() {
        return Some(trimmed.to_owned());
    }
    // Strip `:port` from `host:port` (non-IPv6)
    if let Some((host, port)) = trimmed.rsplit_once(':')
        && !host.contains(':')
        && port.parse::<u16>().is_ok()
    {
        let h = host.trim().trim_end_matches('.');
        return (!h.is_empty()).then(|| h.to_ascii_lowercase());
    }
    let clean = trimmed.trim_end_matches('.').to_ascii_lowercase();
    (!clean.is_empty()).then_some(clean)
}

/// Generates an in-memory self-signed ECDSA (`ec-256` or `ec-384`) X.509 certificate:
/// - `not_before = now - 1h` (`3600s` clock-skew tolerance)
/// - `not_after = now + 10y` (`3650 days = 315,360,000s`)
/// - SANs populated from `raw_domains` (falling back to `"localhost"` when empty), supporting both DNS names
///   (including wildcards `*.example.com`) and IPv4/IPv6 address literals.
pub fn generate_self_signed(
    raw_domains: &[String],
    cert_key_length: &str,
) -> Result<ResolvedTlsMaterial> {
    let alg = resolve_ecdsa_alg(cert_key_length)?;
    let key_pair = KeyPair::generate_for(alg).context("failed to generate ECDSA key pair")?;

    let mut normalized = Vec::new();
    for item in raw_domains {
        for part in item.split(',') {
            if let Some(clean) = normalize_san_entry(part)
                && !normalized.contains(&clean)
            {
                normalized.push(clean);
            }
        }
    }
    if normalized.is_empty() {
        normalized.push("localhost".to_owned());
    }

    let mut params = CertificateParams::default();
    let now = OffsetDateTime::now_utc();
    params.not_before = now - TimeDuration::hours(1);
    params.not_after = now + TimeDuration::days(3650);

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, normalized[0].clone());
    params.distinguished_name = dn;

    let mut sans = Vec::with_capacity(normalized.len());
    for entry in &normalized {
        if let Ok(ip) = IpAddr::from_str(entry) {
            sans.push(SanType::IpAddress(ip));
        } else {
            let ascii = if let Some(rest) = entry.strip_prefix("*.") {
                let puny = idna::domain_to_ascii(rest)
                    .map_err(|_| anyhow::anyhow!("invalid wildcard domain '{entry}'"))?;
                format!("*.{puny}")
            } else {
                idna::domain_to_ascii(entry)
                    .map_err(|_| anyhow::anyhow!("invalid domain '{entry}'"))?
            };
            let ia5 = Ia5String::try_from(ascii)
                .map_err(|e| anyhow::anyhow!("invalid IA5String SAN '{entry}': {e}"))?;
            sans.push(SanType::DnsName(ia5));
        }
    }
    params.subject_alt_names = sans;

    let cert = params
        .self_signed(&key_pair)
        .context("failed to self-sign X.509 certificate")?;

    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();
    ResolvedTlsMaterial::from_pem_str(&cert_pem, &key_pem)
}

/// Converts a non-IP domain name (including `*.domain` wildcards) to Punycode ASCII via IDNA,
/// falling back to the trimmed lowercased input if IDNA conversion fails.
pub fn to_punycode_or_lower(domain: &str) -> String {
    let trimmed = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || IpAddr::from_str(&trimmed).is_ok() {
        return trimmed;
    }
    if let Some(rest) = trimmed.strip_prefix("*.") {
        if !rest.is_empty()
            && let Ok(puny) = idna::domain_to_ascii(rest)
        {
            return format!("*.{puny}");
        }
        return trimmed;
    }
    idna::domain_to_ascii(&trimmed).unwrap_or(trimmed)
}

/// Sanitizes a domain name for safe filesystem persistence (`*.example.com` -> `wildcard.example.com`,
/// `中文.com` -> `xn--fiq228c.com`), normalizing IDN domains to Punycode ASCII first so issuance
/// and disk cache lookups always resolve to the exact same `.crt` / `.key` paths.
pub fn sanitize_domain_filename(domain: &str) -> String {
    let trimmed = to_punycode_or_lower(domain);
    let replaced = if let Some(rest) = trimmed.strip_prefix("*.") {
        format!("wildcard.{rest}")
    } else if trimmed.is_empty() {
        "localhost".to_owned()
    } else {
        trimmed
    };
    replaced
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Loads an existing valid `self_{domain}.{crt,key}` from `cert_dir` if its remaining lifetime is `>= 1/3`
/// of total lifetime; otherwise generates a fresh 10-year ECDSA self-signed certificate and best-effort
/// persists it atomically (gracefully continuing in-memory on read-only filesystems).
pub async fn load_or_create_self_signed(
    cert_dir: &Path,
    raw_domains: &[String],
    cert_key_length: &str,
) -> Result<ResolvedTlsMaterial> {
    let primary = raw_domains
        .first()
        .and_then(|s| normalize_san_entry(s))
        .unwrap_or_else(|| "localhost".to_owned());
    let safe_name = sanitize_domain_filename(&primary);
    let crt_path = cert_dir.join(format!("self_{safe_name}.crt"));
    let key_path = cert_dir.join(format!("self_{safe_name}.key"));

    if let (Ok(cert_pem), Ok(key_pem)) = (
        tokio::fs::read_to_string(&crt_path).await,
        tokio::fs::read_to_string(&key_path).await,
    ) && let Ok(mat) = ResolvedTlsMaterial::from_pem_str(&cert_pem, &key_pem)
        && let Some(first_cert) = mat.certs.first()
        && let Ok(status) = super::inspect_cert_renewal(
            first_cert.as_ref(),
            soga_common::ntp::now_secs() as i64,
        )
        && !status.is_expired
        && !status.needs_renewal
    {
        return Ok(mat);
    }

    let mat = generate_self_signed(raw_domains, cert_key_length)?;
    // Best-effort atomic persistence (supports readOnlyRootFilesystem containers without failing).
    let _ = super::atomic_write_cert_pair(&crt_path, &key_path, &mat.cert_pem, &mat.key_pem).await;
    Ok(mat)
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

    #[test]
    fn test_self_signed_ec256_and_ec384_lifetime_and_sans() {
        let domains = vec![
            "node1.example.com".to_owned(),
            "*.example.com".to_owned(),
            "203.0.113.10".to_owned(),
        ];

        for key_len in ["", "ec-256", "ec-384"] {
            let mat = generate_self_signed(&domains, key_len).unwrap();
            assert_eq!(mat.certs.len(), 1);
            assert!(mat.private_key_der().is_ok());

            let (_, x509) = X509Certificate::from_der(mat.certs[0].as_ref()).unwrap();
            let nb = x509.validity().not_before.timestamp();
            let na = x509.validity().not_after.timestamp();
            let total = na - nb;
            // 3650 days + 1 hour = 315,363,600 seconds
            assert!(
                (315_360_000..=315_370_000).contains(&total),
                "unexpected 10y self-signed lifetime: {total}s"
            );

            let san_ext = x509
                .subject_alternative_name()
                .unwrap()
                .expect("SAN extension present");
            let mut dns_names = Vec::new();
            let mut ip_count = 0usize;
            for gn in &san_ext.value.general_names {
                match gn {
                    GeneralName::DNSName(d) => dns_names.push((*d).to_owned()),
                    GeneralName::IPAddress(b) if b.len() == 4 => ip_count += 1,
                    _ => {}
                }
            }
            assert_eq!(dns_names, vec!["node1.example.com", "*.example.com"]);
            assert_eq!(ip_count, 1);
        }

        assert!(generate_self_signed(&[], "rsa-2048").is_err());
    }
}
