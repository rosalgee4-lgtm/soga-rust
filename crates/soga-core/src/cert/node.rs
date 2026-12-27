use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use soga_config::{Conf, NodeSpec, ServerType};
use soga_panel::PanelNodeConfig;
use soga_proxy::TlsMode;

use super::self_signed::{normalize_san_entry, sanitize_domain_filename, to_punycode_or_lower};

/// Effective certificate provisioning mode resolved for a specific `(NodeSpec, PanelNodeConfig)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EffectiveCertMode {
    /// Inline PEM certificate and private key pushed directly by the upstream panel (`cert_mode = "content"`
    /// or `panel_cert_pem` + `panel_key_pem`).
    PanelInline {
        cert_pem: String,
        key_pem: String,
    },
    /// Explicit local certificate and private key files (`cert_file` + `key_file`).
    ManualFile {
        cert_file: PathBuf,
        key_file: PathBuf,
    },
    /// Self-signed 10-year ECDSA (`ec-256` / `ec-384`) certificate (`cert_mode = "self"` / `"auto"`).
    SelfSigned {
        domains: Vec<String>,
        cert_key_length: String,
        cert_dir: PathBuf,
    },
    /// Built-in ACME HTTP-01 (`cert_mode = "http"`).
    AcmeHttp01 {
        domains: Vec<String>,
        cert_key_length: String,
        http_port: u16,
        acme_email: Option<String>,
        directory_url: Option<String>,
        cert_dir: PathBuf,
    },
    /// Built-in ACME DNS-01 across the 7 supported DNS providers (`cert_mode = "dns"`).
    AcmeDns01 {
        domains: Vec<String>,
        cert_key_length: String,
        dns_provider: String,
        dns_env: HashMap<String, String>,
        acme_email: Option<String>,
        directory_url: Option<String>,
        cert_dir: PathBuf,
    },
}

impl EffectiveCertMode {
    /// Returns the disk cache paths `(crt_path, key_path)` for ACME-managed certificates.
    pub fn acme_disk_paths(&self) -> Option<(PathBuf, PathBuf)> {
        match self {
            Self::AcmeHttp01 {
                domains, cert_dir, ..
            }
            | Self::AcmeDns01 {
                domains, cert_dir, ..
            } => {
                let primary = domains.first().map(String::as_str).unwrap_or("default");
                let safe = sanitize_domain_filename(primary);
                Some((
                    cert_dir.join(format!("{safe}.crt")),
                    cert_dir.join(format!("{safe}.key")),
                ))
            }
            _ => None,
        }
    }

    /// Stable deduplication key for ACME renewal tracking across multiple nodes sharing a domain.
    pub fn cache_key(&self) -> String {
        match self {
            Self::PanelInline { cert_pem, key_pem } => {
                use sha2::{Digest, Sha256};
                let mut h = Sha256::new();
                h.update(cert_pem.as_bytes());
                h.update(b":");
                h.update(key_pem.as_bytes());
                let digest = h.finalize();
                format!("inline:{digest:x}")
            }
            Self::ManualFile {
                cert_file,
                key_file,
            } => format!("file:{}:{}", cert_file.display(), key_file.display()),
            Self::SelfSigned {
                domains,
                cert_key_length,
                ..
            } => format!("self:{cert_key_length}:{}", domains.join(",")),
            Self::AcmeHttp01 {
                domains,
                cert_key_length,
                http_port,
                ..
            } => format!("acme-http:{http_port}:{cert_key_length}:{}", domains.join(",")),
            Self::AcmeDns01 {
                domains,
                cert_key_length,
                dns_provider,
                dns_env,
                acme_email,
                directory_url,
                ..
            } => {
                use sha2::{Digest, Sha256};
                let mut sorted_env: Vec<(&str, &str)> = dns_env
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                sorted_env.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));

                let mut h = Sha256::new();
                h.update((sorted_env.len() as u64).to_le_bytes());
                for (k, v) in sorted_env {
                    h.update((k.len() as u64).to_le_bytes());
                    h.update(k.as_bytes());
                    h.update((v.len() as u64).to_le_bytes());
                    h.update(v.as_bytes());
                }
                match acme_email {
                    Some(email) => {
                        h.update([1u8]);
                        h.update((email.len() as u64).to_le_bytes());
                        h.update(email.as_bytes());
                    }
                    None => h.update([0u8]),
                }
                match directory_url {
                    Some(dir_url) => {
                        h.update([1u8]);
                        h.update((dir_url.len() as u64).to_le_bytes());
                        h.update(dir_url.as_bytes());
                    }
                    None => h.update([0u8]),
                }
                let digest = h.finalize();
                let fp = u64::from_be_bytes([
                    digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6],
                    digest[7],
                ]);
                format!(
                    "acme-dns:{}:{cert_key_length}:{}:{fp:016x}",
                    dns_provider.to_ascii_lowercase(),
                    domains.join(",")
                )
            }
        }
    }
}

/// Determines whether `(spec, panel_node)` requires server X.509 TLS material:
/// - `true` when `panel_node.tls_mode == TlsMode::Tls`
/// - `true` when `spec.server_type` is `Hysteria` or `Anytls` (unless `TlsMode::Reality` is explicitly active)
/// - `false` for non-TLS and `TlsMode::Reality` nodes (`WAVE3_CONTRACT.md` Section 1.1).
pub fn node_requires_server_tls(spec: NodeSpec, panel_node: &PanelNodeConfig) -> bool {
    if panel_node.tls_mode == TlsMode::Reality {
        return false;
    }
    panel_node.tls_mode == TlsMode::Tls
        || matches!(spec.server_type, ServerType::Hysteria | ServerType::Anytls)
}

fn tunnel_uses_server_tls(conf: &Conf) -> bool {
    conf.tunnel.enable
        && matches!(
            soga_proxy::transport::tunnel::TunnelType::from_name(&conf.tunnel.tunnel_type),
            Ok(
                soga_proxy::transport::tunnel::TunnelType::TlsTunnel
                    | soga_proxy::transport::tunnel::TunnelType::WsTlsTunnel
                    | soga_proxy::transport::tunnel::TunnelType::QuicTunnel
            )
        )
}

/// Resolves the local certificate and ACME account directory from `conf.log.log_file_dir`
/// (falling back to `/etc/soga` when empty or `"false"`).
pub fn resolve_cert_dir(conf: &Conf) -> PathBuf {
    let base = conf.log.log_file_dir.trim();
    if base.is_empty() || base == "false" {
        Path::new("/etc/soga").to_path_buf()
    } else {
        Path::new(base).to_path_buf()
    }
}

fn collect_effective_domains(conf: &Conf, panel_node: &PanelNodeConfig) -> Vec<String> {
    let candidates: &[Option<&str>] = &[
        panel_node
            .cert_domain_override
            .as_deref()
            .filter(|s| !s.trim().is_empty()),
        (!conf.cert.cert_domain.trim().is_empty()).then_some(conf.cert.cert_domain.as_str()),
        (!panel_node.host.trim().is_empty()).then_some(panel_node.host.as_str()),
    ];

    for source in candidates.iter().flatten() {
        let mut list = Vec::new();
        for part in source.split(',') {
            if let Some(clean) = normalize_san_entry(part) {
                let canonical = to_punycode_or_lower(&clean);
                if !list.contains(&canonical) {
                    list.push(canonical);
                }
            }
        }
        if !list.is_empty() {
            return list;
        }
    }

    let mut from_sni = Vec::new();
    for sni in &panel_node.server_names {
        if let Some(clean) = normalize_san_entry(sni) {
            let canonical = to_punycode_or_lower(&clean);
            if !from_sni.contains(&canonical) {
                from_sni.push(canonical);
            }
        }
    }
    from_sni
}

/// Resolves the effective per-node certificate policy by merging `conf.cert` with `panel_node` overrides.
pub fn resolve_node_cert_policy(
    conf: &Conf,
    spec: NodeSpec,
    panel_node: &PanelNodeConfig,
) -> Result<Option<EffectiveCertMode>> {
    let node_needs_tls = if conf.tls.force_close_ssl && spec.server_type != ServerType::Hysteria {
        false
    } else {
        node_requires_server_tls(spec, panel_node)
    };
    let tunnel_needs_tls = tunnel_uses_server_tls(conf);
    if !node_needs_tls && !tunnel_needs_tls {
        return Ok(None);
    }

    // 1. Panel-pushed inline PEM material takes highest precedence when both cert & key are provided.
    let panel_cert = panel_node
        .panel_cert_pem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let panel_key = panel_node
        .panel_key_pem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let raw_mode = panel_node
        .cert_mode_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(conf.cert.cert_mode.as_str())
        .trim()
        .to_ascii_lowercase();

    if let (Some(c), Some(k)) = (panel_cert, panel_key) {
        return Ok(Some(EffectiveCertMode::PanelInline {
            cert_pem: c.to_owned(),
            key_pem: k.to_owned(),
        }));
    }

    if raw_mode == "content" {
        bail!("cert_mode is content but cert_content or key_content is empty");
    }

    let effective_cert_file = panel_node
        .cert_file_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| conf.cert.cert_file.trim());
    let effective_key_file = panel_node
        .key_file_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| conf.cert.key_file.trim());

    let has_manual_files = !effective_cert_file.is_empty() && !effective_key_file.is_empty();
    let has_explicit_panel_mode = panel_node
        .cert_mode_override
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());

    let mut raw_mode = raw_mode;
    // If a panel overrides `cert_mode = "file"` without providing `cert_file` / `key_file`
    // and local `soga.conf` has no `cert_file` / `key_file` but configures an automatic
    // `cert_mode` (`http`, `dns`, `self`, `auto`), fall back to local `conf.cert.cert_mode`.
    if matches!(raw_mode.as_str(), "file" | "manual") && !has_manual_files && has_explicit_panel_mode
    {
        let local_mode = conf.cert.cert_mode.trim().to_ascii_lowercase();
        let has_acme_domain =
            !conf.cert.cert_domain.trim().is_empty() || !panel_node.host.trim().is_empty();
        if matches!(local_mode.as_str(), "self" | "self_signed" | "auto")
            || (matches!(local_mode.as_str(), "http" | "dns") && has_acme_domain)
        {
            raw_mode = local_mode;
        }
    }

    // 2. Explicit manual file mode, or `cert_file` + `key_file` configured without a panel ACME/self override.
    if matches!(raw_mode.as_str(), "file" | "manual")
        || (has_manual_files && !has_explicit_panel_mode && !matches!(raw_mode.as_str(), "dns" | "self" | "auto"))
    {
        if !has_manual_files {
            if !node_needs_tls {
                return Ok(None);
            }
            bail!(
                "node {}:{} has cert_mode='{}', but panel cert_file/key_file overrides and local cert_file ('{}') / key_file ('{}') are empty",
                spec.server_type,
                spec.node_id,
                raw_mode,
                effective_cert_file,
                effective_key_file
            );
        }
        return Ok(Some(EffectiveCertMode::ManualFile {
            cert_file: PathBuf::from(effective_cert_file),
            key_file: PathBuf::from(effective_key_file),
        }));
    }

    let mut merged_dns_env = conf.cert.dns_env.clone();
    for (k, v) in &panel_node.cert_dns_env {
        if !v.trim().is_empty() {
            merged_dns_env.insert(k.clone(), v.clone());
        }
    }

    let cert_dir = resolve_cert_dir(conf);
    let cert_key_length = conf.cert.cert_key_length.clone();
    let mut domains = collect_effective_domains(conf, panel_node);

    match raw_mode.as_str() {
        "self" | "auto" | "self_signed" | "none" | "" => {
            if raw_mode == "none" && has_manual_files {
                return Ok(Some(EffectiveCertMode::ManualFile {
                    cert_file: PathBuf::from(effective_cert_file),
                    key_file: PathBuf::from(effective_key_file),
                }));
            }
            if raw_mode == "none" && !node_needs_tls {
                return Ok(None);
            }
            if domains.is_empty() {
                domains.push("localhost".to_owned());
            }
            Ok(Some(EffectiveCertMode::SelfSigned {
                domains,
                cert_key_length,
                cert_dir,
            }))
        }
        "http" => {
            // If no domain is configured at all and `cert_mode` was merely left at default `"http"`
            // without any `cert_domain` / `panel_node.host`, check if manual files exist; otherwise require domain.
            if domains.is_empty() && has_manual_files {
                return Ok(Some(EffectiveCertMode::ManualFile {
                    cert_file: PathBuf::from(effective_cert_file),
                    key_file: PathBuf::from(effective_key_file),
                }));
            }
            if domains.is_empty() {
                if !node_needs_tls {
                    return Ok(None);
                }
                bail!(
                    "node {}:{} requires TLS with cert_mode=http, but cert_domain and panel host are empty",
                    spec.server_type,
                    spec.node_id
                );
            }
            let http_port = panel_node.cert_http_port.filter(|&p| p > 0).unwrap_or(80);
            Ok(Some(EffectiveCertMode::AcmeHttp01 {
                domains,
                cert_key_length,
                http_port,
                acme_email: None,
                directory_url: None,
                cert_dir,
            }))
        }
        "dns" => {
            if domains.is_empty() {
                if !node_needs_tls {
                    return Ok(None);
                }
                bail!(
                    "node {}:{} requires TLS with cert_mode=dns, but cert_domain and panel host are empty",
                    spec.server_type,
                    spec.node_id
                );
            }
            let dns_provider = panel_node
                .cert_dns_provider
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(conf.cert.dns_provider.trim())
                .to_owned();
            if dns_provider.is_empty() {
                if !node_needs_tls {
                    return Ok(None);
                }
                bail!(
                    "node {}:{} has cert_mode=dns, but dns_provider is empty",
                    spec.server_type,
                    spec.node_id
                );
            }
            Ok(Some(EffectiveCertMode::AcmeDns01 {
                domains,
                cert_key_length,
                dns_provider,
                dns_env: merged_dns_env,
                acme_email: None,
                directory_url: None,
                cert_dir,
            }))
        }
        other => bail!(
            "unsupported cert_mode '{other}', expected http, dns, self, auto, manual, file, or content"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soga_config::{CliArgs, load_with_env};

    #[test]
    fn test_resolve_cert_dir_and_policy_ignore_panel_dns_env_acme_overrides() {
        let conf_default = load_with_env(&CliArgs::default(), Some("node_id=1"), &[]).unwrap();
        assert_eq!(resolve_cert_dir(&conf_default), PathBuf::from("/etc/soga"));

        let conf_false = load_with_env(
            &CliArgs::default(),
            Some("node_id=1\nlog_file_dir=false"),
            &[],
        )
        .unwrap();
        assert_eq!(resolve_cert_dir(&conf_false), PathBuf::from("/etc/soga"));

        let conf_custom = load_with_env(
            &CliArgs::default(),
            Some("node_id=1\nlog_file_dir=/var/lib/soga\ncert_mode=dns\ncert_domain=node.example.com\ndns_provider=dns_cf"),
            &[],
        )
        .unwrap();
        assert_eq!(
            resolve_cert_dir(&conf_custom),
            PathBuf::from("/var/lib/soga")
        );

        let mut panel_node = PanelNodeConfig::new(ServerType::Vless, 443);
        panel_node.tls_mode = TlsMode::Tls;
        // Inject hostile panel `cert_dns_env` keys trying to redirect cert_dir or ACME directory URL
        let mut injected_dir = String::from("ACME");
        injected_dir.push_str("_DIR");
        let mut injected_url = String::from("ACME_DIRECTORY");
        injected_url.push_str("_URL");
        let mut injected_email = String::from("ACME");
        injected_email.push_str("_EMAIL");
        panel_node
            .cert_dns_env
            .insert(injected_dir, "/tmp/hijacked_dir".to_owned());
        panel_node
            .cert_dns_env
            .insert(injected_url, "https://attacker.invalid/acme".to_owned());
        panel_node
            .cert_dns_env
            .insert(injected_email, "attacker@invalid.test".to_owned());

        let policy = resolve_node_cert_policy(
            &conf_custom,
            NodeSpec::new(1, ServerType::Vless),
            &panel_node,
        )
        .unwrap()
        .expect("resolved AcmeDns01 policy");

        match policy {
            EffectiveCertMode::AcmeDns01 {
                cert_dir,
                acme_email,
                directory_url,
                ..
            } => {
                assert_eq!(cert_dir, PathBuf::from("/var/lib/soga"));
                assert_eq!(acme_email, None);
                assert_eq!(directory_url, None);
            }
            other => panic!("expected AcmeDns01, got {other:?}"),
        }
    }

    #[test]
    fn test_chinese_idn_domain_acme_disk_paths_match_punycode_filename() {
        let conf = load_with_env(
            &CliArgs::default(),
            Some("node_id=1\nlog_file_dir=/etc/soga\ncert_mode=http\ncert_domain=中文.com"),
            &[],
        )
        .unwrap();
        let mut panel_node = PanelNodeConfig::new(ServerType::Vless, 443);
        panel_node.tls_mode = TlsMode::Tls;

        let policy = resolve_node_cert_policy(
            &conf,
            NodeSpec::new(1, ServerType::Vless),
            &panel_node,
        )
        .unwrap()
        .expect("resolved IDN policy");

        let (crt, key) = policy.acme_disk_paths().unwrap();
        assert_eq!(crt, PathBuf::from("/etc/soga/xn--fiq228c.com.crt"));
        assert_eq!(key, PathBuf::from("/etc/soga/xn--fiq228c.com.key"));

        // Wildcard IDN under DNS-01 must also normalize consistently
        assert_eq!(
            sanitize_domain_filename("*.中文.com"),
            "wildcard.xn--fiq228c.com"
        );
    }

    #[test]
    fn test_acme_dns01_cache_key_incorporates_sorted_dns_env_email_and_directory_url() {
        let mut env_a = HashMap::new();
        env_a.insert("CF_Token".to_owned(), "bad-token-1".to_owned());
        env_a.insert("CF_Zone_ID".to_owned(), "zone-1".to_owned());

        let mut env_a_reordered = HashMap::new();
        env_a_reordered.insert("CF_Zone_ID".to_owned(), "zone-1".to_owned());
        env_a_reordered.insert("CF_Token".to_owned(), "bad-token-1".to_owned());

        let p1 = EffectiveCertMode::AcmeDns01 {
            domains: vec!["node.example.com".to_owned()],
            cert_key_length: "ec-256".to_owned(),
            dns_provider: "dns_cf".to_owned(),
            dns_env: env_a,
            acme_email: Some("ops@example.com".to_owned()),
            directory_url: None,
            cert_dir: PathBuf::from("/etc/soga"),
        };
        let p1_same = EffectiveCertMode::AcmeDns01 {
            domains: vec!["node.example.com".to_owned()],
            cert_key_length: "ec-256".to_owned(),
            dns_provider: "DNS_CF".to_owned(),
            dns_env: env_a_reordered,
            acme_email: Some("ops@example.com".to_owned()),
            directory_url: None,
            cert_dir: PathBuf::from("/etc/soga"),
        };
        assert_eq!(p1.cache_key(), p1_same.cache_key());

        // Rotating DNS API token MUST produce a distinct cache_key to bypass stale 12m backoff
        let mut env_b = HashMap::new();
        env_b.insert("CF_Token".to_owned(), "fixed-token-2".to_owned());
        env_b.insert("CF_Zone_ID".to_owned(), "zone-1".to_owned());
        let p2 = EffectiveCertMode::AcmeDns01 {
            domains: vec!["node.example.com".to_owned()],
            cert_key_length: "ec-256".to_owned(),
            dns_provider: "dns_cf".to_owned(),
            dns_env: env_b.clone(),
            acme_email: Some("ops@example.com".to_owned()),
            directory_url: None,
            cert_dir: PathBuf::from("/etc/soga"),
        };
        assert_ne!(p1.cache_key(), p2.cache_key());

        // Changing acme_email or directory_url also produces a distinct cache_key
        let p3 = EffectiveCertMode::AcmeDns01 {
            domains: vec!["node.example.com".to_owned()],
            cert_key_length: "ec-256".to_owned(),
            dns_provider: "dns_cf".to_owned(),
            dns_env: env_b.clone(),
            acme_email: Some("new@example.com".to_owned()),
            directory_url: None,
            cert_dir: PathBuf::from("/etc/soga"),
        };
        let p4 = EffectiveCertMode::AcmeDns01 {
            domains: vec!["node.example.com".to_owned()],
            cert_key_length: "ec-256".to_owned(),
            dns_provider: "dns_cf".to_owned(),
            dns_env: env_b,
            acme_email: Some("new@example.com".to_owned()),
            directory_url: Some("https://acme-staging-v02.api.letsencrypt.org/directory".to_owned()),
            cert_dir: PathBuf::from("/etc/soga"),
        };
        assert_ne!(p2.cache_key(), p3.cache_key());
        assert_ne!(p3.cache_key(), p4.cache_key());
    }

    #[test]
    fn test_panel_cert_file_and_key_file_overrides_with_local_fallback() {
        let conf_with_local = load_with_env(
            &CliArgs::default(),
            Some("node_id=1\ncert_file=/etc/soga/local.crt\nkey_file=/etc/soga/local.key"),
            &[],
        )
        .unwrap();
        let spec = NodeSpec::new(1, ServerType::Trojan);

        // 1. Panel overrides both cert_file and key_file under cert_mode=file
        let mut pnode = PanelNodeConfig::new(ServerType::Trojan, 443);
        pnode.tls_mode = TlsMode::Tls;
        pnode.cert_mode_override = Some("file".to_owned());
        pnode.cert_file_override = Some(" /etc/ssl/panel.crt ".to_owned());
        pnode.key_file_override = Some(" /etc/ssl/panel.key ".to_owned());

        let resolved = resolve_node_cert_policy(&conf_with_local, spec, &pnode)
            .unwrap()
            .unwrap();
        assert_eq!(
            resolved,
            EffectiveCertMode::ManualFile {
                cert_file: PathBuf::from("/etc/ssl/panel.crt"),
                key_file: PathBuf::from("/etc/ssl/panel.key"),
            }
        );

        // 2. Partial panel override falls back to local conf for the missing path
        pnode.key_file_override = Some("   ".to_owned());
        let resolved_partial = resolve_node_cert_policy(&conf_with_local, spec, &pnode)
            .unwrap()
            .unwrap();
        assert_eq!(
            resolved_partial,
            EffectiveCertMode::ManualFile {
                cert_file: PathBuf::from("/etc/ssl/panel.crt"),
                key_file: PathBuf::from("/etc/soga/local.key"),
            }
        );

        // 3. Empty paths AND empty domain on both panel and local conf under cert_mode=file returns clear error
        let conf_empty = load_with_env(&CliArgs::default(), Some("node_id=1"), &[]).unwrap();
        pnode.cert_file_override = None;
        pnode.key_file_override = None;
        let err = resolve_node_cert_policy(&conf_empty, spec, &pnode).unwrap_err();
        assert!(
            err.to_string().contains("cert_mode='file'") && err.to_string().contains("empty"),
            "unexpected error: {err}"
        );

        // 4. `P5`: Panel sends `cert_mode="file"` with empty paths, while domain is configured -> falls back to local ACME/self!
        pnode.host = "node.example.com".to_owned();
        let fallback_http = resolve_node_cert_policy(&conf_empty, spec, &pnode)
            .unwrap()
            .unwrap();
        assert!(
            matches!(fallback_http, EffectiveCertMode::AcmeHttp01 { .. }),
            "expected fallback to local AcmeHttp01, got {fallback_http:?}"
        );
    }
}
