use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Result, bail};

pub mod alidns;
pub mod api;
pub mod cloudflare;
pub mod dnspod;
pub mod godaddy;
pub mod namecheap;
pub mod namesilo;
pub mod tencentcloud;

pub use alidns::AliDnsProvider;
pub use api::{
    DnsBoxFuture, DnsProvider, DnsRecordHandle, candidate_zones, is_public_suffix,
    lookup_dns_credential, lookup_dns_credential_with_os, normalize_acme_challenge_fqdn,
    require_dns_credential, split_fqdn_with_zone, split_root_and_sub,
};
pub use cloudflare::CloudflareProvider;
pub use dnspod::DnsPodProvider;
pub use godaddy::GoDaddyProvider;
pub use namecheap::NamecheapProvider;
pub use namesilo::NameSiloProvider;
pub use tencentcloud::TencentCloudProvider;

/// Canonical enumeration of all 7 built-in DNS-01 providers in `soga v3.1.0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DnsProviderKind {
    Cloudflare,
    AliDns,
    DnsPod,
    TencentCloud,
    GoDaddy,
    Namecheap,
    NameSilo,
}

impl DnsProviderKind {
    /// Parses provider names and `acme.sh` compatibility aliases matching `..` /.
    pub fn from_name(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "alidns" | "dns_ali" => Ok(Self::AliDns),
            "cloudflare" | "dns_cf" => Ok(Self::Cloudflare),
            "dnspod" | "dns_dp" => Ok(Self::DnsPod),
            "godaddy" | "dns_gd" => Ok(Self::GoDaddy),
            "namecheap" | "dns_namecheap" => Ok(Self::Namecheap),
            "namesilo" | "dns_namesilo" => Ok(Self::NameSilo),
            "tencentcloud" | "dns_tencent" => Ok(Self::TencentCloud),
            // template at (xref)
            other => bail!(
                "unsupported dns_provider '{other}', must be alidns, cloudflare, dnspod, godaddy, namecheap, namesilo or tencentcloud"
            ),
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::AliDns => "alidns",
            Self::DnsPod => "dnspod",
            Self::TencentCloud => "tencentcloud",
            Self::GoDaddy => "godaddy",
            Self::Namecheap => "namecheap",
            Self::NameSilo => "namesilo",
        }
    }
}

/// Instantiates one of the 7 built-in DNS-01 provider clients using `dns_env` and OS environment fallbacks.
pub fn build_dns_provider(
    provider_name: &str,
    dns_env: &HashMap<String, String>,
) -> Result<Arc<dyn DnsProvider>> {
    match DnsProviderKind::from_name(provider_name)? {
        DnsProviderKind::Cloudflare => Ok(Arc::new(CloudflareProvider::from_env(dns_env)?)),
        DnsProviderKind::AliDns => Ok(Arc::new(AliDnsProvider::from_env(dns_env)?)),
        DnsProviderKind::DnsPod => Ok(Arc::new(DnsPodProvider::from_env(dns_env)?)),
        DnsProviderKind::TencentCloud => Ok(Arc::new(TencentCloudProvider::from_env(dns_env)?)),
        DnsProviderKind::GoDaddy => Ok(Arc::new(GoDaddyProvider::from_env(dns_env)?)),
        DnsProviderKind::Namecheap => Ok(Arc::new(NamecheapProvider::from_env(dns_env)?)),
        DnsProviderKind::NameSilo => Ok(Arc::new(NameSiloProvider::from_env(dns_env)?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_provider_aliases_and_acme_sh_env_resolution() {
        assert_eq!(
            DnsProviderKind::from_name("dns_cf").unwrap(),
            DnsProviderKind::Cloudflare
        );
        assert_eq!(
            DnsProviderKind::from_name("CLOUDFLARE").unwrap(),
            DnsProviderKind::Cloudflare
        );
        assert_eq!(
            DnsProviderKind::from_name("dns_ali").unwrap(),
            DnsProviderKind::AliDns
        );
        assert_eq!(
            DnsProviderKind::from_name("dns_dp").unwrap(),
            DnsProviderKind::DnsPod
        );
        assert_eq!(
            DnsProviderKind::from_name("dns_tencent").unwrap(),
            DnsProviderKind::TencentCloud
        );
        assert_eq!(
            DnsProviderKind::from_name("dns_gd").unwrap(),
            DnsProviderKind::GoDaddy
        );
        assert_eq!(
            DnsProviderKind::from_name("dns_namecheap").unwrap(),
            DnsProviderKind::Namecheap
        );
        assert_eq!(
            DnsProviderKind::from_name("dns_namesilo").unwrap(),
            DnsProviderKind::NameSilo
        );
        assert!(DnsProviderKind::from_name("route53_unknown").is_err());
        assert!(DnsProviderKind::from_name("aliyun").is_err());
        assert!(DnsProviderKind::from_name("cf").is_err());
        assert!(DnsProviderKind::from_name("tencent").is_err());

        // Cloudflare DNS token env list and precedence
        let mut dns_env = HashMap::new();
        dns_env.insert("cf_token".to_owned(), "tok_from_lower_cf".to_owned());
        let os_env = vec![("CF_DNS_API_TOKEN".to_owned(), "os_tok".to_owned())];
        let val = lookup_dns_credential_with_os(
            &dns_env,
            &os_env,
            &["CLOUDFLARE_DNS_API_TOKEN", "CF_DNS_API_TOKEN", "CF_Token"],
        );
        // Earlier candidate CF_DNS_API_TOKEN matches OS env before CF_Token in dns_env
        assert_eq!(val.as_deref(), Some("os_tok"));

        // When dns_env defines higher-priority CLOUDFLARE_DNS_API_TOKEN (case-insensitive), it wins
        dns_env.insert(
            "cloudflare_dns_api_token".to_owned(),
            "scoped_token_123".to_owned(),
        );
        let val2 = lookup_dns_credential_with_os(
            &dns_env,
            &os_env,
            &["CLOUDFLARE_DNS_API_TOKEN", "CF_DNS_API_TOKEN", "CF_Token"],
        );
        assert_eq!(val2.as_deref(), Some("scoped_token_123"));

        // Cloudflare explicit zone token & zone ID from the specification ()
        let mut cf_env = HashMap::new();
        cf_env.insert("CF_DNS_API_TOKEN".to_owned(), "dns_tok".to_owned());
        cf_env.insert("CF_ZONE_API_TOKEN".to_owned(), "zone_tok".to_owned());
        cf_env.insert("CF_Zone_ID".to_owned(), "zone_123".to_owned());
        let cf = CloudflareProvider::from_env(&cf_env).unwrap();
        assert_eq!(cf.zone_api_token(), Some("zone_tok"));
        assert_eq!(cf.zone_id(), Some("zone_123"));

        // Invented Cloudflare env names must NOT satisfy credentials
        let mut bad_cf = HashMap::new();
        bad_cf.insert("CLOUDFLARE_API_TOKEN".to_owned(), "wrong".to_owned());
        assert!(CloudflareProvider::from_env(&bad_cf).is_err());

        // Invented AliDNS env names must NOT satisfy credentials
        let mut bad_ali = HashMap::new();
        bad_ali.insert("ALIYUN_ACCESS_KEY_ID".to_owned(), "wrong".to_owned());
        bad_ali.insert("ALIYUN_ACCESS_KEY_SECRET".to_owned(), "wrong".to_owned());
        assert!(AliDnsProvider::from_env(&bad_ali).is_err());

        // DNSPod precedence: DP_Id + DP_Key checked before DNSPOD_API_KEY
        let mut dp_env = HashMap::new();
        dp_env.insert("DP_Id".to_owned(), "111".to_owned());
        dp_env.insert("DP_Key".to_owned(), "222".to_owned());
        dp_env.insert("DNSPOD_API_KEY".to_owned(), "999,fallback".to_owned());
        let dp = DnsPodProvider::from_env(&dp_env).unwrap();
        assert_eq!(dp.login_token(), "111,222");
    }

    #[test]
    fn test_fqdn_normalization_and_multi_label_tld_splitting() {
        assert_eq!(
            normalize_acme_challenge_fqdn("*.Example.COM.").unwrap(),
            "_acme-challenge.example.com"
        );
        assert_eq!(
            normalize_acme_challenge_fqdn("sub.example.co.uk").unwrap(),
            "_acme-challenge.sub.example.co.uk"
        );

        let (root, sub) = split_root_and_sub("_acme-challenge.sub.example.co.uk").unwrap();
        assert_eq!(root, "example.co.uk");
        assert_eq!(sub, "_acme-challenge.sub");

        let (root2, sub2) = split_root_and_sub("_acme-challenge.example.com").unwrap();
        assert_eq!(root2, "example.com");
        assert_eq!(sub2, "_acme-challenge");
    }
}
