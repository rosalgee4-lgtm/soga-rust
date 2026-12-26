use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use hmac::{Hmac, Mac};
use rand::Rng;
use reqwest::Client;
use serde::Deserialize;
use sha1::Sha1;
use soga_common::http::{default_client, send_checked};
use time::OffsetDateTime;

use super::api::{
    DnsBoxFuture, DnsProvider, DnsRecordHandle, require_dns_credential, split_root_and_sub,
};

const DEFAULT_ALIDNS_ENDPOINT: &str = "https://alidns.aliyuncs.com/";
const ALIDNS_VERSION: &str = "2015-01-09";

type HmacSha1 = Hmac<Sha1>;

#[derive(Clone, Debug)]
pub struct AliDnsProvider {
    client: Client,
    endpoint: String,
    access_key_id: String,
    access_key_secret: String,
}

#[derive(Debug, Deserialize)]
struct AliAddRecordResp {
    #[serde(rename = "RecordId")]
    record_id: Option<String>,
    #[serde(rename = "Code")]
    code: Option<String>,
    #[serde(rename = "Message")]
    message: Option<String>,
}

/// Strict RFC 3986 percent-encoding required by Alibaba Cloud RPC signing:
/// - Unreserved characters `A-Za-z0-9`, `-`, `_`, `.`, `~` remain unescaped (`%7E` -> `~`).
/// - Space `' '` encodes as `%20` (never `+`), `'*'` encodes as `%2A`, all other bytes as uppercase `%XX`.
pub fn alidns_percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            let hi = b >> 4;
            let lo = b & 0x0F;
            out.push(char::from(if hi < 10 { b'0' + hi } else { b'A' + (hi - 10) }));
            out.push(char::from(if lo < 10 { b'0' + lo } else { b'A' + (lo - 10) }));
        }
    }
    out
}

/// Computes the canonical Alibaba Cloud RPC `HMAC-SHA1` query string and Base64 signature.
///
/// 1. Sorts `(key, value)` pairs strictly in byte-lexicographical order of `key`.
/// 2. Percent-encodes each key and value using RFC 3986 (`alidns_percent_encode`) and joins with `&`.
/// 3. Builds `StringToSign = "GET&%2F&" + alidns_percent_encode(CanonicalizedQueryString)`.
/// 4. Computes `Base64(HMAC_SHA1(access_key_secret + "&", StringToSign))`.
/// 5. Returns `(signature_base64, full_signed_query_string)`.
pub fn sign_alidns_rpc_get(
    params: &[(&str, &str)],
    access_key_secret: &str,
) -> Result<(String, String)> {
    let mut sorted: Vec<(&str, &str)> = params.to_vec();
    sorted.sort_by(|(ka, va), (kb, vb)| ka.as_bytes().cmp(kb.as_bytes()).then_with(|| va.as_bytes().cmp(vb.as_bytes())));

    let mut canonical = String::with_capacity(256);
    for (idx, (k, v)) in sorted.iter().enumerate() {
        if idx > 0 {
            canonical.push('&');
        }
        canonical.push_str(&alidns_percent_encode(k));
        canonical.push('=');
        canonical.push_str(&alidns_percent_encode(v));
    }

    let string_to_sign = format!("GET&%2F&{}", alidns_percent_encode(&canonical));
    let hmac_key = format!("{access_key_secret}&");
    let mut mac = HmacSha1::new_from_slice(hmac_key.as_bytes())
        .map_err(|_| anyhow::anyhow!("invalid AliDNS HMAC-SHA1 key length"))?;
    mac.update(string_to_sign.as_bytes());
    let sig_bytes = mac.finalize().into_bytes();
    let signature = BASE64_STANDARD.encode(sig_bytes);

    let full_query = format!("{canonical}&Signature={}", alidns_percent_encode(&signature));
    Ok((signature, full_query))
}

fn format_utc_iso8601(ts_unix: i64) -> Result<String> {
    let dt = OffsetDateTime::from_unix_timestamp(ts_unix)
        .context("invalid unix timestamp for AliDNS")?;
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    ))
}

impl AliDnsProvider {
    pub fn new(access_key_id: impl Into<String>, access_key_secret: impl Into<String>) -> Self {
        Self {
            client: default_client().clone(),
            endpoint: DEFAULT_ALIDNS_ENDPOINT.to_owned(),
            access_key_id: access_key_id.into(),
            access_key_secret: access_key_secret.into(),
        }
    }

    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        let mut ep = endpoint.into();
        if !ep.ends_with('/') {
            ep.push('/');
        }
        self.endpoint = ep;
        self
    }

    /// Resolves AliDNS credentials matching `..` ():
    /// - AccessKeyId: `ALICLOUD_ACCESS_KEY` -> `Ali_Key`
    /// - AccessKeySecret: `ALICLOUD_SECRET_KEY` -> `Ali_Secret`
    pub fn from_env(dns_env: &HashMap<String, String>) -> Result<Self> {
        let key_id = require_dns_credential(
            "alidns",
            dns_env,
            &["ALICLOUD_ACCESS_KEY", "Ali_Key"],
        )?;
        let secret = require_dns_credential(
            "alidns",
            dns_env,
            &["ALICLOUD_SECRET_KEY", "Ali_Secret"],
        )?;
        Ok(Self::new(key_id, secret))
    }

    async fn call_rpc(&self, business_params: &[(&str, &str)]) -> Result<bytes::Bytes> {
        let now_secs = soga_common::ntp::now_secs() as i64;
        let timestamp = format_utc_iso8601(now_secs)?;
        let nonce: u128 = rand::thread_rng().r#gen();
        let nonce_str = nonce.to_string();

        let mut all_params = Vec::with_capacity(business_params.len() + 6);
        all_params.push(("AccessKeyId", self.access_key_id.as_str()));
        all_params.push(("Format", "JSON"));
        all_params.push(("SignatureMethod", "HMAC-SHA1"));
        all_params.push(("SignatureNonce", nonce_str.as_str()));
        all_params.push(("SignatureVersion", "1.0"));
        all_params.push(("Timestamp", timestamp.as_str()));
        all_params.push(("Version", ALIDNS_VERSION));
        all_params.extend_from_slice(business_params);

        let (_, signed_query) = sign_alidns_rpc_get(&all_params, &self.access_key_secret)?;
        let url = format!("{}?{}", self.endpoint, signed_query);
        let resp = send_checked(self.client.get(&url)).await?;
        Ok(resp.bytes().await?)
    }
}

impl DnsProvider for AliDnsProvider {
    fn name(&self) -> &'static str {
        "alidns"
    }

    fn create_txt<'a>(
        &'a self,
        fqdn: &'a str,
        value: &'a str,
    ) -> DnsBoxFuture<'a, Result<DnsRecordHandle>> {
        Box::pin(async move {
            let clean_fqdn = fqdn.trim().trim_end_matches('.');
            let (root_domain, sub_domain) = split_root_and_sub(clean_fqdn)?;
            self.create_txt_in_zone(clean_fqdn, &root_domain, &sub_domain, value)
                .await
        })
    }

    fn create_txt_in_zone<'a>(
        &'a self,
        fqdn: &'a str,
        zone: &'a str,
        sub_domain: &'a str,
        value: &'a str,
    ) -> DnsBoxFuture<'a, Result<DnsRecordHandle>> {
        Box::pin(async move {
            let clean_fqdn = fqdn.trim().trim_end_matches('.');
            let root_domain = zone.trim().trim_end_matches('.');
            let sub = sub_domain.trim();

            let body = self
                .call_rpc(&[
                    ("Action", "AddDomainRecord"),
                    ("DomainName", root_domain),
                    ("RR", sub),
                    ("Type", "TXT"),
                    ("Value", value),
                    ("TTL", "600"),
                ])
                .await?;

            let parsed: AliAddRecordResp = serde_json::from_slice(&body)
                .context("failed to parse AliDNS AddDomainRecord JSON")?;
            if let Some(code) = parsed.code {
                bail!(
                    "AliDNS AddDomainRecord error {}: {}",
                    code,
                    parsed.message.unwrap_or_default()
                );
            }
            let record_id = parsed
                .record_id
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("AliDNS AddDomainRecord missing RecordId"))?;

            Ok(
                DnsRecordHandle::new(clean_fqdn, root_domain, sub, value)
                    .with_record_id(record_id),
            )
        })
    }

    fn delete_txt<'a>(&'a self, handle: &'a DnsRecordHandle) -> DnsBoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let Some(ref record_id) = handle.record_id else {
                bail!("AliDNS delete_txt missing RecordId for '{}'", handle.fqdn);
            };
            let body = self
                .call_rpc(&[("Action", "DeleteDomainRecord"), ("RecordId", record_id)])
                .await?;
            let parsed: AliAddRecordResp = serde_json::from_slice(&body)
                .context("failed to parse AliDNS DeleteDomainRecord JSON")?;
            if let Some(code) = parsed.code {
                bail!(
                    "AliDNS DeleteDomainRecord error {}: {}",
                    code,
                    parsed.message.unwrap_or_default()
                );
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_alidns_rfc3986_percent_encoding_and_official_hmac_sha1_vector() {
        // Verify RFC 3986 edge cases: space -> %20, * -> %2A, ~ -> ~
        assert_eq!(alidns_percent_encode("a b*c~d/e"), "a%20b%2Ac~d%2Fe");

        // Official Alibaba Cloud Aliyun DNS RPC documentation test vector:
        // AccessKeyId = "testid", AccessKeySecret = "testsecret" -> HMAC key = "testsecret&"
        let params = [
            ("Version", "2015-01-09"),
            ("AccessKeyId", "testid"),
            ("Action", "DescribeDomainRecords"),
            ("SignatureMethod", "HMAC-SHA1"),
            ("Timestamp", "2016-03-24T16:41:54Z"),
            ("SignatureVersion", "1.0"),
            ("SignatureNonce", "f59ed6a9-83fc-473b-9cc6-99c95df3856e"),
            ("DomainName", "example.com"),
            ("Format", "XML"),
        ];
        let (sig, signed_query) = sign_alidns_rpc_get(&params, "testsecret").unwrap();
        assert_eq!(sig, "uRpHwaSEt3J+6KQD//svCh/x+pI=");
        assert!(signed_query.starts_with("AccessKeyId=testid&Action=DescribeDomainRecords&DomainName=example.com&Format=XML&SignatureMethod=HMAC-SHA1&SignatureNonce=f59ed6a9-83fc-473b-9cc6-99c95df3856e&SignatureVersion=1.0&Timestamp=2016-03-24T16%3A41%3A54Z&Version=2015-01-09&Signature="));
    }
}
