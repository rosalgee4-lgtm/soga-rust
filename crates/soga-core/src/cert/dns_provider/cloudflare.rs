use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use http::{HeaderMap, HeaderValue, header};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use soga_common::http::{default_client, send_checked};

use super::api::{
    DnsBoxFuture, DnsProvider, DnsRecordHandle, candidate_zones, lookup_dns_credential,
    split_fqdn_with_zone, split_root_and_sub,
};

const DEFAULT_CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";

/// Cloudflare authentication mode:
/// - Scoped API Token (`Authorization: Bearer <token>`)
/// - Global API Key (`X-Auth-Email` + `X-Auth-Key`)
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloudflareAuth {
    ApiToken(String),
    GlobalKey { email: String, api_key: String },
}

#[derive(Clone, Debug)]
pub struct CloudflareProvider {
    client: Client,
    base_url: String,
    auth: CloudflareAuth,
    zone_api_token: Option<String>,
    zone_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CfEnvelope<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<CfApiError>,
    result: Option<T>,
}

#[derive(Debug, Deserialize)]
struct CfApiError {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct CfZoneItem {
    id: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct CfRecordItem {
    id: String,
}

#[derive(Debug, Serialize)]
struct CfCreateTxtBody<'a> {
    r#type: &'static str,
    name: &'a str,
    content: &'a str,
    ttl: u32,
}

impl CloudflareProvider {
    pub fn new(auth: CloudflareAuth) -> Self {
        Self {
            client: default_client().clone(),
            base_url: DEFAULT_CF_API_BASE.to_owned(),
            auth,
            zone_api_token: None,
            zone_id: None,
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_owned();
        self
    }

    pub fn zone_api_token(&self) -> Option<&str> {
        self.zone_api_token.as_deref()
    }

    pub fn zone_id(&self) -> Option<&str> {
        self.zone_id.as_deref()
    }

    /// Resolves Cloudflare credentials strictly matching `..` & `..`:
    /// - DNS API Token (checked first): `CLOUDFLARE_DNS_API_TOKEN` -> `CF_DNS_API_TOKEN` -> `CF_Token`
    /// - Fallback Global Key: (`CLOUDFLARE_API_KEY` -> `CF_API_KEY` -> `CF_Key`) + (`CLOUDFLARE_EMAIL` -> `CF_API_EMAIL` -> `CF_Email`)
    /// - Optional Zone Read Token: `CLOUDFLARE_ZONE_API_TOKEN` -> `CF_ZONE_API_TOKEN`
    /// - Optional Explicit Zone ID: `CF_Zone_ID`
    pub fn from_env(dns_env: &HashMap<String, String>) -> Result<Self> {
        let global_key = lookup_dns_credential(
            dns_env,
            &["CLOUDFLARE_API_KEY", "CF_API_KEY", "CF_Key"],
        );
        let email = lookup_dns_credential(
            dns_env,
            &["CLOUDFLARE_EMAIL", "CF_API_EMAIL", "CF_Email"],
        );
        let dns_token = lookup_dns_credential(
            dns_env,
            &["CLOUDFLARE_DNS_API_TOKEN", "CF_DNS_API_TOKEN", "CF_Token"],
        );

        let auth = if let Some(token) = dns_token {
            CloudflareAuth::ApiToken(token)
        } else if let (Some(email), Some(api_key)) = (email, global_key) {
            CloudflareAuth::GlobalKey { email, api_key }
        } else {
            bail!(
                "dns_provider cloudflare needs credential CLOUDFLARE_DNS_API_TOKEN or CF_DNS_API_TOKEN or CF_Token"
            );
        };

        let zone_api_token = lookup_dns_credential(
            dns_env,
            &["CLOUDFLARE_ZONE_API_TOKEN", "CF_ZONE_API_TOKEN"],
        );
        let zone_id = lookup_dns_credential(dns_env, &["CF_Zone_ID"]);

        Ok(Self {
            client: default_client().clone(),
            base_url: DEFAULT_CF_API_BASE.to_owned(),
            auth,
            zone_api_token,
            zone_id,
        })
    }

    pub fn auth(&self) -> &CloudflareAuth {
        &self.auth
    }

    fn zone_lookup_headers(&self) -> Result<HeaderMap> {
        if let Some(ref ztok) = self.zone_api_token {
            let mut headers = HeaderMap::new();
            let val = HeaderValue::from_str(&format!("Bearer {ztok}"))
                .context("invalid Cloudflare zone API token header")?;
            headers.insert(header::AUTHORIZATION, val);
            return Ok(headers);
        }
        self.auth_headers()
    }

    pub fn auth_headers(&self) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        match &self.auth {
            CloudflareAuth::ApiToken(token) => {
                let val = HeaderValue::from_str(&format!("Bearer {token}"))
                    .context("invalid Cloudflare API token header")?;
                headers.insert(header::AUTHORIZATION, val);
            }
            CloudflareAuth::GlobalKey { email, api_key } => {
                headers.insert(
                    "X-Auth-Email",
                    HeaderValue::from_str(email).context("invalid Cloudflare X-Auth-Email")?,
                );
                headers.insert(
                    "X-Auth-Key",
                    HeaderValue::from_str(api_key).context("invalid Cloudflare X-Auth-Key")?,
                );
            }
        }
        Ok(headers)
    }

    fn format_cf_errors(errors: &[CfApiError]) -> String {
        if errors.is_empty() {
            "unknown Cloudflare API error".to_owned()
        } else {
            errors
                .iter()
                .map(|e| format!("[{}] {}", e.code, e.message))
                .collect::<Vec<_>>()
                .join("; ")
        }
    }

    async fn query_zone_by_name(&self, zone_candidate: &str) -> Result<Option<(String, String)>> {
        let headers = self.zone_lookup_headers()?;
        let mut url = url::Url::parse(&format!("{}/zones", self.base_url))?;
        url.query_pairs_mut()
            .append_pair("name", zone_candidate)
            .append_pair("status", "active");

        let req = self.client.get(url).headers(headers);
        let resp = send_checked(req).await?;
        let body = resp.bytes().await?;
        let parsed: CfEnvelope<Vec<CfZoneItem>> =
            serde_json::from_slice(&body).context("failed to decode Cloudflare zones JSON")?;

        if !parsed.success {
            bail!(
                "Cloudflare zone lookup for '{}' failed: {}",
                zone_candidate,
                Self::format_cf_errors(&parsed.errors)
            );
        }
        Ok(parsed
            .result
            .and_then(|zones| zones.into_iter().next())
            .map(|first| (first.id, first.name)))
    }

    /// Discovers the authoritative Cloudflare Zone ID via longest-suffix matching,
    /// honoring `CF_Zone_ID` (skipping lookup) and `CLOUDFLARE_ZONE_API_TOKEN`/`CF_ZONE_API_TOKEN`.
    pub async fn find_zone(&self, fqdn: &str) -> Result<(String, String)> {
        if let Some(ref explicit_id) = self.zone_id {
            let (root_domain, _) = split_root_and_sub(fqdn)?;
            return Ok((explicit_id.clone(), root_domain));
        }
        let candidates = candidate_zones(fqdn)?;

        for zone_candidate in candidates {
            if let Some(found) = self.query_zone_by_name(&zone_candidate).await? {
                return Ok(found);
            }
        }

        bail!("Cloudflare zone not found for FQDN '{fqdn}'")
    }

    async fn create_txt_record(
        &self,
        clean_fqdn: &str,
        zone_id: String,
        zone_name: String,
        sub_domain: String,
        value: &str,
    ) -> Result<DnsRecordHandle> {
        let url = format!("{}/zones/{zone_id}/dns_records", self.base_url);
        let payload = CfCreateTxtBody {
            r#type: "TXT",
            name: clean_fqdn,
            content: value,
            ttl: 120,
        };
        let req = self
            .client
            .post(&url)
            .headers(self.auth_headers()?)
            .json(&payload);
        let resp = send_checked(req).await?;
        let body = resp.bytes().await?;
        let parsed: CfEnvelope<CfRecordItem> = serde_json::from_slice(&body)
            .context("failed to decode Cloudflare create TXT response")?;

        if !parsed.success {
            bail!(
                "Cloudflare create TXT for '{}' failed: {}",
                clean_fqdn,
                Self::format_cf_errors(&parsed.errors)
            );
        }
        let rec = parsed
            .result
            .ok_or_else(|| anyhow::anyhow!("Cloudflare create TXT returned empty result"))?;

        Ok(
            DnsRecordHandle::new(clean_fqdn, zone_name, sub_domain, value)
                .with_zone_id(zone_id)
                .with_record_id(rec.id),
        )
    }
}

impl DnsProvider for CloudflareProvider {
    fn name(&self) -> &'static str {
        "cloudflare"
    }

    fn create_txt<'a>(
        &'a self,
        fqdn: &'a str,
        value: &'a str,
    ) -> DnsBoxFuture<'a, Result<DnsRecordHandle>> {
        Box::pin(async move {
            let clean_fqdn = fqdn.trim().trim_end_matches('.');
            let (zone_id, zone_name) = self.find_zone(clean_fqdn).await?;
            let sub_domain = split_fqdn_with_zone(clean_fqdn, &zone_name)
                .map(|(_, sub)| sub)
                .or_else(|_| split_root_and_sub(clean_fqdn).map(|(_, sub)| sub))
                .unwrap_or_else(|_| "@".to_owned());

            self.create_txt_record(clean_fqdn, zone_id, zone_name, sub_domain, value)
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
            let clean_zone = zone.trim().trim_end_matches('.');
            let (zone_id, zone_name, effective_sub) = if let Some(ref explicit_id) = self.zone_id {
                (
                    explicit_id.clone(),
                    clean_zone.to_owned(),
                    sub_domain.trim().to_owned(),
                )
            } else if let Some((id, name)) = self.query_zone_by_name(clean_zone).await? {
                let sub = split_fqdn_with_zone(clean_fqdn, &name)
                    .map(|(_, s)| s)
                    .unwrap_or_else(|_| sub_domain.trim().to_owned());
                (id, name, sub)
            } else {
                let (id, name) = self.find_zone(clean_fqdn).await?;
                let sub = split_fqdn_with_zone(clean_fqdn, &name)
                    .map(|(_, s)| s)
                    .unwrap_or_else(|_| sub_domain.trim().to_owned());
                (id, name, sub)
            };

            self.create_txt_record(clean_fqdn, zone_id, zone_name, effective_sub, value)
                .await
        })
    }

    fn delete_txt<'a>(&'a self, handle: &'a DnsRecordHandle) -> DnsBoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let zone_id = match &handle.zone_id {
                Some(z) => z.clone(),
                None => self.find_zone(&handle.fqdn).await?.0,
            };
            let Some(ref rec_id) = handle.record_id else {
                bail!("Cloudflare delete_txt missing record_id for '{}'", handle.fqdn);
            };
            let url = format!("{}/zones/{zone_id}/dns_records/{rec_id}", self.base_url);
            let req = self.client.delete(&url).headers(self.auth_headers()?);
            let resp = send_checked(req).await?;
            let body = resp.bytes().await?;
            let parsed: CfEnvelope<serde_json::Value> = serde_json::from_slice(&body)
                .context("failed to decode Cloudflare delete TXT response")?;
            if !parsed.success {
                bail!(
                    "Cloudflare delete TXT '{}' failed: {}",
                    rec_id,
                    Self::format_cf_errors(&parsed.errors)
                );
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn read_full_http_req(sock: &mut TcpStream) -> String {
        let mut buf = Vec::with_capacity(2048);
        let mut tmp = [0u8; 1024];
        let mut expected = None;
        loop {
            let n = sock.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if expected.is_none()
                && let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let clen = String::from_utf8_lossy(&buf[..p])
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                expected = Some(p + 4 + clen);
            }
            if let Some(exp) = expected
                && buf.len() >= exp
            {
                break;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn test_cloudflare_longest_suffix_zone_create_and_delete() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1. Subzone query ?name=sub.example.com -> empty result
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let req = read_full_http_req(&mut sock).await;
                assert!(req.contains("/client/v4/zones?name=sub.example.com"));
                assert!(req.to_ascii_lowercase().contains("authorization: bearer cf_tok_999"));
                let body = r#"{"success":true,"errors":[],"result":[]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            // 2. Root zone query ?name=example.com -> returns zone_id
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let req = read_full_http_req(&mut sock).await;
                assert!(req.contains("/client/v4/zones?name=example.com"));
                let body = r#"{"success":true,"errors":[],"result":[{"id":"zone_abc","name":"example.com"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            // 3. POST /zones/zone_abc/dns_records
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let req = read_full_http_req(&mut sock).await;
                assert!(req.contains("/client/v4/zones/zone_abc/dns_records "));
                assert!(req.contains(r#""type":"TXT""#));
                assert!(req.contains(r#""name":"_acme-challenge.sub.example.com""#));
                assert!(req.contains(r#""content":"challenge-val-1""#));
                let body = r#"{"success":true,"errors":[],"result":{"id":"rec_777"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            // 4. DELETE /zones/zone_abc/dns_records/rec_777
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let req = read_full_http_req(&mut sock).await;
                assert!(req.contains("/client/v4/zones/zone_abc/dns_records/rec_777 "));
                let body = r#"{"success":true,"errors":[],"result":{"id":"rec_777"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let mut env = HashMap::new();
        env.insert("CF_Token".to_owned(), "cf_tok_999".to_owned());
        let provider = CloudflareProvider::from_env(&env)
            .unwrap()
            .with_base_url(format!("http://{addr}/client/v4"));

        let handle = provider
            .create_txt("_acme-challenge.sub.example.com", "challenge-val-1")
            .await
            .unwrap();
        assert_eq!(handle.zone_id.as_deref(), Some("zone_abc"));
        assert_eq!(handle.record_id.as_deref(), Some("rec_777"));
        assert_eq!(handle.root_domain, "example.com");
        assert_eq!(handle.sub_domain, "_acme-challenge.sub");

        provider.delete_txt(&handle).await.unwrap();
        server.await.unwrap();
    }
}
