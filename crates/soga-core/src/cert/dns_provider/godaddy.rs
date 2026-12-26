use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use dashmap::DashMap;
use http::{HeaderMap, HeaderValue, header};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use soga_common::http::{default_client, send_checked};
use tokio::sync::Mutex;

use super::api::{
    DnsBoxFuture, DnsProvider, DnsRecordHandle, require_dns_credential, split_root_and_sub,
};

const DEFAULT_GODADDY_BASE: &str = "https://api.godaddy.com";

#[derive(Clone, Debug)]
pub struct GoDaddyProvider {
    client: Client,
    base_url: String,
    api_key: String,
    api_secret: String,
    domain_locks: Arc<DashMap<String, Arc<Mutex<()>>>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoDaddyTxtRecord {
    pub data: String,
    #[serde(default = "default_godaddy_ttl")]
    pub ttl: u32,
}

fn default_godaddy_ttl() -> u32 {
    600
}

impl GoDaddyProvider {
    pub fn new(api_key: impl Into<String>, api_secret: impl Into<String>) -> Self {
        Self {
            client: default_client().clone(),
            base_url: DEFAULT_GODADDY_BASE.to_owned(),
            api_key: api_key.into(),
            api_secret: api_secret.into(),
            domain_locks: Arc::new(DashMap::new()),
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_owned();
        self
    }

    /// Resolves GoDaddy credentials:
    /// - Key: `GODADDY_API_KEY` -> `GD_Key`
    /// - Secret: `GODADDY_API_SECRET` -> `GD_Secret`
    pub fn from_env(dns_env: &HashMap<String, String>) -> Result<Self> {
        let key =
            require_dns_credential("godaddy", dns_env, &["GODADDY_API_KEY", "GD_Key"])?;
        let secret =
            require_dns_credential("godaddy", dns_env, &["GODADDY_API_SECRET", "GD_Secret"])?;
        Ok(Self::new(key, secret))
    }

    pub fn auth_headers(&self) -> Result<HeaderMap> {
        let mut headers = HeaderMap::with_capacity(1);
        let auth_val = format!("sso-key {}:{}", self.api_key, self.api_secret);
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&auth_val).context("invalid GoDaddy Authorization header")?,
        );
        Ok(headers)
    }

    fn lock_for(&self, key: &str) -> Arc<Mutex<()>> {
        self.domain_locks
            .entry(key.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .value()
            .clone()
    }

    async fn fetch_existing_txt(&self, root: &str, sub: &str) -> Result<Vec<GoDaddyTxtRecord>> {
        let url = format!("{}/v1/domains/{root}/records/TXT/{sub}", self.base_url);
        let resp = self
            .client
            .get(&url)
            .headers(self.auth_headers()?)
            .send()
            .await?;
        if resp.status().as_u16() == 404 {
            return Ok(Vec::new());
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("GoDaddy GET TXT {root}/{sub} failed ({status}): {body}");
        }
        let bytes = resp.bytes().await?;
        let list: Vec<GoDaddyTxtRecord> =
            serde_json::from_slice(&bytes).context("failed to decode GoDaddy TXT records JSON")?;
        Ok(list)
    }

    async fn put_txt_records(
        &self,
        root: &str,
        sub: &str,
        records: &[GoDaddyTxtRecord],
    ) -> Result<()> {
        let url = format!("{}/v1/domains/{root}/records/TXT/{sub}", self.base_url);
        let req = self
            .client
            .put(&url)
            .headers(self.auth_headers()?)
            .json(records);
        let _ = send_checked(req).await?;
        Ok(())
    }

    async fn delete_all_sub_txt(&self, root: &str, sub: &str) -> Result<()> {
        let url = format!("{}/v1/domains/{root}/records/TXT/{sub}", self.base_url);
        let resp = self
            .client
            .delete(&url)
            .headers(self.auth_headers()?)
            .send()
            .await?;
        let code = resp.status().as_u16();
        if (200..300).contains(&code) || code == 404 {
            return Ok(());
        }
        let body = resp.text().await.unwrap_or_default();
        anyhow::bail!("GoDaddy DELETE TXT {root}/{sub} failed ({code}): {body}");
    }
}

impl DnsProvider for GoDaddyProvider {
    fn name(&self) -> &'static str {
        "godaddy"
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
            let mutex = self.lock_for(clean_fqdn);
            let _guard = mutex.lock().await;

            // Read-Modify-Write so apex + wildcard orders sharing `_acme-challenge`
            // never clobber each other's TXT records when GoDaddy `PUT` replaces the slice.
            let mut records = self.fetch_existing_txt(root_domain, sub).await?;
            records.retain(|r| !r.data.is_empty());
            if !records.iter().any(|r| r.data == value) {
                records.push(GoDaddyTxtRecord {
                    data: value.to_owned(),
                    ttl: 600,
                });
            }
            self.put_txt_records(root_domain, sub, &records).await?;

            Ok(DnsRecordHandle::new(clean_fqdn, root_domain, sub, value))
        })
    }

    fn delete_txt<'a>(&'a self, handle: &'a DnsRecordHandle) -> DnsBoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mutex = self.lock_for(&handle.fqdn);
            let _guard = mutex.lock().await;

            let mut records = self
                .fetch_existing_txt(&handle.root_domain, &handle.sub_domain)
                .await?;
            records.retain(|r| !r.data.is_empty() && r.data != handle.value);

            if records.is_empty() {
                self.delete_all_sub_txt(&handle.root_domain, &handle.sub_domain)
                    .await?;
            } else {
                self.put_txt_records(&handle.root_domain, &handle.sub_domain, &records)
                    .await?;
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
    async fn test_godaddy_sso_key_read_modify_write_and_delete() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1. GET existing TXT -> returns one existing wildcard challenge TXT
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let req = read_full_http_req(&mut sock).await;
                assert!(req.contains("/v1/domains/example.com/records/TXT/_acme-challenge "));
                assert!(req.to_ascii_lowercase().contains("authorization: sso-key gk_1:gs_2"));
                let body = r#"[{"data":"existing_txt_1","ttl":600}]"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            // 2. PUT merged array with both existing_txt_1 and new_txt_2
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let req = read_full_http_req(&mut sock).await;
                assert!(req.contains("/v1/domains/example.com/records/TXT/_acme-challenge "));
                assert!(req.contains("existing_txt_1") && req.contains("new_txt_2"));
                sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            }
            // 3. On delete_txt of new_txt_2: GET returns only new_txt_2 -> triggers DELETE!
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let _ = read_full_http_req(&mut sock).await;
                let body = r#"[{"data":"new_txt_2","ttl":600}]"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            // 4. DELETE /v1/domains/example.com/records/TXT/_acme-challenge
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let req = read_full_http_req(&mut sock).await;
                assert!(req.contains("/v1/domains/example.com/records/TXT/_acme-challenge "));
                sock.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            }
        });

        let mut env = HashMap::new();
        env.insert("GD_Key".to_owned(), "gk_1".to_owned());
        env.insert("GD_Secret".to_owned(), "gs_2".to_owned());
        let provider = GoDaddyProvider::from_env(&env)
            .unwrap()
            .with_base_url(format!("http://{addr}"));

        let handle = provider
            .create_txt("_acme-challenge.example.com", "new_txt_2")
            .await
            .unwrap();
        provider.delete_txt(&handle).await.unwrap();
        server.await.unwrap();
    }
}
