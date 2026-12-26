use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use reqwest::Client;
use serde::Deserialize;
use soga_common::http::{default_client, send_checked};

use super::api::{
    DnsBoxFuture, DnsProvider, DnsRecordHandle, lookup_dns_credential, split_root_and_sub,
};

const DEFAULT_DNSPOD_API_BASE: &str = "https://dnsapi.cn";

#[derive(Clone, Debug)]
pub struct DnsPodProvider {
    client: Client,
    base_url: String,
    login_token: String,
}

#[derive(Debug, Deserialize)]
struct DnsPodStatus {
    code: String,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Deserialize)]
struct DnsPodRecordObj {
    id: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct DnsPodEnvelope {
    status: DnsPodStatus,
    record: Option<DnsPodRecordObj>,
}

impl DnsPodProvider {
    pub fn new(login_token: impl Into<String>) -> Self {
        Self {
            client: default_client().clone(),
            base_url: DEFAULT_DNSPOD_API_BASE.to_owned(),
            login_token: login_token.into(),
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_owned();
        self
    }

    /// Resolves DNSPod legacy API credentials matching `..` (`..`):
    /// 1. `DP_Id` + `DP_Key` concatenated as `"{DP_Id},{DP_Key}"`
    /// 2. Fallback: `DNSPOD_API_KEY` formatted as `"ID,Token"`
    pub fn from_env(dns_env: &HashMap<String, String>) -> Result<Self> {
        let dp_id = lookup_dns_credential(dns_env, &["DP_Id"]);
        let dp_key = lookup_dns_credential(dns_env, &["DP_Key"]);
        if let (Some(id), Some(key)) = (dp_id, dp_key) {
            return Ok(Self::new(format!("{id},{key}")));
        }

        if let Some(combined) = lookup_dns_credential(dns_env, &["DNSPOD_API_KEY"]) {
            if !combined.contains(',') {
                bail!("invalid DNSPOD_API_KEY format: expected '<ID>,<Token>'");
            }
            return Ok(Self::new(combined));
        }

        bail!("dns_provider dnspod needs credential DP_Id and DP_Key or DNSPOD_API_KEY")
    }

    pub fn login_token(&self) -> &str {
        &self.login_token
    }
}

impl DnsProvider for DnsPodProvider {
    fn name(&self) -> &'static str {
        "dnspod"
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
            let url = format!("{}/Record.Create", self.base_url);

            let form_body = form_urlencoded::Serializer::new(String::new())
                .append_pair("login_token", &self.login_token)
                .append_pair("format", "json")
                .append_pair("domain", root_domain)
                .append_pair("sub_domain", sub)
                .append_pair("record_type", "TXT")
                .append_pair("record_line", "默认")
                .append_pair("value", value)
                .append_pair("ttl", "600")
                .finish();

            let req = self
                .client
                .post(&url)
                .header(
                    http::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .body(form_body);
            let resp = send_checked(req).await?;
            let bytes = resp.bytes().await?;
            let parsed: DnsPodEnvelope = serde_json::from_slice(&bytes)
                .context("failed to decode DNSPod Record.Create JSON")?;

            if parsed.status.code != "1" {
                bail!(
                    "DNSPod Record.Create failed (code {}): {}",
                    parsed.status.code,
                    parsed.status.message
                );
            }

            let record_id = match parsed.record.map(|r| r.id) {
                Some(serde_json::Value::String(s)) if !s.is_empty() => s,
                Some(serde_json::Value::Number(n)) => n.to_string(),
                _ => bail!("DNSPod Record.Create response missing record.id"),
            };

            Ok(
                DnsRecordHandle::new(clean_fqdn, root_domain, sub, value)
                    .with_record_id(record_id),
            )
        })
    }

    fn delete_txt<'a>(&'a self, handle: &'a DnsRecordHandle) -> DnsBoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let Some(ref record_id) = handle.record_id else {
                bail!("DNSPod delete_txt missing record_id for '{}'", handle.fqdn);
            };
            let url = format!("{}/Record.Remove", self.base_url);
            let form_body = form_urlencoded::Serializer::new(String::new())
                .append_pair("login_token", &self.login_token)
                .append_pair("format", "json")
                .append_pair("domain", &handle.root_domain)
                .append_pair("record_id", record_id)
                .finish();

            let req = self
                .client
                .post(&url)
                .header(
                    http::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .body(form_body);
            let resp = send_checked(req).await?;
            let bytes = resp.bytes().await?;
            let parsed: DnsPodEnvelope = serde_json::from_slice(&bytes)
                .context("failed to decode DNSPod Record.Remove JSON")?;

            if parsed.status.code != "1" {
                bail!(
                    "DNSPod Record.Remove failed (code {}): {}",
                    parsed.status.code,
                    parsed.status.message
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
    async fn test_dnspod_dp_id_dp_key_create_and_remove() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1. Record.Create
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let req = read_full_http_req(&mut sock).await;
                assert!(req.contains("/Record.Create "));
                assert!(req.contains("login_token=10086%2Csecret_tok"));
                assert!(req.contains("record_type=TXT"));
                // URL-encoded UTF-8 for "默认"
                assert!(req.contains("record_line=%E9%BB%98%E8%AE%A4"));
                let body = r#"{"status":{"code":"1","message":"Action completed successful"},"record":{"id":"987654"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            // 2. Record.Remove
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let req = read_full_http_req(&mut sock).await;
                assert!(req.contains("/Record.Remove "));
                assert!(req.contains("record_id=987654"));
                let body = r#"{"status":{"code":"1","message":"ok"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let mut env = HashMap::new();
        env.insert("DP_Id".to_owned(), "10086".to_owned());
        env.insert("DP_Key".to_owned(), "secret_tok".to_owned());
        let provider = DnsPodProvider::from_env(&env)
            .unwrap()
            .with_base_url(format!("http://{addr}"));
        assert_eq!(provider.login_token(), "10086,secret_tok");

        let handle = provider
            .create_txt("_acme-challenge.node1.example.cn", "txt-val-dp")
            .await
            .unwrap();
        assert_eq!(handle.record_id.as_deref(), Some("987654"));
        provider.delete_txt(&handle).await.unwrap();
        server.await.unwrap();
    }
}
