use std::collections::HashMap;

use anyhow::{Context, Result, bail};
use reqwest::Client;
use roxmltree::Document;
use soga_common::http::{default_client, send_checked};

use super::api::{
    DnsBoxFuture, DnsProvider, DnsRecordHandle, require_dns_credential, split_root_and_sub,
};

const DEFAULT_NAMESILO_API_BASE: &str = "https://www.namesilo.com/api";

#[derive(Clone, Debug)]
pub struct NameSiloProvider {
    client: Client,
    base_url: String,
    api_key: String,
}

/// Parses NameSilo `<namesilo><reply><code>300</code>...` XML via `roxmltree`,
/// verifying `code == "300"` and optionally extracting `<record_id>`.
pub fn parse_namesilo_reply_xml(xml: &str, expect_record_id: bool) -> Result<Option<String>> {
    let doc = Document::parse(xml).context("failed to parse NameSilo XML response")?;
    let reply = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "reply")
        .ok_or_else(|| anyhow::anyhow!("NameSilo XML missing <reply> element"))?;

    let code = reply
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "code")
        .and_then(|n| n.text())
        .map(str::trim)
        .unwrap_or("");

    let detail = reply
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "detail")
        .and_then(|n| n.text())
        .map(str::trim)
        .unwrap_or("");

    if code != "300" {
        bail!("NameSilo API failed (code={code}): {detail}");
    }

    let record_id = reply
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "record_id")
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if expect_record_id && record_id.is_none() {
        bail!("NameSilo dnsAddRecord returned code=300 without <record_id>");
    }

    Ok(record_id)
}

impl NameSiloProvider {
    pub fn new(api_key: impl Into<String>) -> Self {
        Self {
            client: default_client().clone(),
            base_url: DEFAULT_NAMESILO_API_BASE.to_owned(),
            api_key: api_key.into(),
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_owned();
        self
    }

    /// Resolves NameSilo credentials: `NAMESILO_API_KEY` -> `Namesilo_Key`.
    pub fn from_env(dns_env: &HashMap<String, String>) -> Result<Self> {
        let key = require_dns_credential(
            "namesilo",
            dns_env,
            &["NAMESILO_API_KEY", "Namesilo_Key"],
        )?;
        Ok(Self::new(key))
    }
}

impl DnsProvider for NameSiloProvider {
    fn name(&self) -> &'static str {
        "namesilo"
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
            let rrhost = if sub == "@" { "" } else { sub };

            let mut url = url::Url::parse(&format!("{}/dnsAddRecord", self.base_url))?;
            url.query_pairs_mut()
                .append_pair("version", "1")
                .append_pair("type", "xml")
                .append_pair("key", &self.api_key)
                .append_pair("domain", root_domain)
                .append_pair("rrtype", "TXT")
                .append_pair("rrhost", rrhost)
                .append_pair("rrvalue", value)
                .append_pair("rrttl", "3600");

            let resp = send_checked(self.client.get(url)).await?;
            let xml = resp.text().await?;
            let record_id = parse_namesilo_reply_xml(&xml, true)?
                .expect("expect_record_id=true guarantees Some");

            Ok(
                DnsRecordHandle::new(clean_fqdn, root_domain, sub, value)
                    .with_record_id(record_id),
            )
        })
    }

    fn delete_txt<'a>(&'a self, handle: &'a DnsRecordHandle) -> DnsBoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let Some(ref rrid) = handle.record_id else {
                bail!("NameSilo delete_txt missing record_id for '{}'", handle.fqdn);
            };

            let mut url = url::Url::parse(&format!("{}/dnsDeleteRecord", self.base_url))?;
            url.query_pairs_mut()
                .append_pair("version", "1")
                .append_pair("type", "xml")
                .append_pair("key", &self.api_key)
                .append_pair("domain", &handle.root_domain)
                .append_pair("rrid", rrid);

            let resp = send_checked(self.client.get(url)).await?;
            let xml = resp.text().await?;
            let _ = parse_namesilo_reply_xml(&xml, false)?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_namesilo_xml_code_300_and_error_handling() {
        let ok_xml = r#"<namesilo><request><operation>dnsAddRecord</operation></request><reply><code>300</code><detail>success</detail><record_id>1a2b3c4d5e</record_id></reply></namesilo>"#;
        assert_eq!(
            parse_namesilo_reply_xml(ok_xml, true).unwrap().as_deref(),
            Some("1a2b3c4d5e")
        );

        let err_xml = r#"<namesilo><reply><code>110</code><detail>Invalid API Key</detail></reply></namesilo>"#;
        let err = parse_namesilo_reply_xml(err_xml, true).unwrap_err();
        assert!(err.to_string().contains("code=110"));
        assert!(err.to_string().contains("Invalid API Key"));
    }

    #[tokio::test]
    async fn test_namesilo_http_add_and_delete_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1. dnsAddRecord
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.contains("GET /api/dnsAddRecord?"));
                assert!(req.contains("rrtype=TXT&rrhost=_acme-challenge&rrvalue=ns_val_1&rrttl=3600"));
                let xml = "<namesilo><reply><code>300</code><detail>success</detail><record_id>rr_9988</record_id></reply></namesilo>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    xml.len(),
                    xml
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            // 2. dnsDeleteRecord
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.contains("GET /api/dnsDeleteRecord?"));
                assert!(req.contains("rrid=rr_9988"));
                let xml = "<namesilo><reply><code>300</code><detail>success</detail></reply></namesilo>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    xml.len(),
                    xml
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let mut env = HashMap::new();
        env.insert("Namesilo_Key".to_owned(), "ns_secret_key".to_owned());
        let provider = NameSiloProvider::from_env(&env)
            .unwrap()
            .with_base_url(format!("http://{addr}/api"));

        let handle = provider
            .create_txt("_acme-challenge.example.com", "ns_val_1")
            .await
            .unwrap();
        assert_eq!(handle.record_id.as_deref(), Some("rr_9988"));
        provider.delete_txt(&handle).await.unwrap();
        server.await.unwrap();
    }
}
