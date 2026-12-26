use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use dashmap::DashMap;
use reqwest::Client;
use roxmltree::Document;
use soga_common::http::{default_client, send_checked};
use tokio::sync::{Mutex, OnceCell};

use super::api::{
    DnsBoxFuture, DnsProvider, DnsRecordHandle, lookup_dns_credential, require_dns_credential,
    split_root_and_sub,
};

const DEFAULT_NAMECHEAP_ENDPOINT: &str = "https://api.namecheap.com/xml.response";
/// Default public IP discovery endpoint evidenced at (, 45 bytes).
const PUBLIC_IP_ENDPOINTS: &[&str] = &["https://dynamicdns.park-your-domain.com/getip"];

/// Single Namecheap `<host>` record preserved across full-zone `getHosts` -> `setHosts` atomic snapshots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamecheapHostRecord {
    pub name: String,
    pub record_type: String,
    pub address: String,
    pub mx_pref: Option<String>,
    pub ttl: String,
}

/// Complete domain host table snapshot returned by `namecheap.domains.dns.getHosts`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamecheapHostsSnapshot {
    pub email_type: Option<String>,
    pub hosts: Vec<NamecheapHostRecord>,
}

#[derive(Clone, Debug)]
pub struct NamecheapProvider {
    client: Client,
    endpoint: String,
    api_user: String,
    api_key: String,
    username: String,
    configured_source_ip: Option<String>,
    discovered_ip: Arc<OnceCell<String>>,
    domain_locks: Arc<DashMap<String, Arc<Mutex<()>>>>,
}

/// Parses Namecheap `getHosts` XML response via `roxmltree`, verifying `Status="OK"`
/// and preserving all existing `<host>` attributes (`Name`, `Type`, `Address`, `MXPref`, `TTL`) and `EmailType`.
pub fn parse_namecheap_get_hosts_xml(xml: &str) -> Result<NamecheapHostsSnapshot> {
    let doc = Document::parse(xml).context("failed to parse Namecheap getHosts XML")?;
    let root = doc.root_element();

    let status = root.attribute("Status").unwrap_or("");
    if !status.eq_ignore_ascii_case("OK") {
        let errs = extract_namecheap_xml_errors(&doc);
        bail!("Namecheap getHosts failed (Status={status}): {errs}");
    }

    let result_node = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "DomainDNSGetHostsResult")
        .ok_or_else(|| anyhow::anyhow!("Namecheap XML missing <DomainDNSGetHostsResult>"))?;

    let email_type = result_node
        .attribute("EmailType")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mut hosts = Vec::new();
    for node in result_node.children().filter(|n| n.is_element()) {
        if node.tag_name().name().eq_ignore_ascii_case("host") {
            let name = node.attribute("Name").unwrap_or("@").to_owned();
            let record_type = node.attribute("Type").unwrap_or("A").to_owned();
            let address = node.attribute("Address").unwrap_or("").to_owned();
            let mx_pref = node
                .attribute("MXPref")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let ttl = node.attribute("TTL").unwrap_or("1800").to_owned();
            hosts.push(NamecheapHostRecord {
                name,
                record_type,
                address,
                mx_pref,
                ttl,
            });
        }
    }

    Ok(NamecheapHostsSnapshot { email_type, hosts })
}

/// Parses Namecheap `setHosts` XML response via `roxmltree`, verifying `Status="OK"`
/// and `<DomainDNSSetHostsResult IsSuccess="true" />`.
pub fn verify_namecheap_set_hosts_xml(xml: &str) -> Result<()> {
    let doc = Document::parse(xml).context("failed to parse Namecheap setHosts XML")?;
    let root = doc.root_element();

    let status = root.attribute("Status").unwrap_or("");
    if !status.eq_ignore_ascii_case("OK") {
        let errs = extract_namecheap_xml_errors(&doc);
        bail!("Namecheap setHosts failed (Status={status}): {errs}");
    }

    let result_node = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "DomainDNSSetHostsResult")
        .ok_or_else(|| anyhow::anyhow!("Namecheap XML missing <DomainDNSSetHostsResult>"))?;

    let is_success = result_node.attribute("IsSuccess").unwrap_or("false");
    if !is_success.eq_ignore_ascii_case("true") {
        bail!("Namecheap setHosts returned IsSuccess=\"{is_success}\"");
    }
    Ok(())
}

fn extract_namecheap_xml_errors(doc: &Document<'_>) -> String {
    let msgs: Vec<String> = doc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "Error")
        .map(|n| {
            let num = n.attribute("Number").unwrap_or("?");
            let txt = n.text().unwrap_or("").trim();
            format!("[{num}] {txt}")
        })
        .collect();
    if msgs.is_empty() {
        "unknown Namecheap error".to_owned()
    } else {
        msgs.join("; ")
    }
}

/// Splits a root domain (`example.com` or `example.co.uk`) into Namecheap `(SLD, TLD)` parameters.
pub fn split_namecheap_sld_tld(root_domain: &str) -> Result<(String, String)> {
    let clean = root_domain.trim().trim_end_matches('.');
    let (sld, tld) = clean
        .split_once('.')
        .ok_or_else(|| anyhow::anyhow!("invalid Namecheap root domain '{root_domain}'"))?;
    if sld.is_empty() || tld.is_empty() {
        bail!("invalid Namecheap root domain '{root_domain}'");
    }
    Ok((sld.to_owned(), tld.to_owned()))
}

/// Encodes the full atomic `namecheap.domains.dns.setHosts` form body (`HostName1..N`, `RecordType1..N`,
/// `Address1..N`, `MXPref1..N`, `TTL1..N`, `EmailType`).
pub fn build_namecheap_set_hosts_form(
    api_user: &str,
    api_key: &str,
    username: &str,
    client_ip: &str,
    sld: &str,
    tld: &str,
    snapshot: &NamecheapHostsSnapshot,
) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    ser.append_pair("ApiUser", api_user)
        .append_pair("ApiKey", api_key)
        .append_pair("UserName", username)
        .append_pair("ClientIp", client_ip)
        .append_pair("Command", "namecheap.domains.dns.setHosts")
        .append_pair("SLD", sld)
        .append_pair("TLD", tld);

    if let Some(ref email_type) = snapshot.email_type {
        ser.append_pair("EmailType", email_type);
    }

    for (idx, host) in snapshot.hosts.iter().enumerate() {
        let n = idx + 1;
        ser.append_pair(&format!("HostName{n}"), &host.name);
        ser.append_pair(&format!("RecordType{n}"), &host.record_type);
        ser.append_pair(&format!("Address{n}"), &host.address);
        if let Some(ref mx) = host.mx_pref {
            ser.append_pair(&format!("MXPref{n}"), mx);
        } else if host.record_type.eq_ignore_ascii_case("MX") {
            ser.append_pair(&format!("MXPref{n}"), "10");
        }
        ser.append_pair(&format!("TTL{n}"), &host.ttl);
    }

    ser.finish()
}

impl NamecheapProvider {
    pub fn new(
        api_user: impl Into<String>,
        api_key: impl Into<String>,
        username: impl Into<String>,
        source_ip: Option<String>,
    ) -> Self {
        Self {
            client: default_client().clone(),
            endpoint: DEFAULT_NAMECHEAP_ENDPOINT.to_owned(),
            api_user: api_user.into(),
            api_key: api_key.into(),
            username: username.into(),
            configured_source_ip: source_ip,
            discovered_ip: Arc::new(OnceCell::new()),
            domain_locks: Arc::new(DashMap::new()),
        }
    }

    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }

    /// Resolves Namecheap credentials:
    /// - `ApiUser`: `NAMECHEAP_API_USER` -> `NAMECHEAP_USERNAME`
    /// - `ApiKey`: `NAMECHEAP_API_KEY`
    /// - `UserName`: `NAMECHEAP_USERNAME` (defaults to `ApiUser`)
    /// - `ClientIp`: `NAMECHEAP_SOURCEIP` (optional; falls back to public IP discovery)
    pub fn from_env(dns_env: &HashMap<String, String>) -> Result<Self> {
        let api_user = require_dns_credential(
            "namecheap",
            dns_env,
            &["NAMECHEAP_API_USER", "NAMECHEAP_USERNAME"],
        )?;
        let api_key =
            require_dns_credential("namecheap", dns_env, &["NAMECHEAP_API_KEY"])?;
        let username = lookup_dns_credential(dns_env, &["NAMECHEAP_USERNAME"])
            .unwrap_or_else(|| api_user.clone());
        let source_ip = lookup_dns_credential(dns_env, &["NAMECHEAP_SOURCEIP"]);
        Ok(Self::new(api_user, api_key, username, source_ip))
    }

    fn lock_for(&self, root_domain: &str) -> Arc<Mutex<()>> {
        self.domain_locks
            .entry(root_domain.to_ascii_lowercase())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .value()
            .clone()
    }

    async fn resolve_client_ip(&self) -> Result<String> {
        if let Some(ref ip) = self.configured_source_ip {
            return Ok(ip.clone());
        }
        let discovered = self
            .discovered_ip
            .get_or_try_init(|| async {
                for &url in PUBLIC_IP_ENDPOINTS {
                    if let Ok(resp) = self.client.get(url).send().await
                        && resp.status().is_success()
                        && let Ok(txt) = resp.text().await
                    {
                        let trimmed = txt.trim();
                        if trimmed.parse::<IpAddr>().is_ok() {
                            return Ok::<String, anyhow::Error>(trimmed.to_owned());
                        }
                    }
                }
                bail!("failed to auto-discover outbound ClientIp for Namecheap; please set DNS_NAMECHEAP_SOURCEIP")
            })
            .await?;
        Ok(discovered.clone())
    }

    async fn get_hosts(&self, sld: &str, tld: &str, client_ip: &str) -> Result<NamecheapHostsSnapshot> {
        let mut url = url::Url::parse(&self.endpoint)?;
        url.query_pairs_mut()
            .append_pair("ApiUser", &self.api_user)
            .append_pair("ApiKey", &self.api_key)
            .append_pair("UserName", &self.username)
            .append_pair("ClientIp", client_ip)
            .append_pair("Command", "namecheap.domains.dns.getHosts")
            .append_pair("SLD", sld)
            .append_pair("TLD", tld);

        let resp = send_checked(self.client.get(url)).await?;
        let xml = resp.text().await?;
        parse_namecheap_get_hosts_xml(&xml)
    }

    async fn set_hosts(
        &self,
        sld: &str,
        tld: &str,
        client_ip: &str,
        snapshot: &NamecheapHostsSnapshot,
    ) -> Result<()> {
        let form = build_namecheap_set_hosts_form(
            &self.api_user,
            &self.api_key,
            &self.username,
            client_ip,
            sld,
            tld,
            snapshot,
        );
        let req = self
            .client
            .post(&self.endpoint)
            .header(
                http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(form);
        let resp = send_checked(req).await?;
        let xml = resp.text().await?;
        verify_namecheap_set_hosts_xml(&xml)
    }
}

impl DnsProvider for NamecheapProvider {
    fn name(&self) -> &'static str {
        "namecheap"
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
            let (sld, tld) = split_namecheap_sld_tld(root_domain)?;
            let client_ip = self.resolve_client_ip().await?;

            let lock = self.lock_for(root_domain);
            let _guard = lock.lock().await;

            let mut snapshot = self.get_hosts(&sld, &tld, &client_ip).await?;
            let exists = snapshot.hosts.iter().any(|h| {
                h.record_type.eq_ignore_ascii_case("TXT")
                    && h.name.eq_ignore_ascii_case(sub)
                    && h.address == value
            });
            if !exists {
                snapshot.hosts.push(NamecheapHostRecord {
                    name: sub.to_owned(),
                    record_type: "TXT".to_owned(),
                    address: value.to_owned(),
                    mx_pref: None,
                    ttl: "120".to_owned(),
                });
                self.set_hosts(&sld, &tld, &client_ip, &snapshot).await?;
            }

            Ok(DnsRecordHandle::new(clean_fqdn, root_domain, sub, value))
        })
    }

    fn delete_txt<'a>(&'a self, handle: &'a DnsRecordHandle) -> DnsBoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let (sld, tld) = split_namecheap_sld_tld(&handle.root_domain)?;
            let client_ip = self.resolve_client_ip().await?;

            let lock = self.lock_for(&handle.root_domain);
            let _guard = lock.lock().await;

            let mut snapshot = self.get_hosts(&sld, &tld, &client_ip).await?;
            let before_len = snapshot.hosts.len();
            snapshot.hosts.retain(|h| {
                !(h.record_type.eq_ignore_ascii_case("TXT")
                    && h.name.eq_ignore_ascii_case(&handle.sub_domain)
                    && h.address == handle.value)
            });
            if snapshot.hosts.len() != before_len {
                self.set_hosts(&sld, &tld, &client_ip, &snapshot).await?;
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
        let mut buf = Vec::with_capacity(4096);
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
    async fn test_namecheap_roxmltree_get_hosts_preserves_mx_a_cname_in_atomic_set_hosts() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let get_hosts_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
  <Errors />
  <CommandResponse Type="namecheap.domains.dns.getHosts">
    <DomainDNSGetHostsResult Domain="example.com" EmailType="MX" IsUsingOurDNS="true">
      <host HostId="12" Name="@" Type="A" Address="198.51.100.10" MXPref="10" TTL="1800" />
      <host HostId="14" Name="mail" Type="MX" Address="mx1.example.com." MXPref="5" TTL="3600" />
      <host HostId="15" Name="www" Type="CNAME" Address="example.com." TTL="1799" />
    </DomainDNSGetHostsResult>
  </CommandResponse>
</ApiResponse>"#;

        let set_hosts_ok_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
  <Errors />
  <CommandResponse Type="namecheap.domains.dns.setHosts">
    <DomainDNSSetHostsResult Domain="example.com" IsSuccess="true" />
  </CommandResponse>
</ApiResponse>"#;

        let server = tokio::spawn(async move {
            // 1. getHosts during create_txt
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let req = read_full_http_req(&mut sock).await;
                assert!(req.contains("Command=namecheap.domains.dns.getHosts"));
                assert!(req.contains("SLD=example&TLD=com"));
                assert!(req.contains("ClientIp=203.0.113.99"));
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    get_hosts_xml.len(),
                    get_hosts_xml
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            // 2. setHosts during create_txt -> must contain ALL 3 existing records + 4th TXT record!
            {
                let (mut sock, _) = listener.accept().await.unwrap();
                let req = read_full_http_req(&mut sock).await;
                assert!(req.contains("/xml.response "));
                assert!(req.contains("Command=namecheap.domains.dns.setHosts"));
                assert!(req.contains("EmailType=MX"));
                assert!(req.contains("HostName1=%40&RecordType1=A&Address1=198.51.100.10&MXPref1=10&TTL1=1800"));
                assert!(req.contains("HostName2=mail&RecordType2=MX&Address2=mx1.example.com.&MXPref2=5&TTL2=3600"));
                assert!(req.contains("HostName3=www&RecordType3=CNAME&Address3=example.com.&TTL3=1799"));
                assert!(req.contains("HostName4=_acme-challenge&RecordType4=TXT&Address4=nc_challenge_tok&TTL4=120"));
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    set_hosts_ok_xml.len(),
                    set_hosts_ok_xml
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let mut env = HashMap::new();
        env.insert("NAMECHEAP_USERNAME".to_owned(), "ncuser".to_owned());
        env.insert("NAMECHEAP_API_KEY".to_owned(), "nckey123".to_owned());
        env.insert("NAMECHEAP_SOURCEIP".to_owned(), "203.0.113.99".to_owned());
        let provider = NamecheapProvider::from_env(&env)
            .unwrap()
            .with_endpoint(format!("http://{addr}/xml.response"));

        let handle = provider
            .create_txt("_acme-challenge.example.com", "nc_challenge_tok")
            .await
            .unwrap();
        assert_eq!(handle.root_domain, "example.com");
        assert_eq!(handle.sub_domain, "_acme-challenge");
        server.await.unwrap();
    }
}
